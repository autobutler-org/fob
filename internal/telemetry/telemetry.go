// Package telemetry is the server's OpenTelemetry setup: traces, metrics and
// logs exported as the standard OTEL_* variables say, the same metrics in the
// Prometheus format for /metrics, and the instruments of the catalog in
// docs/observability.md.
//
// A signal is exported only when an exporter or an OTLP endpoint is set for
// it. Without one there is no connection and no warning. JSON logs go to the
// given writer in every case. Export runs in the background and drops data
// rather than delay a request.
//
// Nothing recorded here may name a secret, a field, a project, an environment
// or a caller, or carry the text of an error. The API is built so that it
// cannot: it takes fixed words, never an error or a URL. The CLI does not use
// this package.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/contrib/exporters/autoexport"
	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const scope = "github.com/autobutler-org/fob"

// Telemetry holds the providers. Pass it down; the only OpenTelemetry global
// it sets is the error handler.
type Telemetry struct {
	tracer      trace.Tracer
	propagator  propagation.TextMapPropagator
	instruments *instruments
	logger      *slog.Logger
	local       *slog.Logger
	scrape      http.Handler
	shutdown    []func(context.Context) error
}

// New sets up telemetry for fob at version, writing JSON logs to w.
func New(ctx context.Context, version string, w io.Writer) (*Telemetry, error) {
	res, err := describeService(version)
	if err != nil {
		return nil, err
	}
	local := traceIDs{slog.NewJSONHandler(w, nil)}
	// Export failures go to w only: sending them to the log exporter would
	// make a failing exporter feed itself.
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		slog.New(local).Warn("telemetry export failed", "err", scrub(err.Error()))
	}))
	registry := prometheus.NewRegistry()
	t := &Telemetry{
		propagator: propagation.TraceContext{}, logger: slog.New(local), local: slog.New(local),
		scrape: promhttp.HandlerFor(registry, promhttp.HandlerOpts{}),
	}
	fail := func(what string, err error) (*Telemetry, error) {
		return nil, errors.Join(fmt.Errorf("set up %s: %w", what, err), t.Shutdown(ctx))
	}

	traceOpts := []sdktrace.TracerProviderOption{sdktrace.WithResource(res)}
	if enabled("TRACES") {
		exporter, err := autoexport.NewSpanExporter(ctx)
		if err != nil {
			return fail("trace export", err)
		}
		traceOpts = append(traceOpts, sdktrace.WithBatcher(exporter))
	}
	tracers := sdktrace.NewTracerProvider(traceOpts...)
	t.tracer = tracers.Tracer(scope)
	t.shutdown = append(t.shutdown, tracers.Shutdown)

	scraped, err := otelprom.New(otelprom.WithRegisterer(registry))
	if err != nil {
		return fail("the Prometheus exporter", err)
	}
	metricOpts := []sdkmetric.Option{sdkmetric.WithResource(res), sdkmetric.WithReader(scraped)}
	if enabled("METRICS") {
		reader, err := autoexport.NewMetricReader(ctx)
		if err != nil {
			return fail("metric export", err)
		}
		metricOpts = append(metricOpts, sdkmetric.WithReader(reader))
	}
	meters := sdkmetric.NewMeterProvider(metricOpts...)
	t.shutdown = append(t.shutdown, meters.Shutdown)
	if t.instruments, err = newInstruments(meters.Meter(scope)); err != nil {
		return fail("the instruments", err)
	}
	if err := runtime.Start(runtime.WithMeterProvider(meters)); err != nil {
		return fail("the Go runtime metrics", err)
	}

	if enabled("LOGS") {
		exporter, err := autoexport.NewLogExporter(ctx)
		if err != nil {
			return fail("log export", err)
		}
		logs := sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(sdklog.NewBatchProcessor(exporter)))
		t.shutdown = append(t.shutdown, logs.Shutdown)
		t.logger = slog.New(slog.NewMultiHandler(local, otelslog.NewHandler(scope, otelslog.WithLoggerProvider(logs))))
	}
	return t, nil
}

// Logger writes JSON lines with the trace and span IDs of the context they
// are logged with, and exports them when log export is on.
func (t *Telemetry) Logger() *slog.Logger { return t.logger }

// Unexported writes JSON lines to the same place as Logger and never exports
// them. It is for the copy of the audit log, which names what no other line may.
func (t *Telemetry) Unexported() *slog.Logger { return t.local }

// TraceID returns the ID of the trace that ctx is part of.
func TraceID(ctx context.Context) string { return trace.SpanContextFromContext(ctx).TraceID().String() }

// Metrics serves the metrics in the Prometheus format, with no login.
func (t *Telemetry) Metrics() http.Handler { return t.scrape }

// Shutdown sends what is still buffered, within ctx's deadline.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	var errs []error
	for _, stop := range t.shutdown {
		errs = append(errs, stop(ctx))
	}
	return errors.Join(errs...)
}

// enabled reports whether signal (TRACES, METRICS or LOGS) has somewhere to
// go. The SDK's own default is to send to localhost.
func enabled(signal string) bool {
	if strings.EqualFold(os.Getenv("OTEL_SDK_DISABLED"), "true") {
		return false
	}
	for _, name := range []string{"OTEL_" + signal + "_EXPORTER", "OTEL_EXPORTER_OTLP_" + signal + "_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT"} {
		if os.Getenv(name) != "" {
			return true
		}
	}
	return false
}

// describeService lets OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES win over
// Fob's own name.
func describeService(version string) (*resource.Resource, error) {
	own := resource.NewSchemaless(attribute.String("service.name", "fob"), attribute.String("service.version", version))
	res, err := resource.Merge(resource.Default(), own)
	if err == nil {
		res, err = resource.Merge(res, resource.Environment())
	}
	if err != nil {
		return nil, fmt.Errorf("describe the service: %w", err)
	}
	return res, nil
}

// traceIDs adds trace_id and span_id to records logged inside a span.
type traceIDs struct{ slog.Handler }

func (h traceIDs) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r = r.Clone()
		r.AddAttrs(slog.String("trace_id", sc.TraceID().String()), slog.String("span_id", sc.SpanID().String()))
	}
	return h.Handler.Handle(ctx, r)
}

func (h traceIDs) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceIDs{h.Handler.WithAttrs(attrs)}
}

func (h traceIDs) WithGroup(name string) slog.Handler { return traceIDs{h.Handler.WithGroup(name)} }

var (
	query    = regexp.MustCompile(`\?[^\s"']+`)
	userinfo = regexp.MustCompile(`://[^/\s"'@]+@`)
)

// scrub removes credentials and query strings from an exporter's error, which
// can quote the endpoint's URL.
func scrub(s string) string {
	return userinfo.ReplaceAllString(query.ReplaceAllString(s, "?[redacted]"), "://[redacted]@")
}
