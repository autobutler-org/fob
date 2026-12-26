package telemetry

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// Outcomes of a request. Only OutcomeFault uses the error budget, so nobody
// can burn it by sending bad requests.
const (
	OutcomeOK        = "ok"
	OutcomeDenied    = "denied"    // 401 and 403
	OutcomeRejected  = "rejected"  // another mistake of the client's, or an unset secret
	OutcomeThrottled = "throttled" // over a limit
	OutcomeFault     = "fault"     // ours
)

// Request is what a handler tells telemetry about the request it serves. Every
// field becomes a metric attribute, so each must be a word from a fixed list
// in the code. Never put a name or an error's text here.
type Request struct {
	// Route is the path template.
	Route string
	// Operation is empty for requests that are not one, such as health
	// checks. Those are left out of the fob.* metrics.
	Operation string
	// AuthMethod is how the caller proved who they are.
	AuthMethod string
	Outcome    string
	// ErrorType says what went wrong, for a fault.
	ErrorType string
	// DenialReason says why, for a denial.
	DenialReason string
}

type requestKey struct{}

// Describe returns the request being served, for the handler to fill in.
func Describe(ctx context.Context) *Request {
	if r, ok := ctx.Value(requestKey{}).(*Request); ok {
		return r
	}
	return new(Request)
}

// Middleware records a span, the metrics and a log line for each request. It
// continues the caller's trace, and ignores its baggage and tracestate, which
// hold whatever the caller put there. It never records the URL, which has
// secret names in it.
func (t *Telemetry) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		method := knownMethod(r.Method)
		ctx := t.propagator.Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		ctx = trace.ContextWithRemoteSpanContext(ctx, trace.SpanContextFromContext(ctx).WithTraceState(trace.TraceState{}))
		ctx, span := t.tracer.Start(ctx, method, trace.WithSpanKind(trace.SpanKindServer))
		info := &Request{Route: "other", AuthMethod: "none", Outcome: OutcomeOK}
		ctx = context.WithValue(ctx, requestKey{}, info)
		// The metrics of a canceled request still count.
		rec := context.WithoutCancel(ctx)
		active := metric.WithAttributes(attribute.String("http.request.method", method), attribute.String("url.scheme", "https"))
		t.instruments.activeRequests.Add(rec, 1, active)
		rw := &responseWriter{ResponseWriter: w}
		defer func() {
			t.instruments.activeRequests.Add(rec, -1, active)
			p := recover()
			if p != nil {
				// Its text could hold a value, so it is not recorded.
				info.Outcome, info.ErrorType = OutcomeFault, "panic"
				if rw.status == 0 {
					rw.WriteHeader(http.StatusInternalServerError)
				}
			}
			t.finish(rec, span, method, info, rw, time.Since(start))
			if p != nil {
				panic(http.ErrAbortHandler) // the connection must not look like a complete answer
			}
		}()
		next.ServeHTTP(rw, r.WithContext(ctx))
	})
}

func (t *Telemetry) finish(ctx context.Context, span trace.Span, method string, info *Request, rw *responseWriter, took time.Duration) {
	status := rw.status
	if status == 0 {
		status = http.StatusOK
	}
	labels := []attribute.KeyValue{
		attribute.String("http.request.method", method), attribute.String("url.scheme", "https"),
		attribute.String("http.route", info.Route), attribute.Int("http.response.status_code", status),
	}
	var failure []attribute.KeyValue
	if info.ErrorType != "" {
		failure = []attribute.KeyValue{attribute.String("error.type", info.ErrorType)}
	}
	t.instruments.serverDuration.Record(ctx, took.Seconds(), metric.WithAttributes(labels...), metric.WithAttributes(failure...))

	outcome := attribute.String("fob.outcome", info.Outcome)
	level := slog.LevelDebug // health checks
	if info.Operation != "" {
		level = slog.LevelInfo
		operation, auth := attribute.String("fob.operation", info.Operation), attribute.String("fob.auth.method", info.AuthMethod)
		t.instruments.operationDuration.Record(ctx, took.Seconds(), metric.WithAttributes(operation, outcome))
		t.instruments.operations.Add(ctx, 1, metric.WithAttributes(operation, auth, outcome), metric.WithAttributes(failure...))
		if info.Outcome == OutcomeDenied {
			t.instruments.denials.Add(ctx, 1, metric.WithAttributes(auth, attribute.String("fob.denial.reason", info.DenialReason)))
		}
		span.SetAttributes(operation, auth, outcome)
	}

	span.SetName(method + " " + info.Route)
	span.SetAttributes(labels...)
	span.SetAttributes(failure...)
	if info.Outcome == OutcomeFault {
		level = slog.LevelError
		span.SetStatus(codes.Error, info.ErrorType)
	}
	t.logger.LogAttrs(ctx, level, "request", slog.String("method", method), slog.String("route", info.Route), slog.Int("status", status),
		slog.String("operation", info.Operation), slog.String("auth_method", info.AuthMethod), slog.String("outcome", info.Outcome),
		slog.String("error_type", info.ErrorType), slog.String("denial_reason", info.DenialReason), slog.Duration("duration", took))
	span.End()
}

// knownMethod keeps a method the client made up out of the attributes.
func knownMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return m
	}
	return "_OTHER"
}

type responseWriter struct {
	http.ResponseWriter
	status int
}

func (w *responseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the real writer.
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
