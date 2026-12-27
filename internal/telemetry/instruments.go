package telemetry

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// seconds are the histogram bounds of the HTTP semantic conventions. 0.1 is
// the latency objective.
var seconds = metric.WithExplicitBucketBoundaries(0.001, 0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10)

type instruments struct {
	meter             metric.Meter
	serverDuration    metric.Float64Histogram
	activeRequests    metric.Int64UpDownCounter
	operationDuration metric.Float64Histogram
	operations        metric.Int64Counter
	denials           metric.Int64Counter
	hashWait          metric.Float64Histogram
	providerDuration  metric.Float64Histogram
	queryDuration     metric.Float64Histogram
	poolWait          metric.Float64Histogram
	poolPending       metric.Int64UpDownCounter
	poolTimeouts      metric.Int64Counter
	auditFailures     metric.Int64Counter
	leasesLost        metric.Int64Counter
	rotations         metric.Int64Counter
}

func newInstruments(m metric.Meter) (*instruments, error) {
	var errs []error
	histogram := func(name, desc string) metric.Float64Histogram {
		h, err := m.Float64Histogram(name, metric.WithUnit("s"), metric.WithDescription(desc), seconds)
		errs = append(errs, err)
		return h
	}
	counter := func(name, unit, desc string) metric.Int64Counter {
		c, err := m.Int64Counter(name, metric.WithUnit(unit), metric.WithDescription(desc))
		errs = append(errs, err)
		return c
	}
	active := func(name, unit, desc string) metric.Int64UpDownCounter {
		c, err := m.Int64UpDownCounter(name, metric.WithUnit(unit), metric.WithDescription(desc))
		errs = append(errs, err)
		return c
	}
	i := &instruments{
		meter:             m,
		serverDuration:    histogram("http.server.request.duration", "Duration of HTTP server requests."),
		activeRequests:    active("http.server.active_requests", "{request}", "HTTP server requests in progress."),
		operationDuration: histogram("fob.operation.duration", "Duration of Fob operations."),
		operations:        counter("fob.operations", "{operation}", "Fob operations by how they ended."),
		denials:           counter("fob.auth.denials", "{denial}", "Requests refused for want of a login or a grant."),
		hashWait:          histogram("fob.password.hash.wait.duration", "Time spent waiting to hash a password."),
		providerDuration:  histogram("fob.provider.request.duration", "Duration of requests to other services."),
		queryDuration:     histogram("db.client.operation.duration", "Duration of queries to Fob's database."),
		poolWait:          histogram("db.client.connection.wait_time", "Time spent getting a connection from the pool."),
		poolPending:       active("db.client.connection.pending_requests", "{request}", "Requests waiting for a connection."),
		poolTimeouts:      counter("db.client.connection.timeouts", "{timeout}", "Requests that gave up waiting for a connection."),
		auditFailures:     counter("fob.audit.write.failures", "{failure}", "Entries that could not be written to the audit log."),
		leasesLost:        counter("fob.lease.lost", "{lease}", "Work whose lease ended before it did."),
		rotations:         counter("fob.rotation.runs", "{rotation}", "Rotations that ended, by how."),
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("create the instruments: %w", err)
	}
	return i, nil
}

// HashWait records the wait for one of the few passwords hashed at a time, and
// whether it ended in time.
func (t *Telemetry) HashWait(ctx context.Context, wait time.Duration, ok bool) {
	outcome := OutcomeOK
	if !ok {
		outcome = OutcomeThrottled
	}
	t.instruments.hashWait.Record(context.WithoutCancel(ctx), wait.Seconds(), metric.WithAttributes(attribute.String("fob.outcome", outcome)))
}

// ProviderRequest records a request to another service, such as one for an
// issuer's keys. provider is its kind, a word from a fixed list.
func (t *Telemetry) ProviderRequest(ctx context.Context, provider string, took time.Duration, ok bool) {
	outcome := OutcomeOK
	if !ok {
		outcome = OutcomeFault
	}
	t.instruments.providerDuration.Record(context.WithoutCancel(ctx), took.Seconds(),
		metric.WithAttributes(attribute.String("fob.provider", provider), attribute.String("fob.outcome", outcome)))
}

var poolName = attribute.String("db.client.connection.pool.name", "fob")

// Watch reports, at each collection, pool's connections and that the server
// is ready. Call it once the root key has opened the store.
func (t *Telemetry) Watch(pool *pgxpool.Pool) error {
	m := t.instruments.meter
	count, err1 := m.Int64ObservableUpDownCounter("db.client.connection.count", metric.WithUnit("{connection}"), metric.WithDescription("Database connections by state."))
	most, err2 := m.Int64ObservableUpDownCounter("db.client.connection.max", metric.WithUnit("{connection}"), metric.WithDescription("The most database connections allowed."))
	ready, err3 := m.Int64ObservableGauge("fob.ready", metric.WithUnit("1"), metric.WithDescription("1 when the root key has opened the store."))
	if err := errors.Join(err1, err2, err3); err != nil {
		return fmt.Errorf("create the pool gauges: %w", err)
	}
	state := func(s string) metric.MeasurementOption {
		return metric.WithAttributes(poolName, attribute.String("db.client.connection.state", s))
	}
	_, err := m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		stats := pool.Stat()
		o.ObserveInt64(count, int64(stats.AcquiredConns()), state("used"))
		o.ObserveInt64(count, int64(stats.IdleConns()), state("idle"))
		o.ObserveInt64(most, int64(stats.MaxConns()), metric.WithAttributes(poolName))
		o.ObserveInt64(ready, 1)
		return nil
	}, count, most, ready)
	if err != nil {
		return fmt.Errorf("register the pool gauges: %w", err)
	}
	return nil
}

// AuditFailure counts an entry that could not be written to the audit log.
func (t *Telemetry) AuditFailure(ctx context.Context) {
	t.instruments.auditFailures.Add(context.WithoutCancel(ctx), 1)
}

// WatchAudit reports, at each collection, how old the oldest entry of the audit
// log is that no seal has yet. While age fails nothing is reported.
func (t *Telemetry) WatchAudit(age func(context.Context) (time.Duration, error)) error {
	_, err := t.instruments.meter.Float64ObservableGauge("fob.audit.unsealed.age", metric.WithUnit("s"),
		metric.WithDescription("Age of the oldest audit entry that is not sealed."),
		metric.WithFloat64Callback(func(ctx context.Context, o metric.Float64Observer) error {
			ctx, cancel := context.WithTimeout(ctx, queryTimeout)
			defer cancel()
			if oldest, err := age(ctx); err == nil {
				o.Observe(oldest.Seconds())
			}
			return nil
		}))
	if err != nil {
		return fmt.Errorf("create the audit gauge: %w", err)
	}
	return nil
}

// WatchBackup reports, at each collection, when the last backup that was
// uploaded was taken. Before the first one, and while last fails, nothing is
// reported.
func (t *Telemetry) WatchBackup(last func(context.Context) (time.Time, error)) error {
	_, err := t.instruments.meter.Int64ObservableGauge("fob.backup.last_success", metric.WithUnit("s"),
		metric.WithDescription("Unix time of the last uploaded backup."),
		metric.WithInt64Callback(func(ctx context.Context, o metric.Int64Observer) error {
			ctx, cancel := context.WithTimeout(ctx, queryTimeout)
			defer cancel()
			if at, err := last(ctx); err == nil && !at.IsZero() {
				o.Observe(at.Unix())
			}
			return nil
		}))
	if err != nil {
		return fmt.Errorf("create the backup gauge: %w", err)
	}
	return nil
}

// LeaseLost counts work of that kind, a word from the code, that its server could
// not save because the lease was over.
func (t *Telemetry) LeaseLost(ctx context.Context, work string) {
	t.instruments.leasesLost.Add(context.WithoutCancel(ctx), 1, metric.WithAttributes(attribute.String("fob.work", work)))
}

// WatchWork reports, at each collection, when work of each of the kinds was last
// done, but for those that never were. While last fails nothing is reported.
func (t *Telemetry) WatchWork(kinds []string, last func(context.Context) (map[string]time.Time, error)) error {
	for _, work := range kinds {
		t.instruments.leasesLost.Add(context.Background(), 0, metric.WithAttributes(attribute.String("fob.work", work))) // so that the first one shows as a rise
	}
	_, err := t.instruments.meter.Int64ObservableGauge("fob.scheduler.last_success", metric.WithUnit("s"),
		metric.WithDescription("Unix time when each kind of background work was last done."),
		metric.WithInt64Callback(func(ctx context.Context, o metric.Int64Observer) error {
			ctx, cancel := context.WithTimeout(ctx, queryTimeout)
			defer cancel()
			times, err := last(ctx)
			if err != nil {
				return nil //nolint:nilerr // the queries' own metrics show the failure
			}
			for _, work := range kinds {
				if at, ok := times[work]; ok {
					o.Observe(at.Unix(), metric.WithAttributes(attribute.String("fob.work", work)))
				}
			}
			return nil
		}))
	if err != nil {
		return fmt.Errorf("create the work gauge: %w", err)
	}
	return nil
}

// RotationRun counts a rotation that ended. rotator and result are words from the
// code.
func (t *Telemetry) RotationRun(ctx context.Context, rotator, result string) {
	t.rotated(ctx, 1, rotator, result)
}

func (t *Telemetry) rotated(ctx context.Context, n int64, rotator, result string) {
	t.instruments.rotations.Add(context.WithoutCancel(ctx), n, metric.WithAttributes(attribute.String("fob.rotator", rotator), attribute.String("fob.rotation.result", result)))
}

// WatchRotation reports, at each collection, how many rotations wait for a server
// and for how long the first of them has. While backlog fails nothing is reported.
func (t *Telemetry) WatchRotation(rotators, results []string, backlog func(context.Context) (waiting int, lag time.Duration, err error)) error {
	for _, rotator := range rotators {
		for _, result := range results {
			t.rotated(context.Background(), 0, rotator, result) // so that the first one shows as a rise
		}
	}
	m := t.instruments.meter
	due, err1 := m.Int64ObservableGauge("fob.rotation.due", metric.WithUnit("{rotation}"), metric.WithDescription("Rotations that wait for a server."))
	lag, err2 := m.Float64ObservableGauge("fob.rotation.lag", metric.WithUnit("s"), metric.WithDescription("How long the first of the rotations that wait has done so."))
	if err := errors.Join(err1, err2); err != nil {
		return fmt.Errorf("create the rotation gauges: %w", err)
	}
	_, err := m.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		waiting, longest, err := backlog(ctx)
		if err != nil {
			return nil //nolint:nilerr // its text can name secrets, and the queries' own metrics show the failure
		}
		o.ObserveInt64(due, int64(waiting))
		o.ObserveFloat64(lag, longest.Seconds())
		return nil
	}, due, lag)
	if err != nil {
		return fmt.Errorf("register the rotation gauges: %w", err)
	}
	return nil
}

// WatchServers reports, at each collection, how many servers run and how many
// different configs they have. While count fails nothing is reported.
func (t *Telemetry) WatchServers(count func(context.Context) (servers, configs int64, err error)) error {
	m := t.instruments.meter
	replicas, err1 := m.Int64ObservableGauge("fob.replicas", metric.WithUnit("{server}"), metric.WithDescription("Servers that run on this database."))
	configs, err2 := m.Int64ObservableGauge("fob.replica.configs", metric.WithUnit("{config}"), metric.WithDescription("Different configs among those servers."))
	if err := errors.Join(err1, err2); err != nil {
		return fmt.Errorf("create the server gauges: %w", err)
	}
	_, err := m.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		if s, c, err := count(ctx); err == nil {
			o.ObserveInt64(replicas, s)
			o.ObserveInt64(configs, c)
		}
		return nil
	}, replicas, configs)
	if err != nil {
		return fmt.Errorf("register the server gauges: %w", err)
	}
	return nil
}

// queryTimeout is how long one collection may spend on each query of its own.
const queryTimeout = 2 * time.Second

// SecretCount is how many secrets have one status in one environment. Both are
// words from the code or the server config, never what a client sent.
type SecretCount struct {
	Environment, Status string
	Secrets             int64
}

// Secrets is what one look at the store tells about its secrets.
type Secrets struct {
	Counts []SecretCount
	// Expiry is the time left until the first value or certificate expires, by
	// environment. It is less than 0 once one has.
	Expiry map[string]time.Duration
}

// WatchSecrets reports, at each collection, what count returns. Every server
// reads the same rows, so these are not to be summed over servers. While count
// fails nothing is reported.
//
// ponytail: each scrape reads every shape. Remember the answer for a while when
// there are many projects or scrapers.
func (t *Telemetry) WatchSecrets(count func(context.Context) (Secrets, error)) error {
	m := t.instruments.meter
	states, err := m.Int64ObservableGauge("fob.secret.states", metric.WithUnit("{secret}"), metric.WithDescription("Declared secrets by environment and state."))
	if err != nil {
		return fmt.Errorf("create the secret gauge: %w", err)
	}
	expiry, err := m.Float64ObservableGauge("fob.secret.expiry.min", metric.WithUnit("s"), metric.WithDescription("Time until the first secret of an environment expires."))
	if err != nil {
		return fmt.Errorf("create the expiry gauge: %w", err)
	}
	_, err = m.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		secrets, err := count(ctx)
		if err != nil {
			return nil //nolint:nilerr // its text can name secrets, and the queries' own metrics show the failure
		}
		for _, c := range secrets.Counts {
			o.ObserveInt64(states, c.Secrets, metric.WithAttributes(attribute.String("fob.environment", c.Environment), attribute.String("fob.secret.state", c.Status)))
		}
		for env, left := range secrets.Expiry {
			o.ObserveFloat64(expiry, left.Seconds(), metric.WithAttributes(attribute.String("fob.environment", env)))
		}
		return nil
	}, states, expiry)
	if err != nil {
		return fmt.Errorf("register the secret gauge: %w", err)
	}
	return nil
}

// PoolTracer returns a pgx tracer that records each query and each wait for a
// connection. A query is named after its sqlc query, never by its text or its
// arguments.
func (t *Telemetry) PoolTracer() pgx.QueryTracer { return poolTracer{t} }

type poolTracer struct{ *Telemetry }

type (
	queryKey   struct{}
	acquireKey struct{}
	timedQuery struct {
		name  string
		start time.Time
		span  trace.Span
	}
)

var queryName = regexp.MustCompile(`^-- name: (\w+) :`)

func (t poolTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	name := "other" // begin, commit and the like
	if m := queryName.FindStringSubmatch(data.SQL); m != nil {
		name = m[1]
	}
	ctx, span := t.tracer.Start(ctx, name, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(
		attribute.String("db.system.name", "postgresql"), attribute.String("db.operation.name", name)))
	return context.WithValue(ctx, queryKey{}, timedQuery{name, time.Now(), span})
}

func (t poolTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	q, ok := ctx.Value(queryKey{}).(timedQuery)
	if !ok {
		return
	}
	attrs := []attribute.KeyValue{attribute.String("db.system.name", "postgresql"), attribute.String("db.operation.name", q.name)}
	if data.Err != nil {
		kind := queryError(data.Err)
		attrs = append(attrs, attribute.String("error.type", kind))
		q.span.SetAttributes(attribute.String("error.type", kind))
		q.span.SetStatus(codes.Error, kind)
	}
	t.instruments.queryDuration.Record(context.WithoutCancel(ctx), time.Since(q.start).Seconds(), metric.WithAttributes(attrs...))
	q.span.End()
}

// TraceAcquireStart implements pgxpool.AcquireTracer.
func (t poolTracer) TraceAcquireStart(ctx context.Context, _ *pgxpool.Pool, _ pgxpool.TraceAcquireStartData) context.Context {
	t.instruments.poolPending.Add(context.WithoutCancel(ctx), 1, metric.WithAttributes(poolName))
	return context.WithValue(ctx, acquireKey{}, time.Now())
}

// TraceAcquireEnd implements pgxpool.AcquireTracer.
func (t poolTracer) TraceAcquireEnd(ctx context.Context, _ *pgxpool.Pool, data pgxpool.TraceAcquireEndData) {
	start, ok := ctx.Value(acquireKey{}).(time.Time)
	if !ok {
		return
	}
	rec := context.WithoutCancel(ctx)
	t.instruments.poolPending.Add(rec, -1, metric.WithAttributes(poolName))
	t.instruments.poolWait.Record(rec, time.Since(start).Seconds(), metric.WithAttributes(poolName))
	if errors.Is(data.Err, context.DeadlineExceeded) {
		t.instruments.poolTimeouts.Add(rec, 1, metric.WithAttributes(poolName))
	}
}

// queryError maps an error to a fixed list. Its text can hold anything.
func queryError(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	if _, ok := errors.AsType[*pgconn.PgError](err); ok {
		return "database"
	}
	return "connection"
}
