package store

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/shape"
)

// The kinds of deadline that a value can have.
const (
	DeadlineExpiry      = "expires"
	DeadlineCertificate = "certificate"
	DeadlineRotation    = "rotation"
)

// AlertSameValue is the kind of the alerts that CompareDaily leaves for the
// next message.
const AlertSameValue = "same-value"

// Deadline is when something about the current version of a secret is due.
type Deadline struct {
	Address
	Owner   string
	Version int64
	Kind    string
	At      time.Time
	// Period is how often the secret is to be rotated, for that kind.
	Period time.Duration
}

// currentVersion is what is known about a current version without its content.
type currentVersion struct {
	shape.Value
	number int64
	// certificate is when the first certificate in it ends, or the zero time.
	certificate time.Time
}

// Deadlines returns every deadline of the project's secrets in its permanent
// environments, in order of address. A preview is deleted when its time is up.
func (s Shape) Deadlines(project string) []Deadline {
	var all []Deadline
	for a, v := range s.current {
		declared, ok := s.Secrets[a.Secret]
		_, known := s.Environments[a.Environment]
		if _, unused := declared.NotApplicable[a.Environment]; a.Project != project || !ok || !known || unused || declared.State == shape.Retired {
			continue
		}
		add := func(kind string, at time.Time, period time.Duration) {
			all = append(all, Deadline{a, declared.Owner, v.number, kind, at, period})
		}
		if !v.Expires.IsZero() {
			add(DeadlineExpiry, v.Expires, 0)
		}
		if !v.certificate.IsZero() {
			add(DeadlineCertificate, v.certificate, 0)
		}
		if every, ok := shape.ParsePeriod(declared.Rotate); ok {
			add(DeadlineRotation, v.Created.Add(every), every)
		}
	}
	slices.SortFunc(all, func(x, y Deadline) int {
		return cmp.Or(cmp.Compare(x.Secret, y.Secret), cmp.Compare(x.Environment, y.Environment), cmp.Compare(x.Kind, y.Kind))
	})
	return all
}

// IsCurrent reports whether version is the current one of a.
func (s Shape) IsCurrent(a Address, version int64) bool {
	v, ok := s.current[a]
	return ok && v.number == version
}

// InspectCertificates notes when the certificates end in each current version
// that no server has looked at yet. One that cannot be read does not keep it from
// the others.
func (s *Store) InspectCertificates(ctx context.Context, l Lease) error {
	rows, err := s.queries().ListUninspected(ctx)
	if err != nil {
		return fmt.Errorf("list versions to inspect: %w", err)
	}
	var errs error
	for _, r := range rows {
		a := Address{r.SecretVersion.Project, r.SecretVersion.Secret, r.SecretVersion.Environment}
		k, err := s.openKEK(r.Store)
		if err != nil {
			return err
		}
		v, err := openVersion(k, a, r.SecretVersion)
		if err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		// One version at a time, so that this never waits for a write that
		// waits for it.
		err = s.inWrite(ctx, func(q *db.Queries, _ kek) error {
			if err := q.SetCertificateEnds(ctx, db.SetCertificateEndsParams{
				Ends: certificateEnds(v), Project: a.Project, Secret: a.Secret, Environment: a.Environment, Version: v.Number,
			}); err != nil {
				return err
			}
			return l.hold(ctx, q)
		})
		if err != nil {
			return fmt.Errorf("inspect certificates: %w", errors.Join(errs, err))
		}
	}
	if errs != nil {
		return fmt.Errorf("inspect certificates: %w", errs)
	}
	return nil
}

// certificateEnds returns when the first certificate in v ends, or the epoch if
// it has none.
func certificateEnds(v Version) time.Time {
	none := time.Unix(0, 0)
	ends := none
	for _, value := range v.Fields {
		for block, rest := pem.Decode(value.Reveal()); block != nil; block, rest = pem.Decode(rest) {
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err == nil && cert.NotAfter.After(none) && (ends.Equal(none) || cert.NotAfter.Before(ends)) {
				ends = cert.NotAfter
			}
		}
	}
	return ends
}

// Alert is the last alert of one kind about a secret in one environment.
type Alert struct {
	Address
	Kind    string
	Version int64
	// Stage tells the alerts about one version apart.
	Stage int
	// Pending is set for what other work found since.
	Pending bool
	// SentAt is the zero time if none was sent.
	SentAt time.Time
}

// Alerts returns the last alert of each kind.
func (s *Store) Alerts(ctx context.Context) ([]Alert, error) {
	rows, err := s.queries().ListAlerts(ctx)
	if err != nil {
		return nil, fmt.Errorf("list alerts: %w", err)
	}
	list := make([]Alert, len(rows))
	for i, r := range rows {
		list[i] = Alert{Address{r.Project, r.Secret, r.Environment}, r.Kind, r.Version, int(r.Stage), r.Pending, time.Time{}}
		if r.SentAt.Unix() > 0 {
			list[i].SentAt = r.SentAt
		}
	}
	return list, nil
}

// SaveAlerts records the alerts that were sent, at l.At, and forgets those that
// no longer matter.
func (s *Store) SaveAlerts(ctx context.Context, l Lease, sent, forget []Alert) error {
	err := s.inWrite(ctx, func(q *db.Queries, _ kek) error {
		for _, a := range sent {
			if err := q.SaveSentAlert(ctx, db.SaveSentAlertParams{
				Project: a.Project, Secret: a.Secret, Environment: a.Environment, Kind: a.Kind,
				Version: a.Version, Stage: int32(a.Stage), SentAt: l.At,
			}); err != nil {
				return err
			}
		}
		for _, a := range forget {
			if err := q.DeleteAlert(ctx, db.DeleteAlertParams{Project: a.Project, Secret: a.Secret, Environment: a.Environment, Kind: a.Kind}); err != nil {
				return err
			}
		}
		return l.hold(ctx, q)
	})
	if err != nil {
		return fmt.Errorf("save alerts: %w", err)
	}
	return nil
}

// savePending leaves an alert for each address, and forgets those about others.
func savePending(ctx context.Context, q *db.Queries, found map[Address]int64) error {
	rows, err := q.ListAlerts(ctx)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if _, still := found[Address{r.Project, r.Secret, r.Environment}]; r.Kind == AlertSameValue && !still {
			if err := q.DeleteAlert(ctx, db.DeleteAlertParams{Project: r.Project, Secret: r.Secret, Environment: r.Environment, Kind: r.Kind}); err != nil {
				return err
			}
		}
	}
	for _, a := range slices.SortedFunc(maps.Keys(found), func(x, y Address) int { return cmp.Compare(x.String(), y.String()) }) {
		if err := q.SavePendingAlert(ctx, db.SavePendingAlertParams{
			Project: a.Project, Secret: a.Secret, Environment: a.Environment, Kind: AlertSameValue, Version: found[a],
		}); err != nil {
			return err
		}
	}
	return nil
}
