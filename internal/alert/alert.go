// Package alert tells people about secrets that need them: values that expire,
// certificates that end, rotations that are due or failed, and protected values that another
// environment has too. It decides which alerts are due, and sends them to a webhook
// that takes what Slack's does. It also calls the heartbeat address.
//
// It keeps no state of its own and no clock: the caller has a lease from the
// store, whose time it goes by. Its messages name secrets and owners, and never
// hold a value. Its errors never hold an address, because those are secrets.
package alert

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

const (
	day = 24 * time.Hour
	// kindNoOwner is the kind of the daily alerts about secrets that are due and
	// have no owner. Those about a deadline have the kind of the deadline.
	kindNoOwner = "no-owner"
	// These are about rotations that the servers do.
	kindFailed, kindStuck, kindInUse = "rotation-failed", "rotation-stuck", "rotation-in-use"
	// perMessage is the most alerts in one message.
	perMessage = 50
	// ownerLength is the most characters of an owner in one.
	ownerLength = 100
)

// warnDays are how many days before a deadline there is an alert. After it there
// is one a day.
func warnDays() []int { return []int{1, 7, 14, 30} }

// stage returns which alert about d is the last one due: the days it was to be
// sent before the deadline, or after it 0 or less, counting down the days since. It
// reports false when none is due yet.
func stage(d store.Deadline, now time.Time) (int, bool) {
	left := d.At.Sub(now)
	if left <= 0 {
		return -int(-left / day), true
	}
	for _, days := range warnDays() {
		before := time.Duration(days) * day
		// What is rotated every week is not to be warned about every day.
		if left <= before && (d.Period == 0 || before < d.Period) {
			return days, true
		}
	}
	return 0, false
}

// notice is one line of a message, and what to record once it is sent.
type notice struct {
	text  string
	alert store.Alert
}

type key struct {
	store.Address
	kind string
}

// plan returns the alerts that are due, and those sent before that no longer
// matter.
func plan(shapes map[string]store.Shape, last []store.Alert, rotations map[store.Address]store.Rotation, automatic func(store.Address) bool, now time.Time) (due []notice, forget []store.Alert) {
	before, keep := map[key]store.Alert{}, map[key]bool{}
	for _, a := range last {
		before[key{a.Address, a.Kind}] = a
	}
	var rotated, noOwner, same []notice
	for _, project := range slices.Sorted(maps.Keys(shapes)) {
		for _, d := range shapes[project].Deadlines(project) {
			n, ok := stage(d, now)
			if !ok || d.Kind == store.DeadlineRotation && n >= 0 && automatic(d.Address) {
				continue // the servers get a day for what they do by themselves
			}
			k := key{d.Address, d.Kind}
			keep[k] = true
			if old, ok := before[k]; !ok || old.Version != d.Version || old.Stage != n {
				due = append(due, notice{describe(d, n), store.Alert{Address: d.Address, Kind: d.Kind, Version: d.Version, Stage: n}})
			}
			k.kind = kindNoOwner
			if strings.TrimSpace(d.Owner) == "" && !keep[k] {
				keep[k] = true
				if now.Sub(before[k].SentAt) >= day {
					noOwner = append(noOwner, notice{
						fmt.Sprintf("%s in %s is due on %s and has no owner: set one in fob.yaml", name(d.Address), d.Environment, date(d.At)),
						store.Alert{Address: d.Address, Kind: kindNoOwner, Version: d.Version},
					})
				}
			}
		}
	}
	for _, a := range slices.SortedFunc(maps.Keys(rotations), func(a, b store.Address) int { return strings.Compare(a.String(), b.String()) }) {
		text, alert, ok := trouble(rotations[a], now)
		if !ok {
			continue
		}
		k := key{a, alert.Kind}
		keep[k] = true
		if old, ok := before[k]; !ok || old.Version != alert.Version || old.Stage != alert.Stage {
			rotated = append(rotated, notice{text + " " + owner(shapes[a.Project].Secrets[a.Secret].Owner), alert})
		}
	}
	for _, a := range last {
		k := key{a.Address, a.Kind}
		if a.Kind == store.AlertSameValue {
			registered := shapes[a.Project]
			declared, ok := registered.Secrets[a.Secret]
			if a.Pending && (!ok || declared.State == shape.Retired || declared.SameValueOK != "" || !registered.IsCurrent(a.Address, a.Version)) {
				forget = append(forget, a)
			} else if a.Pending && now.Sub(a.SentAt) >= day {
				same = append(same, notice{
					fmt.Sprintf("%s in %s, which is protected, has the same value as another environment, found on %s: run `fob status` to see which. %s",
						name(a.Address), a.Environment, date(now), owner(declared.Owner)),
					store.Alert{Address: a.Address, Kind: a.Kind, Version: a.Version},
				})
			}
			continue
		}
		if !keep[k] {
			forget = append(forget, a)
		}
	}
	return slices.Concat(due, rotated, noOwner, same), forget
}

// trouble returns what to say about a rotation that failed, once, or that has not
// got on for a day, once a day. One that cannot revoke the old credential because
// it is in use is told about at once, since only people can end that. Its version is the number of the rotation.
func trouble(r store.Rotation, now time.Time) (text string, a store.Alert, ok bool) {
	a = store.Alert{Address: r.Address, Version: r.Number}
	since := r.FailingSince
	if since.IsZero() && r.State == store.RotationPublished {
		since = r.BackupAfter
	}
	switch {
	case r.State == store.RotationDraining && r.Reason == store.ReasonInUse:
		a.Kind, a.Stage = kindInUse, -int(now.Sub(since)/day)
		return fmt.Sprintf("The rotation of %s in %s waits since %s, because something is still connected with the old credential. It was not disabled, and the new one is current: restart whatever still uses the old one.",
			name(r.Address), r.Environment, date(since)), a, true
	case !r.Finished() && !since.IsZero() && now.Sub(since) >= day:
		a.Kind, a.Stage = kindStuck, -int(now.Sub(since)/day)
		what := "tries in vain since %s to go on. Both versions still work, and the new one is current: see the servers' log and `fob rotate --status`."
		switch r.State {
		case store.RotationPublished:
			what = "waits since %s for a backup that has the new version. The old one still works: see the servers' log."
		case store.RotationFailed:
			what = "failed, and tries in vain since %s to remove the new credential. The old one is current: see the servers' log."
		}
		return fmt.Sprintf("The rotation of %s in %s "+what, name(r.Address), r.Environment, date(since)), a, true
	case r.State == store.RotationFailed && r.Reason != store.ReasonAborted:
		a.Kind = kindFailed
		what := "could not be saved"
		switch store.RotationState(r.Reason) {
		case store.RotationPlanned:
			what = "could not be made"
		case store.RotationCreated:
			what = "did not work"
		}
		return fmt.Sprintf("%s in %s was not rotated, because the new credential %s. The old one is still current, and Fob tries again a day later.", name(r.Address), r.Environment, what), a, true
	}
	return "", a, false
}

func describe(d store.Deadline, stage int) string {
	var what string
	switch overdue := stage <= 0; {
	case d.Kind == store.DeadlineCertificate && overdue:
		what = "has a certificate that expired"
	case d.Kind == store.DeadlineCertificate:
		what = "has a certificate that expires"
	case d.Kind == store.DeadlineRotation && overdue:
		what = "was to be rotated"
	case d.Kind == store.DeadlineRotation:
		what = "is to be rotated"
	case overdue:
		what = "expired"
	default:
		what = "expires"
	}
	if stage > 0 {
		what += fmt.Sprintf(" within %d days,", stage)
		if stage == 1 {
			what = strings.Replace(what, "1 days", "a day", 1)
		}
	}
	return fmt.Sprintf("%s in %s %s on %s. %s", name(d.Address), d.Environment, what, date(d.At), owner(d.Owner))
}

func name(a store.Address) string { return a.Project + "/" + a.Secret }

func date(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// owner makes free text from fob.yaml harmless: Slack gives a meaning to what is
// between angle brackets, such as a mention of everyone.
func owner(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return "It has no owner."
	}
	if r := []rune(text); len(r) > ownerLength {
		text = string(r[:ownerLength]) + "…"
	}
	return "Owner: " + strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
}

// Run sends the alerts that are due to webhook, which names the secret that has
// its address, and returns how many it sent. Those that are due together go into
// one message.
//
// An alert is recorded once it is sent. So one that fails is due again, and if the
// server dies in between, someone gets it twice.
//
// automatic reports whether the servers rotate a secret by themselves.
func Run(ctx context.Context, st *store.Store, l store.Lease, webhook store.Address, automatic func(store.Address) bool, observe func(ctx context.Context, took time.Duration, ok bool)) (sent int, err error) {
	shapes, err := st.Shapes(ctx)
	if err != nil {
		return 0, err
	}
	last, err := st.Alerts(ctx)
	if err != nil {
		return 0, err
	}
	rotations, err := st.LastRotations(ctx)
	if err != nil {
		return 0, err
	}
	due, forget := plan(shapes, last, rotations, automatic, l.At)
	if len(forget) > 0 {
		if err := st.SaveAlerts(ctx, l, nil, forget); err != nil {
			return 0, err
		}
	}
	if len(due) == 0 {
		return 0, nil
	}
	to, err := Address(ctx, st, webhook)
	if err != nil {
		return 0, err
	}
	for some := range slices.Chunk(due, perMessage) {
		lines, alerts := []string{"Fob: secrets that need attention"}, make([]store.Alert, len(some))
		for i, n := range some {
			lines, alerts[i] = append(lines, n.text), n.alert
		}
		if err := st.Holds(ctx, l); err != nil {
			return sent, err
		}
		if err := post(ctx, to, strings.Join(lines, "\n• "), observe); err != nil {
			return sent, err
		}
		if err := st.SaveAlerts(ctx, l, alerts, nil); err != nil {
			return sent, err
		}
		sent += len(some)
	}
	return sent, nil
}
