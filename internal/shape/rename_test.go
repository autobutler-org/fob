package shape_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/shape"
)

func merge(t *testing.T, r shape.Registered, raw string, full bool) (shape.Registered, shape.Changes) {
	t.Helper()
	s, err := shape.Decode([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	next, changes, err := r.Apply(s, "", full)
	if err != nil {
		t.Fatal(err)
	}
	return next, changes
}

func secrets(text string) string {
	return `{"environments":{"dev":{},"prod":{}},"secrets":{` + text + `}}`
}

func TestRename(t *testing.T) {
	resolves := func(r shape.Registered, name, want string, wantPending bool) {
		t.Helper()
		if got, pending := r.Resolve(name); got != want || pending != wantPending {
			t.Errorf("%s resolves to %s, %v; want %s, %v", name, got, pending, want, wantPending)
		}
	}
	writable := func(r shape.Registered, name string, want error) {
		t.Helper()
		if _, err := r.Writable(name, "dev"); !errors.Is(err, want) {
			t.Errorf("writing %s = %v, want %v", name, err, want)
		}
	}
	const renamed = `"new":{"renamed_from":"old"}`
	r, _ := merge(t, shape.Registered{}, secrets(`"old":{}`), true)

	// From a branch the new name only reads the old value.
	branch, changes := merge(t, r, secrets(renamed), false)
	resolves(branch, "new", "old", true)
	resolves(branch, "old", "old", false)
	writable(branch, "new", shape.ErrRenamePending)
	writable(branch, "old", nil)
	if len(changes.Renamed) != 0 {
		t.Errorf("an add renamed %v", changes.Renamed)
	}

	done, changes := merge(t, branch, secrets(renamed), true)
	if changes.Renamed["new"] != "old" || !changes.Any() || len(changes.Retired) != 0 {
		t.Errorf("main changed %+v", changes)
	}
	resolves(done, "old", "new", false)
	resolves(done, "new", "new", false)
	writable(done, "old", shape.ErrRenamed)
	writable(done, "new", nil)
	again, changes := merge(t, done, secrets(renamed), true)
	if changes.Any() {
		t.Errorf("applied again it changed %+v", changes)
	}
	resolves(again, "old", "new", false)

	// Again, with and without the first name.
	for _, from := range []string{"old", "new"} {
		third, changes := merge(t, done, secrets(`"third":{"renamed_from":"`+from+`"}`), true)
		if changes.Renamed["third"] != "new" {
			t.Errorf("a second rename changed %+v", changes)
		}
		resolves(third, "old", "third", false)
		resolves(third, "new", "third", false)
	}

	// Main goes back.
	back, changes := merge(t, done, secrets(`"old":{}`), true)
	if changes.Renamed["old"] != "new" {
		t.Errorf("going back changed %+v", changes)
	}
	resolves(back, "new", "old", false)
	writable(back, "old", nil)

	// A name that still stands for another secret.
	s, err := shape.Decode([]byte(secrets(`"old":{},"new":{}`)))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := done.Apply(s, "", true); !errors.Is(err, shape.ErrOldName) {
		t.Errorf("declaring both = %v, want ErrOldName", err)
	}
	// An old name that is gone, or never was.
	fresh, changes := merge(t, shape.Registered{}, secrets(renamed), true)
	if len(changes.Renamed) != 0 {
		t.Errorf("a rename from nothing changed %+v", changes)
	}
	resolves(fresh, "new", "new", false)
}

func TestRenameProblems(t *testing.T) {
	for text, want := range map[string]string{
		`"new":{"renamed_from":"old"},"old":{}`:                 "still declared",
		`"a":{"renamed_from":"old"},"b":{"renamed_from":"old"}`: "renamed to a already",
		`"new":{"renamed_from":"Old Name"}`:                     "not a name",
		`"new":{"same_value_ok":"  "}`:                          "needs a reason",
	} {
		if _, err := shape.Decode([]byte(secrets(text))); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s = %v, want it to say %q", text, err, want)
		}
	}
	for _, env := range []string{"previews", "preview-1"} {
		if _, err := shape.Decode([]byte(`{"environments":{"` + env + `":{}}}`)); err == nil || !strings.Contains(err.Error(), "fob env create") {
			t.Errorf("a permanent %s = %v", env, err)
		}
	}
}

func TestPrunable(t *testing.T) {
	r, _ := merge(t, shape.Registered{}, secrets(`"a":{},"b":{},"c":{}`), true)
	r, _ = merge(t, r, secrets(`"a2":{"renamed_from":"a"},"b":{}`), true)
	r, _ = merge(t, r, secrets(`"b":{}`), true) // a, a2 and c are retired; a stands for a2
	next, gone, kept := r.Prune(map[string]bool{"a": true})
	if strings.Join(gone, " ") != "c" || strings.Join(kept, " ") != "a a2" || len(next.Secrets) != 3 {
		t.Errorf("with a read of a, pruned %v and kept %v", gone, kept)
	}
	next, gone, _ = r.Prune(map[string]bool{"b": true})
	if strings.Join(gone, " ") != "a a2 c" || len(next.Secrets) != 1 || len(r.Secrets) != 4 {
		t.Errorf("with no read, pruned %v and left %v", gone, next.Secrets)
	}
}

func TestStatusOverTime(t *testing.T) {
	r, _ := merge(t, shape.Registered{}, secrets(`"db":{"rotate":"30d"},"plain":{},"off":{"not_applicable":{"dev":"x"}}`), true)
	now := time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC)
	days := func(n int) time.Time { return now.AddDate(0, 0, n) }
	for _, tt := range []struct {
		name, secret string
		value        *shape.Value
		want         shape.Status
		due          time.Time
	}{
		{"nothing", "db", nil, shape.StatusUnset, time.Time{}},
		{"half", "db", &shape.Value{Created: days(-90)}, shape.StatusIncomplete, time.Time{}},
		{"fresh", "db", &shape.Value{Fields: 1, Created: days(-29)}, shape.StatusSet, time.Time{}},
		{"overdue", "db", &shape.Value{Fields: 1, Created: days(-34)}, shape.StatusStale, days(-4)},
		{"never rotated", "plain", &shape.Value{Fields: 1, Created: days(-900)}, shape.StatusSet, time.Time{}},
		{"expires late", "plain", &shape.Value{Fields: 1, Created: now, Expires: days(31)}, shape.StatusSet, time.Time{}},
		{"expires soon", "plain", &shape.Value{Fields: 1, Created: now, Expires: days(9)}, shape.StatusExpiring, days(9)},
		{"expired and overdue", "db", &shape.Value{Fields: 1, Created: days(-34), Expires: days(-1)}, shape.StatusExpiring, days(-1)},
		{"not applicable", "off", &shape.Value{Fields: 1}, shape.StatusNotApplicable, time.Time{}},
	} {
		if got, due := r.Status(tt.secret, "dev", tt.value, now); got != tt.want || !due.Equal(tt.due) {
			t.Errorf("%s = %s, %s; want %s, %s", tt.name, got, due, tt.want, tt.due)
		}
	}
}
