package localfiles

import (
	"bytes"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/delivery"
	"github.com/autobutler-org/fob/internal/redact"
)

// copyOf is a working copy and the record that a caller keeps for it.
type copyOf struct {
	*testing.T
	dir    string
	record Record
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	args = append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)
	if out, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// newCopy returns a git repo that ignores what the tests write.
func newCopy(t *testing.T) *copyOf {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := &copyOf{t, dir, Record{}}
	gitIn(t, dir, "init", "-q")
	c.put(".gitignore", ".env*\n/out/\n")
	return c
}

func (c *copyOf) put(name, content string) {
	c.Helper()
	path := filepath.Join(c.dir, name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(content), 0o644)); err != nil {
		c.Fatal(err)
	}
}

func (c *copyOf) want(name, content string, mode fs.FileMode) {
	c.Helper()
	raw, err := os.ReadFile(filepath.Join(c.dir, name))
	if err != nil || string(raw) != content {
		c.Errorf("%s = %q, %v; want %q", name, raw, err, content)
		return
	}
	if info, err := os.Stat(filepath.Join(c.dir, name)); err != nil || info.Mode().Perm() != mode {
		c.Errorf("%s has mode %v, want %v", name, info.Mode(), mode)
	}
}

func (c *copyOf) gone(name string) {
	c.Helper()
	if _, err := os.Lstat(filepath.Join(c.dir, name)); !errors.Is(err, fs.ErrNotExist) {
		c.Errorf("%s is there: %v", name, err)
	}
}

func files(contents map[string]string) []delivery.File {
	var out []delivery.File
	for path, content := range contents {
		out = append(out, delivery.File{Path: path, Mode: 0o600, Content: redact.New([]byte(content))})
	}
	return out
}

func (c *copyOf) sync(o Options, contents map[string]string) (string, error) {
	c.Helper()
	changes, err := Sync(c.Context(), c.dir, c.record, func(r Record) error { c.record = maps.Clone(r); return nil }, files(contents), o)
	var did []string
	for _, change := range changes {
		did = append(did, string(change.Action)+" "+change.Path)
	}
	c.gone(staging)
	return strings.Join(did, ", "), err
}

func (c *copyOf) does(o Options, contents map[string]string, want string) {
	c.Helper()
	if got, err := c.sync(o, contents); err != nil || got != want {
		c.Errorf("sync = %q, %v; want %q", got, err, want)
	}
}

func (c *copyOf) refuses(o Options, contents map[string]string, want string) {
	c.Helper()
	if _, err := c.sync(o, contents); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "canary") {
		c.Errorf("sync = %v, want %q", err, want)
	}
}

func TestSync(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	both := map[string]string{".env": "A='1'\n", "out/deep/key": "k"}
	c.does(Options{DryRun: true}, both, "create .env, create out/deep/key")
	c.gone(".env")
	if len(c.record) != 0 {
		t.Errorf("a dry run is in the record: %v", c.record)
	}
	c.does(Options{}, both, "create .env, create out/deep/key")
	c.want(".env", "A='1'\n", 0o600)
	c.want("out/deep/key", "k", 0o600)
	if info, err := os.Stat(filepath.Join(c.dir, "out")); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("a new directory: %v %v", info, err)
	}
	c.does(Options{}, both, "unchanged .env, unchanged out/deep/key")
	if err := os.Chmod(filepath.Join(c.dir, ".env"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.does(Options{}, both, "update .env, unchanged out/deep/key")
	c.want(".env", "A='1'\n", 0o600)
	both[".env"] = "A='2'\n"
	c.does(Options{}, both, "update .env, unchanged out/deep/key")
	c.want(".env", "A='2'\n", 0o600)

	// A file that somebody changed.
	c.put(".env", "mine")
	c.refuses(Options{}, both, "changed since fob wrote it")
	c.want(".env", "mine", 0o600)
	c.does(Options{Adopt: true}, both, "update .env, unchanged out/deep/key")

	// Entries that are gone.
	c.put("out/deep/key", "mine")
	c.does(Options{DryRun: true}, nil, "delete .env, keep out/deep/key")
	c.want(".env", "A='2'\n", 0o600)
	c.does(Options{}, nil, "delete .env, keep out/deep/key")
	c.gone(".env")
	c.want("out/deep/key", "mine", 0o600)
	c.does(Options{}, nil, "keep out/deep/key")
	if err := os.Remove(filepath.Join(c.dir, "out/deep/key")); err != nil {
		t.Fatal(err)
	}
	c.does(Options{}, nil, "")
	if len(c.record) != 0 {
		t.Errorf("the record has %v", c.record)
	}

	// A file that Fob did not write.
	c.put(".env", "mine")
	c.does(Options{}, nil, "")
	c.refuses(Options{}, map[string]string{".env": "canary", "out/x": "canary"}, "--adopt")
	c.refuses(Options{DryRun: true}, map[string]string{".env": "canary"}, "--adopt")
	c.want(".env", "mine", 0o644)
	c.gone("out/x")
	c.does(Options{Adopt: true}, map[string]string{".env": "new"}, "update .env")
	c.want(".env", "new", 0o600)
}

func TestSyncRefusesPlaces(t *testing.T) {
	c := newCopy(t)
	c.put("tracked.env", "old")
	c.put("sub/x", "")
	gitIn(t, c.dir, "add", "-f", "tracked.env")
	c.put(".gitignore", ".env*\n/out/\ntracked.env\nTRACKED.env\nlink\nlinked\nfile\nnested\ninside\n.github\n")
	outside := t.TempDir()
	for name, to := range map[string]string{"linked": outside, "link": filepath.Join(outside, "x"), "inside": ".git"} {
		if err := os.Symlink(to, filepath.Join(c.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	c.put("file", "")
	c.put("nested/x", "")
	gitIn(t, filepath.Join(c.dir, "nested"), "init", "-q")
	if err := os.MkdirAll(filepath.Join(c.dir, "out", "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	wants := map[string]string{
		"tracked.env": "git rm --cached", "TRACKED.env": "git rm --cached", "plain": ".gitignore", "sub/new": ".gitignore", "nested/new": ".gitignore",
		".git/x": "inside .git", ".GIT/hooks/x": "inside .GIT", "sub/.git/x": "inside .git", ".github/x": "inside .github",
		"../x": "without ..", "out/../../x": "without ..", "/etc/x": "without ..",
		"linked/x": "linked is a symbolic link", "link": "link is a symbolic link", "inside/x": "inside is a symbolic link",
		"file/x": "not a directory", "out/dir": "not a file",
	}
	contents := map[string]string{".env": "canary"}
	for name := range wants {
		contents[name] = "canary"
	}
	// All of them are reported at once.
	for _, adopt := range []bool{false, true} {
		_, err := c.sync(Options{Adopt: adopt}, contents)
		if err == nil || strings.Contains(err.Error(), "canary") {
			t.Fatalf("sync = %v", err)
		}
		lines := strings.Split(err.Error(), "\n")
		if len(lines) != len(wants) {
			t.Errorf("%d problems, want %d", len(lines), len(wants))
		}
		for name, want := range wants {
			if !slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, name+": ") && strings.Contains(line, want) }) {
				t.Errorf("%s is not refused with %q:\n%v", name, want, err)
			}
		}
	}
	c.gone(".env")
	c.want("tracked.env", "old", 0o644)
	if left, err := os.ReadDir(outside); err != nil || len(left) > 0 {
		t.Errorf("outside: %v %v", left, err)
	}

	// Variables that point git elsewhere do not count, as in a git hook.
	t.Setenv("GIT_DIR", filepath.Join(newCopy(t).dir, ".git"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(t.TempDir(), "none"))
	c.refuses(Options{Adopt: true}, map[string]string{"tracked.env": "x"}, "git rm --cached")
	// Without git, nobody can tell.
	t.Setenv("PATH", t.TempDir())
	c.refuses(Options{}, map[string]string{".env": "x"}, "installed")

	// Outside a git repo nothing can be committed.
	free := &copyOf{t, resolved(t, t.TempDir()), Record{}}
	free.does(Options{}, map[string]string{"plain": "x"}, "create plain")
}

func resolved(t *testing.T, dir string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// TestInterrupted: whatever a sync got to, the old file or the new one is there
// in full, git sees nothing, and the next sync carries on.
func TestInterrupted(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.does(Options{}, map[string]string{".env": "old"}, "create .env")

	// Before the file is moved into place.
	before := maps.Clone(c.record)
	during := Record{".env": {before[".env"][0], hashOf([]byte("new"))}}
	c.record = during
	c.put(staging+"/.gitignore", "*\n")
	c.put(staging+"/new", "ne")
	c.want(".env", "old", 0o600)
	if out, err := exec.CommandContext(t.Context(), "git", "-C", c.dir, "status", "--porcelain", "-uall").Output(); err != nil || strings.Contains(string(out), staging) {
		t.Errorf("git sees %s %v", out, err)
	}
	c.does(Options{}, map[string]string{".env": "new"}, "update .env")
	c.want(".env", "new", 0o600)
	// After it.
	c.record = during
	c.does(Options{}, map[string]string{".env": "newer"}, "update .env")

	// The record is written first: if it cannot be, nothing is touched.
	broken := func(Record) error { return errors.New("no space") }
	if _, err := Sync(t.Context(), c.dir, c.record, broken, files(map[string]string{".env": "x"}), Options{}); err == nil {
		t.Error("a sync without a record")
	}
	c.want(".env", "newer", 0o600)

	// A directory of that name with something else in it is not Fob's to empty.
	c.put(staging+"/mine", "mine")
	if _, err := Sync(t.Context(), c.dir, c.record, func(Record) error { return nil }, files(map[string]string{".env": "x"}), Options{}); err == nil || !strings.Contains(err.Error(), "move away") {
		t.Errorf("%v", err)
	}
	c.want(staging+"/mine", "mine", 0o644)
	c.want(".env", "newer", 0o600)
}

// TestReplacedInOneStep reads a file all the while it is replaced.
func TestReplacedInOneStep(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	contents := [][]byte{bytes.Repeat([]byte("a"), 1<<20), bytes.Repeat([]byte("b"), 1<<20)}
	c.does(Options{}, map[string]string{".env": string(contents[0])}, "create .env")
	done, bad := make(chan struct{}), make(chan int, 1)
	go func() {
		defer close(bad)
		for {
			select {
			case <-done:
				return
			default:
			}
			raw, err := os.ReadFile(filepath.Join(c.dir, ".env"))
			if err != nil || !slices.ContainsFunc(contents, func(want []byte) bool { return bytes.Equal(raw, want) }) {
				bad <- len(raw)
				return
			}
		}
	}()
	for i := range 20 {
		c.does(Options{}, map[string]string{".env": string(contents[(i+1)%2])}, "update .env")
	}
	close(done)
	if n, ok := <-bad; ok {
		t.Errorf("a reader saw %d bytes", n)
	}
}

func TestExposed(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	for _, name := range []string{".env", ".env.old", ".env.never"} {
		c.put(name, "x")
	}
	gitIn(t, c.dir, "add", "-f", ".env", ".env.old")
	check := func(name string, want bool) {
		t.Helper()
		if got, err := Exposed(t.Context(), filepath.Join(c.dir, name)); err != nil || got != want {
			t.Errorf("%s = %v, %v", name, got, err)
		}
	}
	check(".env", true)
	gitIn(t, c.dir, "commit", "-qm", "x")
	gitIn(t, c.dir, "rm", "-q", "--cached", ".env.old")
	gitIn(t, c.dir, "commit", "-qm", "y")
	check(".env.old", true)
	check(".env.never", false)
	other := &copyOf{t, t.TempDir(), nil}
	other.put(".env", "x")
	if got, err := Exposed(t.Context(), filepath.Join(other.dir, ".env")); err != nil || got {
		t.Errorf("outside a repo = %v, %v", got, err)
	}
}
