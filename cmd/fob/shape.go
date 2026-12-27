package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/manifest"
	"github.com/autobutler-org/fob/internal/shape"
)

const manifestEnv = `  FOB_SERVER
      The server's address, in place of the one in fob.yaml.
  FOB_TOKEN
      A session token to use in place of the login 'fob login' keeps. It needs
      FOB_SERVER.
  FOB_CA_FILE
      A PEM file of certificate authorities to trust besides the system's.`

func shapeApplyCommand() command {
	const name = "shape apply"
	return command{
		name: name, summary: "Register the secrets that fob.yaml declares.",
		about: `Upload the environments and secrets of fob.yaml, so that the server can check
what is written against them. No value is sent, because the file has none. The
nearest fob.yaml is used, from this directory up to the top of the git repo.

With 'shape: add' in your role this only adds: a secret that is missing from
fob.yaml stays, and one that is registered with another declaration is refused.
With 'shape: full', which is for the main branch, declarations are replaced and
a secret that is missing is retired: still readable, no longer writable. One that
says renamed_from gets the values of its old name, which reads the same from then
on.

A person has to approve fob.yaml first: see 'fob trust'.`,
		env: manifestEnv,
		setup: func(fs *flag.FlagSet) runner {
			asJSON := jsonFlag(fs)
			return func(ctx context.Context, _ []string, s streams) int {
				if err := applyShape(ctx, s, name, *asJSON); err != nil {
					return fail(s, name, err)
				}
				return 0
			}
		},
	}
}

// foundManifest is the fob.yaml that commands use.
type foundManifest struct {
	manifest.Manifest
	raw []byte
	// dir is its directory, without links. shown is its path for messages.
	dir, path, shown string
}

func loadManifest() (foundManifest, error) {
	fail := func(err error) (foundManifest, error) { return foundManifest{}, err }
	dir, err := os.Getwd()
	if err != nil {
		return fail(err)
	}
	path, err := findManifest(dir)
	if err != nil {
		return fail(err)
	}
	return readManifest(dir, path)
}

// readManifest reads the manifest at path. Messages show it as seen from dir.
func readManifest(dir, path string) (foundManifest, error) {
	fail := func(err error) (foundManifest, error) { return foundManifest{}, err }
	raw, err := os.ReadFile(path)
	if err != nil {
		return fail(err)
	}
	real, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return fail(err)
	}
	shown := path
	if short, err := filepath.Rel(dir, path); err == nil {
		shown = short
	}
	m, err := manifest.Parse(shown, raw)
	if err != nil {
		return fail(fmt.Errorf("fix these mistakes:\n%w", err))
	}
	return foundManifest{m, raw, real, path, shown}, nil
}

func applyShape(ctx context.Context, s streams, name string, asJSON bool) error {
	m, err := loadManifest()
	if err != nil {
		return err
	}
	for _, warning := range m.Warnings {
		fmt.Fprintf(s.err, "fob %s: warning: %s\n", name, warning)
	}
	c, err := approvedClient(ctx, s, name, m, true)
	if err != nil {
		return err
	}
	applied, err := c.ApplyShape(ctx, m.Project, m.Shape, commitOf(ctx, m.path, m.raw))
	if client.IsStatus(err, http.StatusConflict) {
		// The answer names nothing. Whoever may apply may also see the names.
		if registered, readErr := c.Shape(ctx, m.Project); readErr == nil {
			if names := differing(m.Shape, registered); len(names) > 0 {
				return fmt.Errorf("%s: %s: %w", m.Project, strings.Join(names, ", "), err)
			}
		}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", m.Project, err)
	}
	if asJSON {
		return printJSON(s.out, applied)
	}
	printApplied(s.out, m.Project, applied)
	return nil
}

var errNoManifest = errors.New("there is no fob.yaml here or above in this git repo: run this where it is, or write one as docs/manifest.md shows")

// findManifest returns the nearest fob.yaml from dir up to the top of its git
// repo. Outside one it looks only in dir, so that nobody else's file is used.
func findManifest(dir string) (string, error) {
	exists := func(parts ...string) bool {
		_, err := os.Stat(filepath.Join(parts...))
		return err == nil
	}
	found := ""
	for at := dir; ; at = filepath.Dir(at) {
		if found == "" && exists(at, manifest.Name) {
			found = filepath.Join(at, manifest.Name)
		}
		inRepo := exists(at, ".git")
		if found != "" && (inRepo || at == dir) {
			return found, nil
		}
		if inRepo || at == filepath.Dir(at) {
			return "", errNoManifest
		}
	}
}

// commitOf returns the commit that is checked out if it has the manifest just
// as it is on disk, and "" if not or if there is no way to tell.
func commitOf(ctx context.Context, path string, raw []byte) string {
	git := func(args ...string) []byte {
		out, err := exec.CommandContext(ctx, "git", append([]string{"-C", filepath.Dir(path)}, args...)...).Output()
		if err != nil {
			return nil
		}
		return out
	}
	head := strings.TrimSpace(string(git("rev-parse", "--verify", "HEAD")))
	if head == "" || !bytes.Equal(git("cat-file", "blob", head+":./"+manifest.Name), raw) {
		return ""
	}
	return head
}

// differing names what s and the registered shape declare differently.
func differing(s shape.Shape, registered client.Shape) []string {
	var names []string
	for _, env := range slices.Sorted(maps.Keys(s.Environments)) {
		if old, ok := registered.Environments[env]; ok && old != s.Environments[env] {
			names = append(names, "environment "+env)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(s.Secrets)) {
		if old, ok := registered.Secrets[name]; ok && !old.Same(s.Secrets[name]) {
			names = append(names, name)
		}
	}
	return names
}

func printApplied(w io.Writer, project string, applied client.AppliedShape) {
	if !applied.Any() {
		fmt.Fprintf(w, "%s: no secret changed\n", project)
	}
	for _, group := range []struct {
		verb  string
		names []string
	}{{"added", applied.Added}, {"changed", applied.Changed}} {
		for _, name := range group.names {
			secret := applied.Shape.Secrets[name]
			fmt.Fprintf(w, "%s: %s %s (%s)\n", project, group.verb, name, strings.Join(slices.Sorted(maps.Keys(secret.Fields)), ", "))
			var unset []string
			for _, env := range slices.Sorted(maps.Keys(secret.Values)) {
				if secret.Values[env] == shape.StatusUnset {
					unset = append(unset, env)
				}
			}
			if len(unset) > 0 {
				fmt.Fprintf(w, "  unset in: %s\n", strings.Join(unset, ", "))
			}
		}
	}
	for _, name := range applied.Added {
		if secret := applied.Shape.Secrets[name]; secret.State == shape.Proposed && applied.Shape.Secrets[secret.RenamedFrom].State != "" {
			fmt.Fprintf(w, "%s: %s reads as %s until the main branch applies the rename\n", project, name, secret.RenamedFrom)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(applied.Renamed)) {
		fmt.Fprintf(w, "%s: renamed %s to %s: the old name reads the same and cannot be written\n", project, applied.Renamed[name], name)
	}
	for _, name := range applied.Retired {
		fmt.Fprintf(w, "%s: retired %s: it can be read and not written\n", project, name)
	}
	for _, name := range applied.StillRetired {
		fmt.Fprintf(w, "%s: %s stays retired: only the main branch can bring it back\n", project, name)
	}
}
