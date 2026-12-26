package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/autobutler-org/fob/internal/render"
)

func renderCommand() command {
	const name = "render"
	return command{
		name: name, summary: "Write the deployment files that fob.yaml stands for.",
		about: `Write a file for each environment to the paths that 'render' has in the nearest
fob.yaml: with 'kubernetes', an ExternalSecret for the External Secrets operator,
and with 'systemd', a drop-in that starts a service through 'fob run'. Commit
them. They name secrets and hold no value.

With --check nothing is written, and it exits 1 if a file is not what fob.yaml
stands for. Any change of fob.yaml or of a template needs a new render.

It asks no server and needs no login. A file that it did not write is never
replaced.`,
		setup: func(fs *flag.FlagSet) runner {
			env := fs.String("env", "", "only this `environment`, and not all of them")
			verify := fs.Bool("check", false, "compare the files, and write nothing")
			return func(_ context.Context, _ []string, s streams) int {
				if err := renderFiles(s, *env, *verify); err != nil {
					return fail(s, name, err)
				}
				return 0
			}
		},
	}
}

func renderFiles(s streams, env string, verify bool) error {
	m, err := loadManifest()
	if err != nil {
		return err
	}
	envs := slices.Sorted(maps.Keys(m.Environments))
	if env != "" {
		if _, ok := m.Environments[env]; !ok {
			return fmt.Errorf("--env: %q is not one of the environments in fob.yaml: use one of %s", env, strings.Join(envs, ", "))
		}
		envs = []string{env}
	}
	root, err := os.OpenRoot(m.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var files []render.File
	for _, env := range envs {
		some, err := render.Files(m.Manifest, m.raw, env, root.FS())
		if err != nil {
			return err
		}
		files = append(files, some...)
	}

	var stale, foreign []string
	for _, f := range files {
		shown := filepath.Join(filepath.Dir(m.shown), filepath.FromSlash(f.Path))
		old, err := root.ReadFile(f.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			stale = append(stale, shown+" is missing")
		case err != nil:
			return fmt.Errorf("read %s (check that it is no link to somewhere outside this directory): %w", shown, err)
		case bytes.Equal(old, f.Content):
		default:
			stale = append(stale, shown+" is out of date")
			if !render.Generated(old) {
				foreign = append(foreign, shown)
			}
		}
	}
	switch {
	case verify && len(stale) > 0:
		return fmt.Errorf("%s: run `fob render` and commit the result", strings.Join(stale, "\n"))
	case verify:
		fmt.Fprintf(s.out, "%d files are up to date\n", len(files))
		return nil
	case len(foreign) > 0:
		return fmt.Errorf("fob render did not write %s, so it was left as it is: move it away, or use another path under render in fob.yaml", strings.Join(foreign, ", "))
	}
	for _, f := range files {
		shown := filepath.Join(filepath.Dir(m.shown), filepath.FromSlash(f.Path))
		err := root.MkdirAll(path.Dir(f.Path), 0o755)
		if err == nil {
			err = root.WriteFile(f.Path, f.Content, 0o644)
		}
		if err != nil {
			return fmt.Errorf("write %s (check the permissions there): %w", shown, err)
		}
		fmt.Fprintln(s.out, shown)
	}
	return nil
}
