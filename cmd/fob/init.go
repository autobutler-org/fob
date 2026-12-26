package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/dotenv"
	"github.com/autobutler-org/fob/internal/localfiles"
	"github.com/autobutler-org/fob/internal/manifest"
	"github.com/autobutler-org/fob/internal/store"
)

func initCommand() command {
	const name = "init"
	return command{
		name: name, summary: "Write a fob.yaml, from a .env file if there is one.",
		about: `Write a fob.yaml here. Without --from, it declares the names in .env.example, if
that is here, and no server is asked.

With --from .env, it declares the names in that file, and in .env.example as
ones the application can do without. It registers them as 'fob shape apply'
does, and stores the values in the environment dev on the server. No value gets
into fob.yaml. After that, 'fob run' sets the same variables. The file itself
stays as it is.

From a file that ends in .example, .sample or .template, only the names are used.

If --from stops partway, run the same command again.`,
		env: manifestEnv + projectEnv,
		setup: func(fs *flag.FlagSet) runner {
			from := fs.String("from", "", "the .env `file` to import")
			project := fs.String("project", "", "the `project`; without it, the one in FOB_PROJECT or this directory's name")
			return func(ctx context.Context, _ []string, s streams) int {
				if err := initialize(ctx, s, name, *from, projectOr(*project)); err != nil {
					return fail(s, name, err)
				}
				return 0
			}
		},
	}
}

func initialize(ctx context.Context, s streams, name, from, project string) error {
	if project == "" {
		dir, err := os.Getwd()
		if err != nil {
			return err
		}
		if project = manifest.ProjectName(filepath.Base(dir)); project == "" {
			return errors.New("this directory's name makes no project name: pass --project")
		}
	}
	if !store.ValidName(project) {
		return fmt.Errorf("%q is not a project name: use 1 to 63 lowercase letters, digits, dots, dashes or underscores", project)
	}

	values, example := from, cmp.Or(from, ".env")+".example"
	if slices.Contains([]string{".example", ".sample", ".template"}, filepath.Ext(from)) {
		values, example = "", from
	}
	var imported []dotenv.Variable
	if values != "" {
		if exposed, err := localfiles.Exposed(ctx, values); err != nil {
			fmt.Fprintf(s.err, "fob %s: warning: nobody can tell whether %s was ever committed: %v\n", name, values, err)
		} else if exposed {
			fmt.Fprintf(s.err, "fob %s: warning: %s is in the history of this git repo, so everyone who has the repo can read its values: replace each of them at the service it is for, and run `git rm --cached` on the file\n", name, values)
		}
		var err error
		if imported, err = readDotenv(s, name, values); err != nil {
			return err
		}
		if err := ambiguous(values, imported); err != nil {
			return err
		}
	}
	named, err := readDotenv(s, name, example)
	if err != nil && (example == from || !errors.Is(err, fs.ErrNotExist)) {
		return err
	}
	var variables []manifest.Import
	for _, v := range imported {
		variables = append(variables, manifest.Import{Name: v.Name})
	}
	for _, v := range named {
		if !slices.ContainsFunc(imported, func(have dotenv.Variable) bool { return have.Name == v.Name }) {
			variables = append(variables, manifest.Import{Name: v.Name, Optional: values != ""})
		}
	}

	if err := writeManifest(manifest.Starter(project, variables), values != ""); err != nil {
		return err
	}
	fmt.Fprintf(s.out, "%s declares %d secrets for %s\n", manifest.Name, len(variables), project)
	switch {
	case len(imported) > 0:
		if err := upload(ctx, s, name, imported); err != nil {
			return fmt.Errorf("not every value is stored yet. When this is fixed, run the same command again: %w", err)
		}
		fmt.Fprintf(s.out, "When `fob run -- COMMAND` works, delete %s\n", values)
	case len(variables) > 0:
		fmt.Fprintln(s.out, "Next, run `fob shape apply`, and then `fob run -- COMMAND`, which lists the values to set")
	default:
		fmt.Fprintln(s.out, "Next, add secrets to it, as docs/manifest.md in Fob's repo shows")
	}
	return nil
}

// readDotenv reads the file at path, without the variables that no manifest may
// set.
func readDotenv(s streams, name, path string) ([]dotenv.Variable, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the variables (check the path): %w", err)
	}
	variables, err := dotenv.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: fix these mistakes:\n%w", path, err)
	}
	return slices.DeleteFunc(variables, func(v dotenv.Variable) bool {
		reserved := manifest.Reserved(v.Name)
		if reserved {
			fmt.Fprintf(s.err, "fob %s: warning: %s:%d: %s is left out, because fob.yaml may not set what changes the code that runs: set it another way\n", name, path, v.Line, v.Name)
		}
		return reserved
	}), nil
}

// ambiguous returns an error that names the variables whose value cannot be
// told for certain.
func ambiguous(path string, variables []dotenv.Variable) error {
	var lines []string
	for _, v := range variables {
		if v.Ambiguous {
			lines = append(lines, fmt.Sprintf("  %s:%d: %s", path, v.Line, v.Name))
		}
	}
	if len(lines) == 0 {
		return nil
	}
	return fmt.Errorf("tools that read .env files disagree about these values. Put each in 'single quotes', without variables or escapes in it, or take it out and use `fob set` for it later:\n%s", strings.Join(lines, "\n"))
}

// writeManifest writes a new fob.yaml here. With again, one that is there
// already and is the same will do.
func writeManifest(content []byte, again bool) error {
	f, err := os.OpenFile(manifest.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, fs.ErrExist) {
		if old, readErr := os.ReadFile(manifest.Name); again && readErr == nil && bytes.Equal(old, content) {
			return nil
		}
		return fmt.Errorf("there is another %s here already: run this in another directory, move that file away, or add to it as docs/manifest.md in Fob's repo shows", manifest.Name)
	}
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	return errors.Join(err, f.Close())
}

// upload registers the new fob.yaml and stores what was imported. It replaces no
// value and takes no secret away.
func upload(ctx context.Context, s streams, name string, imported []dotenv.Variable) error {
	found, err := loadManifest()
	if err != nil {
		return err
	}
	c, err := approvedClient(ctx, s, name, found, true)
	if err != nil {
		return err
	}
	registered, err := c.Shape(ctx, found.Project)
	if err != nil && !client.IsStatus(err, http.StatusForbidden) && !client.IsStatus(err, http.StatusNotFound) {
		return err
	}
	// Whoever has `shape: full` would retire these by applying the new file.
	for _, other := range slices.Sorted(maps.Keys(registered.Secrets)) {
		if _, ok := found.Secrets[other]; !ok {
			return fmt.Errorf("the project %s has other secrets already, such as %s: delete fob.yaml and pass --project with a new name, or use the project's own fob.yaml", found.Project, other)
		}
	}
	for env := range registered.Environments {
		if _, ok := found.Environments[env]; !ok {
			return fmt.Errorf("the project %s has other environments already, such as %s: delete fob.yaml and pass --project with a new name, or use the project's own fob.yaml", found.Project, env)
		}
	}

	type write struct {
		at     store.Address
		fields map[string]string
		latest int64
	}
	var writes []write
	for _, v := range imported {
		ref := found.Env[v.Name].Secret
		a := store.Address{Project: ref.Project, Secret: ref.Secret, Environment: manifest.StarterEnv}
		fields, latest, err := existing(ctx, c.Client, a)
		if err != nil {
			return fmt.Errorf("%s: %w", a, err)
		}
		wanted := map[string]string{ref.Field: string(v.Value.Reveal())}
		if maps.Equal(fields, wanted) {
			continue
		}
		if len(fields) > 0 {
			return fmt.Errorf("%s has another value than %s here: use `fob set %s` if the new one is right, or take it out of the file", a, v.Name, a)
		}
		writes = append(writes, write{a, wanted, latest})
	}
	applied, err := c.ApplyShape(ctx, found.Project, found.Shape, commitOf(ctx, found.path, found.raw))
	if err != nil {
		return fmt.Errorf("%s: %w", found.Project, err)
	}
	printApplied(s.out, found.Project, applied)
	for _, w := range writes {
		_, warnings, err := c.Put(ctx, w.at, w.fields, time.Time{}, w.latest)
		if err != nil {
			return fmt.Errorf("%s: %w", w.at, err)
		}
		warn(s, name+": "+w.at.String(), warnings)
	}
	fmt.Fprintf(s.out, "%s: stored %d values in %s\n", found.Project, len(writes), manifest.StarterEnv)
	return nil
}
