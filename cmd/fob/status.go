package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/manifest"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

// errNoProject is a mistake in how the command was called.
var errNoProject = errors.New("no project: pass --project, set FOB_PROJECT, or run this where fob.yaml is")

// projectCommand is a command that works on one project: that of --project or
// FOB_PROJECT, or else of the nearest fob.yaml, which a person has to approve. f
// gets only a project when no fob.yaml was read.
func projectCommand(c command, setup func(fs *flag.FlagSet) func(ctx context.Context, s streams, args []string, m manifest.Manifest) (func(*client.Client) error, error)) command {
	c.env = manifestEnv + `
  FOB_PROJECT
      The project, in place of the one in fob.yaml.`
	c.setup = func(fs *flag.FlagSet) runner {
		project := fs.String("project", "", "the `project`, in place of the one in fob.yaml")
		f := setup(fs)
		return func(ctx context.Context, args []string, s streams) int {
			m := foundManifest{Manifest: manifest.Manifest{Project: projectOr(*project)}}
			inRepo := m.Project == ""
			if inRepo {
				var err error
				if m, err = loadManifest(); errors.Is(err, errNoManifest) {
					return usageError(s, c.name, errNoProject.Error())
				} else if err != nil {
					return fail(s, c.name, err)
				}
			}
			if !store.ValidName(m.Project) {
				return usageError(s, c.name, fmt.Sprintf("%q is not a project name", m.Project))
			}
			do, err := f(ctx, s, args, m.Manifest)
			if err != nil {
				return usageError(s, c.name, err.Error())
			}
			var api session
			if inRepo {
				api, err = approvedClient(ctx, s, c.name, m, true)
			} else {
				api, err = newClientFor("")
			}
			if err == nil {
				err = do(api.Client)
			}
			if err != nil {
				return fail(s, c.name, fmt.Errorf("%s: %w", m.Project, err))
			}
			return 0
		}
	}
	return c
}

func statusCommand() command {
	return projectCommand(command{
		name: "status", summary: "Show which secrets are set in which environments.",
		about: `Print every secret of the project by environment, as far as your role may see.
No value is shown.

  set          every declared field has a value
  unset        it has no value
  incomplete   some declared fields have no value
  expires in   it stops working within 30 days, or has already
  stale        its rotation is overdue
  n/a          fob.yaml says this environment has no use for it`,
	}, func(fs *flag.FlagSet) func(context.Context, streams, []string, manifest.Manifest) (func(*client.Client) error, error) {
		asJSON := jsonFlag(fs)
		return func(ctx context.Context, s streams, _ []string, m manifest.Manifest) (func(*client.Client) error, error) {
			return func(c *client.Client) error {
				registered, err := c.Shape(ctx, m.Project)
				if err != nil {
					return err
				}
				if *asJSON {
					return printJSON(s.out, registered)
				}
				return printStatus(s.out, registered, time.Now())
			}, nil
		}
	})
}

// columns orders the environments: open ones, protected ones, previews.
func columns(s client.Shape) []string {
	rank := func(env string) int {
		if _, ok := s.Previews[env]; ok {
			return 2
		}
		if s.Environments[env].Protected {
			return 1
		}
		return 0
	}
	envs := slices.AppendSeq(slices.Collect(maps.Keys(s.Environments)), maps.Keys(s.Previews))
	return slices.SortedFunc(slices.Values(envs), func(a, b string) int {
		return cmp.Or(rank(a)-rank(b), strings.Compare(a, b))
	})
}

func printStatus(out io.Writer, s client.Shape, now time.Time) error {
	header, proposed := s.Project, 0
	for _, secret := range s.Secrets {
		if secret.State == shape.Proposed {
			proposed++
		}
	}
	if s.Commit != "" {
		header += "  shape " + s.Commit[:min(7, len(s.Commit))]
	}
	switch {
	case proposed == 1:
		header += ", 1 secret not on main yet"
	case proposed > 1:
		header += fmt.Sprintf(", %d secrets not on main yet", proposed)
	}
	fmt.Fprintf(out, "%s\n\n", header)

	envs := columns(s)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "SECRET\t%s\n", strings.Join(envs, "\t"))
	var notes []string
	note := func(format string, args ...any) { notes = append(notes, fmt.Sprintf(format, args...)) }
	for _, name := range slices.Sorted(maps.Keys(s.Secrets)) {
		secret := s.Secrets[name]
		switch {
		case secret.RenamedTo != "":
			note("%s is an old name of %s: it reads the same and cannot be written, until 'fob shape prune' deletes it", name, secret.RenamedTo)
			continue
		case secret.State == shape.Retired:
			note("%s is retired: it can be read and not written, until 'fob shape prune' deletes it", name)
			continue
		case secret.State == shape.Proposed && secret.RenamedFrom != "":
			note("%s was %s: write it by that name until the main branch applies the rename", name, secret.RenamedFrom)
		}
		row := []string{name}
		for _, env := range envs {
			row = append(row, describeStatus(secret, env, now))
		}
		fmt.Fprintln(w, strings.Join(row, "\t"))
		for _, env := range slices.Sorted(maps.Keys(secret.NotApplicable)) {
			note("%s is n/a in %s: %s", name, env, secret.NotApplicable[env])
		}
		for _, env := range slices.Sorted(maps.Keys(secret.SameAs)) {
			note("%s has the same value in %s as in %s: use a value of its own, or give the reason in fob.yaml as same_value_ok", name, env, strings.Join(secret.SameAs[env], ", "))
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(notes) > 0 {
		fmt.Fprintf(out, "\n%s\n", strings.Join(notes, "\n"))
	}
	return nil
}

func describeStatus(secret client.ShapeSecret, env string, now time.Time) string {
	status, ok := secret.Values[env]
	due := secret.Due[env]
	switch {
	case !ok:
		return "-" // not for this role to see
	case status == shape.StatusUnset && secret.Required != nil && !*secret.Required:
		return "unset (optional)"
	case status == shape.StatusExpiring && due.Before(now):
		return "expired " + period(now.Sub(due)) + " ago"
	case status == shape.StatusExpiring:
		return "expires in " + period(due.Sub(now))
	case status == shape.StatusStale:
		return "stale: rotation " + period(now.Sub(due)) + " overdue"
	}
	return string(status)
}

// period is a length of time in whole days, or in hours when it is short.
func period(d time.Duration) string {
	if hours := int(d.Hours()); hours < 48 {
		return fmt.Sprintf("%dh", hours)
	}
	return fmt.Sprintf("%dd", int(d.Hours())/24)
}

func shapePruneCommand() command {
	return projectCommand(command{
		name: "shape prune", summary: "Delete retired secrets that nobody reads any more.",
		about: `Delete the retired secrets of the project, and the old names of renamed ones, that
nobody has read for 7 days. Their values are erased in every environment and
cannot be recovered. The others stay, and the last reader of each is shown.

It needs 'shape: full' in your role. Deleting a secret here does not revoke it at
the service it is for.`,
	}, func(fs *flag.FlagSet) func(context.Context, streams, []string, manifest.Manifest) (func(*client.Client) error, error) {
		yes, asJSON := fs.Bool("yes", false, "do not ask first"), jsonFlag(fs)
		return func(ctx context.Context, s streams, _ []string, m manifest.Manifest) (func(*client.Client) error, error) {
			return func(c *client.Client) error {
				if !*yes {
					if err := confirmErasing(ctx, s, "Erase the retired secrets of "+m.Project+" that nobody has read for 7 days?", "it cannot be undone"); err != nil {
						return err
					}
				}
				done, err := c.PruneShape(ctx, m.Project)
				if err != nil {
					return err
				}
				if *asJSON {
					return printJSON(s.out, done)
				}
				if len(done.Pruned)+len(done.Kept) == 0 {
					fmt.Fprintf(s.out, "%s: no secret is retired\n", m.Project)
				}
				for _, p := range done.Pruned {
					switch {
					case p.RenamedTo != "":
						fmt.Fprintf(s.out, "%s: deleted %s, the old name of %s\n", m.Project, p.Secret, p.RenamedTo)
					case p.Owner != "":
						fmt.Fprintf(s.out, "%s: deleted %s. If it still works at the service it was for, %s, its owner, should revoke it there\n", m.Project, p.Secret, p.Owner)
					default:
						fmt.Fprintf(s.out, "%s: deleted %s. If it still works at the service it was for, revoke it there\n", m.Project, p.Secret)
					}
				}
				for _, k := range done.Kept {
					fmt.Fprintf(s.out, "%s: kept %s: %s read it in %s at %s\n", m.Project, k.Secret, k.Reader, k.Environment, k.ReadAt.UTC().Format(time.RFC3339))
				}
				return nil
			}, nil
		}
	})
}

// confirmErasing asks a yes-or-no question on a terminal. Elsewhere it fails and
// says to pass --yes, because of why.
func confirmErasing(ctx context.Context, s streams, question, why string) error {
	if s.tty == nil {
		return errors.New(why + ": pass --yes as well")
	}
	if !s.confirm(ctx, question) {
		return errors.New("nothing was erased: run this again and type y to go ahead")
	}
	return nil
}

func envListCommand() command {
	return projectCommand(command{
		name: "env ls", summary: "List a project's environments.",
		about: "List the environments that your role may see something in.",
	}, func(fs *flag.FlagSet) func(context.Context, streams, []string, manifest.Manifest) (func(*client.Client) error, error) {
		asJSON := jsonFlag(fs)
		return func(ctx context.Context, s streams, _ []string, m manifest.Manifest) (func(*client.Client) error, error) {
			return func(c *client.Client) error {
				list, err := c.Environments(ctx, m.Project)
				if err != nil {
					return err
				}
				if *asJSON {
					return printJSON(s.out, list)
				}
				w := tabwriter.NewWriter(s.out, 0, 0, 2, ' ', 0)
				fmt.Fprintln(w, "ENVIRONMENT\tKIND")
				for _, env := range list {
					kind := "permanent"
					if env.Protected {
						kind = "permanent, protected"
					}
					if env.Preview != nil {
						kind = "preview of " + env.Preview.From + ", until " + env.Preview.Expires.UTC().Format(time.RFC3339)
					}
					fmt.Fprintf(w, "%s\t%s\n", env.Name, kind)
				}
				return w.Flush()
			}, nil
		}
	})
}

func envCreateCommand() command {
	return projectCommand(command{
		name: "env create", args: "<name>", summary: "Make a temporary environment.",
		about: `Make an environment with every secret of the project, and delete it with its
values when its time is up. The name starts with preview-. A secret that fob.yaml
marks 'generate: random' gets a fresh value, and the others are unset. The
not_applicable markers are those of --from.

It needs 'write' on the environment group previews, which all of these form. A
permanent environment is a line in fob.yaml.`,
	}, func(fs *flag.FlagSet) func(context.Context, streams, []string, manifest.Manifest) (func(*client.Client) error, error) {
		from := fs.String("from", "", "the `environment` to follow; if left out, default_env of fob.yaml")
		ttl := fs.String("ttl", "7d", "how long it lasts, as a `number` of hours or days up to 30d")
		copyValues := fs.Bool("copy", false, "copy the values of --from, which cannot be a protected environment")
		return func(ctx context.Context, s streams, args []string, m manifest.Manifest) (func(*client.Client) error, error) {
			source := cmp.Or(*from, m.DefaultEnv)
			if source == "" {
				return nil, errors.New("missing --from: name the environment to follow, such as dev")
			}
			if !shape.IsPreview(args[0]) || !store.ValidName(args[0]) {
				return nil, fmt.Errorf("%q is not the name of a preview environment: use one that starts with preview-, such as preview-482", args[0])
			}
			if d, ok := shape.ParsePeriod(*ttl); !ok || d > store.MaxPreviewTTL || d == 0 {
				return nil, fmt.Errorf("--ttl %q: use a number of hours or days, such as 12h or 7d, up to 30d", *ttl)
			}
			return func(c *client.Client) error {
				made, err := c.CreatePreview(ctx, m.Project, args[0], source, *ttl, *copyValues)
				if err != nil {
					return err
				}
				fmt.Fprintf(s.err, "%s follows %s until %s.\n", made.Name, made.Preview.From, made.Preview.Expires.UTC().Format(time.RFC3339))
				registered, err := c.Shape(ctx, m.Project)
				if err != nil {
					return err
				}
				return printStatus(s.out, registered, time.Now())
			}, nil
		}
	})
}

func envRemoveCommand() command {
	return projectCommand(command{
		name: "env rm", args: "<name>", summary: "Delete a temporary environment.",
		about: `Delete an environment that 'fob env create' made, with every value in it. They
cannot be recovered. It needs 'write' on the environment group previews.`,
	}, func(*flag.FlagSet) func(context.Context, streams, []string, manifest.Manifest) (func(*client.Client) error, error) {
		return func(ctx context.Context, s streams, args []string, m manifest.Manifest) (func(*client.Client) error, error) {
			return func(c *client.Client) error {
				if err := c.DeletePreview(ctx, m.Project, args[0]); err != nil {
					return fmt.Errorf("%s: %w", args[0], err)
				}
				fmt.Fprintf(s.out, "%s: deleted %s and its values\n", m.Project, args[0])
				return nil
			}, nil
		}
	})
}
