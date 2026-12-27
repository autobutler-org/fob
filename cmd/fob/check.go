package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/delivery"
	"github.com/autobutler-org/fob/internal/manifest"
	"github.com/autobutler-org/fob/internal/shape"
)

// errNotDeployable goes with a report that says why.
var errNotDeployable = errors.New("do not deploy: fix what is listed, then run this again")

// checkOptions are the flags of `fob check`.
type checkOptions struct {
	env     string
	allEnvs bool
	all     bool
	within  time.Duration
	asJSON  bool
}

func checkCommand() command {
	const name = "check"
	return command{
		name: name, summary: "Check that a deployment will find its secrets.",
		about: `Ask the server about every secret that the nearest fob.yaml declares or uses,
before a deployment. It exits 1 and lists each one that is required and

  is unset or incomplete, or not in the registered shape
  has expired, or will within --within
  may not be read by a role that the project's workloads have in that environment

with its owner and the commands that fix it. The roles are those in the server
config for an issuer's tokens, so a job that may only check finds out what the
pods it deploys may read.

It needs only 'check' in your role, and no value is sent. An overdue rotation, and
a GitHub workflow that reads secrets.NAME for a variable of fob.yaml, are
warnings.

With --all-envs it prints a table of every environment. That is for pull
requests: it exits 1 only for mistakes in fob.yaml itself, or if it cannot ask.`,
		env: deliveryEnv,
		setup: func(fs *flag.FlagSet) runner {
			var o checkOptions
			fs.StringVar(&o.env, "env", "", "the `environment`; without it, the one in FOB_ENV or default_env")
			fs.BoolVar(&o.allEnvs, "all-envs", false, "show every environment, and fail only for mistakes in fob.yaml")
			fs.BoolVar(&o.all, "all", false, "check every fob.yaml that git tracks in this repo")
			within := fs.String("within", "3d", "how soon a value may not expire, as a `number` of hours or days")
			fs.BoolVar(&o.asJSON, "json", false, "print JSON")
			return func(ctx context.Context, _ []string, s streams) int {
				var ok bool
				if o.within, ok = shape.ParsePeriod(*within); !ok {
					return usageError(s, name, fmt.Sprintf("--within %q: use a number of hours or days, such as 12h or 3d", *within))
				}
				if o.env != "" && o.allEnvs {
					return usageError(s, name, "use either --env or --all-envs")
				}
				if err := check(ctx, s, name, o); err != nil {
					return fail(s, name, err)
				}
				return 0
			}
		},
	}
}

// checked is what `fob check --json` prints.
type checked struct {
	// OK is false if any of the reports has a problem.
	OK       bool              `json:"ok"`
	Reports  []delivery.Report `json:"reports"`
	Warnings []string          `json:"warnings"`
}

func check(ctx context.Context, s streams, name string, o checkOptions) error {
	manifests, err := manifestsToCheck(ctx, o.all)
	if err != nil {
		return err
	}
	now := time.Now()
	out := checked{OK: true, Reports: []delivery.Report{}, Warnings: []string{}}
	found := false
	for _, m := range manifests {
		out.Warnings = append(out.Warnings, m.Warnings...)
		inWorkflows, err := workflowWarnings(m)
		if err != nil {
			return err
		}
		out.Warnings = append(out.Warnings, inWorkflows...)
		envs := slices.Sorted(maps.Keys(m.Environments))
		if !o.allEnvs {
			if _, ok := m.Environments[o.env]; o.all && o.env != "" && !ok {
				out.Warnings = append(out.Warnings, fmt.Sprintf("%s has no environment %s, so it was not checked", m.shown, o.env))
				continue
			}
			env, err := delivery.Environment(m.Manifest, o.env, os.Getenv("FOB_ENV"))
			if err != nil {
				return fmt.Errorf("%s: %w", m.shown, err)
			}
			envs = []string{env}
		}
		found = true
		reports, err := reportsOf(ctx, s, name, m, envs, o.within, now)
		if err != nil {
			return err
		}
		if !o.asJSON && o.allEnvs {
			if err := printTable(s.out, m.Manifest, reports, now); err != nil {
				return err
			}
		}
		for _, report := range reports {
			out.OK = out.OK && len(report.Problems) == 0
			if !o.asJSON {
				printReport(s.out, report)
			}
		}
		out.Reports = append(out.Reports, reports...)
	}
	if !found {
		return fmt.Errorf("no fob.yaml here has the environment %q: check --env", o.env)
	}
	if o.asJSON {
		if err := printJSON(s.out, out); err != nil {
			return err
		}
	} else {
		warn(s, name, out.Warnings)
	}
	if !out.OK && !o.allEnvs {
		return errNotDeployable
	}
	return nil
}

func reportsOf(ctx context.Context, s streams, name string, m foundManifest, envs []string, within time.Duration, now time.Time) ([]delivery.Report, error) {
	asks := slices.ContainsFunc(envs, func(env string) bool { return len(delivery.Declared(m.Manifest, env)) > 0 })
	api, err := approvedClient(ctx, s, name, m, asks)
	if err != nil {
		return nil, err
	}
	reports := make([]delivery.Report, len(envs))
	for i, env := range envs {
		if reports[i], err = delivery.Check(ctx, api, m.Manifest, env, within, now); err != nil {
			return nil, err
		}
	}
	return reports, nil
}

// manifestsToCheck returns the nearest manifest, or all that git tracks in this
// repo. The mistakes in all of them are one error.
func manifestsToCheck(ctx context.Context, all bool) ([]foundManifest, error) {
	if !all {
		m, err := loadManifest()
		return []foundManifest{m}, err
	}
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	top := repoTop(dir)
	if top == "" {
		return nil, errors.New("--all looks in a git repo, and this is none: run it inside one, or leave --all out")
	}
	listed, err := exec.CommandContext(ctx, "git", "-C", top, "ls-files", "-z", "--", ":(top,glob)**/"+manifest.Name).Output()
	if err != nil {
		return nil, fmt.Errorf("list the files that git tracks (check that git is installed and `git status` works here): %w", err)
	}
	var found []foundManifest
	var errs error
	for path := range strings.SplitSeq(strings.TrimRight(string(listed), "\x00"), "\x00") {
		if path == "" {
			return nil, errors.New("git tracks no fob.yaml in this repo: run `git add` on it first, or leave --all out")
		}
		m, err := readManifest(dir, filepath.Join(top, filepath.FromSlash(path)))
		found, errs = append(found, m), errors.Join(errs, err)
	}
	return found, errs
}

// repoTop returns the top of the git repo that dir is in, or "".
func repoTop(dir string) string {
	for at := dir; ; at = filepath.Dir(at) {
		if _, err := os.Stat(filepath.Join(at, ".git")); err == nil {
			return at
		}
		if at == filepath.Dir(at) {
			return ""
		}
	}
}

func workflowWarnings(m foundManifest) ([]string, error) {
	top := repoTop(m.dir)
	if top == "" {
		return nil, nil
	}
	root, err := os.OpenRoot(top)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return delivery.Workflows(root.FS(), m.Manifest)
}

func printTable(out io.Writer, m manifest.Manifest, reports []delivery.Report, now time.Time) error {
	rows, order := map[string][]string{}, []string{}
	header := []string{"SECRET"}
	for i, report := range reports {
		header = append(header, report.Environment)
		for _, state := range report.Secrets {
			name := state.Secret
			if state.Project != m.Project {
				name = state.Project + "/" + name
			}
			if rows[name] == nil {
				rows[name] = slices.Repeat([]string{string(shape.StatusNotApplicable)}, len(reports))
				order = append(order, name)
			}
			rows[name][i] = describeState(state, now)
		}
	}
	slices.Sort(order)
	fmt.Fprintf(out, "%s\n\n", m.Project)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, strings.Join(header, "\t"))
	for _, name := range order {
		fmt.Fprintln(w, name+"\t"+strings.Join(rows[name], "\t"))
	}
	fmt.Fprintln(w)
	return w.Flush()
}

func describeState(state delivery.State, now time.Time) string {
	switch {
	case state.Status == client.CheckDenied:
		return "-" // not for this role to see
	case state.Status == client.CheckUndeclared:
		return "not registered"
	case state.Status == shape.StatusUnset && state.Optional:
		return "unset (optional)"
	case state.Status == shape.StatusExpiring && state.Expires != nil && state.Expires.Before(now):
		return "expired"
	case state.Status == shape.StatusExpiring && state.Expires != nil:
		return "expires in " + delivery.Days(state.Expires.Sub(now))
	}
	return string(state.Status)
}

func printReport(out io.Writer, r delivery.Report) {
	switch n := len(r.Problems); n {
	case 0:
		fmt.Fprintf(out, "%s can be deployed to %s\n", r.Project, r.Environment)
	case 1:
		fmt.Fprintf(out, "%s cannot be deployed to %s: 1 problem\n", r.Project, r.Environment)
	default:
		fmt.Fprintf(out, "%s cannot be deployed to %s: %d problems\n", r.Project, r.Environment, n)
	}
	show := func(prefix string, found delivery.Finding) {
		fmt.Fprintf(out, "  %s%s: %s\n", prefix, found.Secret, found.Problem)
		if len(found.NeededBy) > 0 {
			fmt.Fprintf(out, "    needed by: %s\n", strings.Join(found.NeededBy, ", "))
		}
		if found.Owner != "" {
			fmt.Fprintf(out, "    owner:     %s\n", found.Owner)
		}
		for _, fix := range found.Fix {
			fmt.Fprintf(out, "    fix:       %s\n", fix)
		}
	}
	for _, problem := range r.Problems {
		show("", problem)
	}
	for _, warning := range r.Warnings {
		show("warning: ", warning)
	}
	if len(r.Secrets) > 0 && len(r.Workloads) == 0 {
		fmt.Fprintf(out, "  note: no role in the server config is for a workload that reads %s in %s, so whether one could was not checked\n", r.Project, r.Environment)
	}
}
