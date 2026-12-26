package delivery

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/manifest"
	"github.com/autobutler-org/fob/internal/shape"
)

// Checker is what Check asks a server for. No answer has a value in it.
type Checker interface {
	Check(ctx context.Context, project, env, deploys string, secrets []string) (client.Check, error)
}

// Report says whether a project can be deployed to one environment.
type Report struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
	// Workloads are the roles of the server config that were looked at.
	Workloads []string `json:"workloads"`
	Secrets   []State  `json:"secrets"`
	// Problems are why a deployment would fail. Warnings are not.
	Problems []Finding `json:"problems"`
	Warnings []Finding `json:"warnings"`
}

// State is the status of one secret that the manifest declares or uses.
type State struct {
	Project string       `json:"project"`
	Secret  string       `json:"secret"`
	Status  shape.Status `json:"status"`
	Expires *time.Time   `json:"expires_at,omitempty"`
	// Optional is set for one that the application copes without.
	Optional bool `json:"optional,omitempty"`
}

// Finding is one thing that is wrong with a secret.
type Finding struct {
	Secret  string `json:"secret"` // its address
	Problem string `json:"problem"`
	// NeededBy are the variables and files that it is for.
	NeededBy []string `json:"needed_by,omitempty"`
	Owner    string   `json:"owner,omitempty"`
	// Fix are the commands that solve it.
	Fix []string `json:"fix,omitempty"`
}

// Declared returns every secret that m declares or uses in env.
func Declared(m manifest.Manifest, env string) []Need {
	needs := Needs(m, env, true)
	for name, secret := range m.Secrets {
		if need := (Need{m.Project, name}); secret.NotApplicable[env] == "" && !slices.Contains(needs, need) {
			needs = append(needs, need)
		}
	}
	slices.SortFunc(needs, compareNeeds)
	return needs
}

// Check asks s about every secret that m declares or uses in env, and whether the
// roles that m's project is deployed with may read them. A value that expires
// before now and within is a problem.
func Check(ctx context.Context, s Checker, m manifest.Manifest, env string, within time.Duration, now time.Time) (Report, error) {
	report := Report{Project: m.Project, Environment: env, Workloads: []string{}, Secrets: []State{}, Problems: []Finding{}, Warnings: []Finding{}}
	byProject := map[string][]string{}
	needs := Declared(m, env)
	for _, need := range needs {
		byProject[need.Project] = append(byProject[need.Project], need.Secret)
	}
	answers := map[string]client.Check{}
	for _, project := range slices.Sorted(maps.Keys(byProject)) {
		answer, err := s.Check(ctx, project, env, m.Project, byProject[project])
		if client.IsStatus(err, http.StatusForbidden) {
			// Nothing of this project is for the caller to see. Another one may be.
			answer, err = client.Check{Secrets: map[string]client.CheckedSecret{}}, nil
			for _, name := range byProject[project] {
				answer.Secrets[name] = client.CheckedSecret{Status: client.CheckDenied}
			}
		}
		if err != nil {
			return Report{}, fmt.Errorf("%s: %w", project, err)
		}
		answers[project] = answer
		if len(answer.Workloads) > 0 {
			report.Workloads = answer.Workloads
		}
	}
	for _, need := range needs {
		checked, ok := answers[need.Project].Secrets[need.Secret]
		if !ok {
			return Report{}, fmt.Errorf("%s: the server left it out of its answer: check that it is not older than this fob", need.in(env))
		}
		declared := checked.Declared
		if need.Project == m.Project {
			declared = m.Secrets[need.Secret]
		}
		optional := declared.Required != nil && !*declared.Required
		report.Secrets = append(report.Secrets, State{need.Project, need.Secret, checked.Status, checked.Expires, optional})
		problems, warnings := findings(m, need, env, declared, checked, within, now)
		if optional {
			warnings, problems = append(problems, warnings...), nil
		}
		report.Problems, report.Warnings = append(report.Problems, problems...), append(report.Warnings, warnings...)
	}
	return report, nil
}

// findings says what is wrong with one secret. declared is what counts for it: a
// repo decides about its own secrets, and another project about its.
func findings(m manifest.Manifest, need Need, env string, declared shape.Secret, checked client.CheckedSecret, within time.Duration, now time.Time) (problems, warnings []Finding) {
	own := need.Project == m.Project
	optional := declared.Required != nil && !*declared.Required
	by, used := uses(m, need)
	finding := func(problem string, fix ...string) Finding {
		return Finding{need.in(env).String(), problem, by, declared.Owner, fix}
	}
	add := func(problem string, fix ...string) { problems = append(problems, finding(problem, fix...)) }

	writeTo := need.in(env)
	if checked.StoredAs != "" {
		writeTo.Secret = checked.StoredAs
	}
	// set returns the commands for the fields that are named, or for all.
	set := func(declared shape.Secret, only ...string) []string {
		have := map[string]string{}
		for field := range declared.Fields {
			if len(only) > 0 && !slices.Contains(only, field) {
				have[field] = ""
			}
		}
		return setCommands(writeTo, declared, have)
	}
	// unregistered are the fields that the manifest has and the server does not.
	var unregistered []string
	wanted := used
	if own {
		wanted = slices.Sorted(maps.Keys(declared.Fields))
	}
	for _, field := range wanted {
		if _, ok := checked.Declared.Fields[field]; !ok {
			unregistered = append(unregistered, field)
		}
	}
	apply := func(fixes []string) []string {
		if own && (len(unregistered) > 0 || checked.State == shape.Retired) {
			return append([]string{"fob shape apply"}, fixes...)
		}
		return fixes
	}

	switch checked.Status {
	case client.CheckDenied:
		add("your role may not check it, or there is no such secret: ask whoever keeps the server config")
		return problems, warnings
	case shape.StatusNotApplicable:
		if own {
			add("the registered shape marks it not_applicable, and fob.yaml does not", "fob shape apply")
		}
		return problems, warnings
	case client.CheckUndeclared:
		if own {
			add("not in the registered shape", apply(set(declared))...)
		} else {
			add("not in the registered shape of " + need.Project + ": run `fob shape apply` in its repo")
		}
	case shape.StatusUnset:
		if !optional {
			add("unset", apply(set(declared))...)
		}
	case shape.StatusIncomplete:
		add("incomplete: no value for "+strings.Join(checked.Missing, ", "), apply(set(declared, append(checked.Missing, unregistered...)...))...)
	default:
		switch {
		case len(unregistered) > 0 && own:
			add("the registered shape has no field "+strings.Join(unregistered, ", "), apply(set(declared, unregistered...))...)
		case len(unregistered) > 0:
			add(fmt.Sprintf("it has no field %q: use one that the project %s declares", unregistered[0], need.Project))
		}
		if at := checked.Expires; at != nil && at.Before(now.Add(within)) {
			dated := declared
			dated.Expiry = "required"
			text := "expires in " + Days(at.Sub(now))
			if at.Before(now) {
				text = "expired " + Days(now.Sub(*at)) + " ago"
			}
			add(text, set(dated)...)
		}
		if checked.Status == shape.StatusStale {
			warnings = append(warnings, finding("its rotation is overdue"))
		}
		if own && checked.State == shape.Retired {
			warnings = append(warnings, finding("the registered shape has retired it, so it can be read and not written", "fob shape apply"))
		}
	}
	if len(checked.UnreadableBy) > 0 {
		add("may not be read by " + strings.Join(checked.UnreadableBy, ", ") + ": ask whoever keeps the server config to allow it there")
	}
	return problems, warnings
}

// uses returns what need is for: the variables and files, and the fields that they
// name.
func uses(m manifest.Manifest, need Need) (by, fields []string) {
	for _, name := range slices.Sorted(maps.Keys(m.Env)) {
		if ref := m.Env[name].Secret; needOf(ref) == need {
			by, fields = append(by, name), append(fields, ref.Field)
		}
	}
	for _, path := range slices.Sorted(maps.Keys(m.Files)) {
		if ref := m.Files[path].Reference; needOf(ref) == need {
			by = append(by, Shown(path))
			if ref.Field != "" {
				fields = append(fields, ref.Field)
			}
		}
	}
	slices.Sort(fields)
	return by, slices.Compact(fields)
}

// Days is a length of time in whole days, or in hours when it is short.
func Days(d time.Duration) string {
	if hours := int(d.Hours()); hours < 48 {
		return fmt.Sprintf("%dh", hours)
	}
	return fmt.Sprintf("%dd", int(d.Hours())/24)
}

// fromGitHub matches what a workflow reads from GitHub's own secrets.
var fromGitHub = regexp.MustCompile(`(?i)\bsecrets\s*(?:\.\s*([a-z_][a-z0-9_]*)|\[\s*['"]([a-z_][a-z0-9_]*)['"]\s*\])`)

// Workflows returns a warning for each line of a GitHub Actions workflow below
// root, the top of a repo, that reads a variable of m from GitHub's secrets: it is
// a second copy, which goes out of date. GitHub does not regard case.
func Workflows(root fs.FS, m manifest.Manifest) ([]string, error) {
	var warnings []string
	for _, pattern := range []string{".github/workflows/*.yml", ".github/workflows/*.yaml"} {
		files, err := fs.Glob(root, pattern)
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			text, err := fs.ReadFile(root, file)
			if err != nil {
				return nil, fmt.Errorf("read a workflow (check that it is no link to somewhere outside the repo): %w", err)
			}
			for i, line := range strings.Split(string(text), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "#") {
					continue
				}
				for _, found := range fromGitHub.FindAllStringSubmatch(line, -1) {
					name := strings.ToUpper(found[1] + found[2])
					for _, variable := range slices.Sorted(maps.Keys(m.Env)) {
						if strings.ToUpper(variable) == name {
							warnings = append(warnings, fmt.Sprintf("%s:%d: secrets.%s is a copy of what fob.yaml declares: read it from Fob with `fob run`, then delete it on GitHub", Shown(file), i+1, variable))
						}
					}
				}
			}
		}
	}
	return warnings, nil
}
