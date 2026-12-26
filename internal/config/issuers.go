package config

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/autobutler-org/fob/internal/hostkey"
	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/store"
)

// The values of Issuer.Kubernetes.
const (
	// InCluster is the cluster the server runs in.
	InCluster = "in-cluster"
	// External is any other cluster.
	External = "external"
)

// Issuer signs the tokens of workloads. It is GitHub Actions unless Kubernetes
// or HostKey is set.
type Issuer struct {
	// URL is the exact iss of its tokens. An in-cluster issuer's is asked of
	// the cluster.
	URL string `yaml:"url"`
	// Audience is what a token must be made for, so that one made for another
	// service does not work here.
	Audience string `yaml:"audience"`
	// Kubernetes is InCluster or External for a cluster's service accounts.
	Kubernetes string `yaml:"kubernetes"`
	// KeysFile holds the signing keys as a JWK set, for an issuer that the
	// server cannot reach. Otherwise they are found by discovery.
	KeysFile string `yaml:"keys_file"`
	// HostKey is the public Ed25519 key of a Linux host, which signs its own
	// tokens. The issuer's name is the host's.
	HostKey string `yaml:"host_key"`
	// RepositoryOwnerID is the owner of every repository a GitHub issuer's
	// roles are for.
	RepositoryOwnerID string `yaml:"repository_owner_id"`
}

// Method is the Session.Method of the issuer's workloads.
func (i Issuer) Method() string {
	switch {
	case i.HostKey != "":
		return store.MethodHost
	case i.Kubernetes != "":
		return store.MethodKubernetes
	}
	return store.MethodGitHub
}

func (i Issuer) validate() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if i.Audience == "" {
		fail("audience is required: use this server's address, such as https://fob.example.com")
	}
	if i.HostKey != "" {
		if _, err := hostkey.ParsePublic(i.HostKey); err != nil {
			fail("host_key: %w", err)
		}
		if i.URL != "" || i.Kubernetes != "" || i.KeysFile != "" || i.RepositoryOwnerID != "" {
			fail("host_key is for a host, which needs only that and audience: remove the rest")
		}
		return errors.Join(errs...)
	}
	switch i.Kubernetes {
	case "", External:
		if u, err := url.Parse(i.URL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			fail("url: %q is not the https:// URL that its tokens have as iss", i.URL)
		}
	case InCluster:
		if i.URL != "" || i.KeysFile != "" {
			fail("in-cluster finds its url and keys by itself: remove url and keys_file, or use kubernetes: external")
		}
	default:
		fail("kubernetes: %q is not in-cluster or external", i.Kubernetes)
	}
	if i.KeysFile != "" {
		errs = append(errs, checkFile("keys_file", i.KeysFile))
	}
	if i.Kubernetes != "" && i.RepositoryOwnerID != "" {
		fail("repository_owner_id is for GitHub, not for Kubernetes")
	}
	return errors.Join(errs...)
}

func checkIssuerName(name string) error {
	if !store.ValidName(name) {
		return fmt.Errorf("%q is not an issuer name: use lowercase letters, digits, dots, dashes or underscores", name)
	}
	return nil
}

// Project maps a project's GitHub environments and Kubernetes namespaces to
// its Fob environments.
type Project struct {
	GitHub     *GitHubProject     `yaml:"github"`
	Kubernetes *KubernetesProject `yaml:"kubernetes"`
}

// GitHubProject is a repository. Its tokens come from the issuer named github.
type GitHubProject struct {
	RepositoryID string `yaml:"repository_id"`
	// Environments has the Fob environment of each GitHub one.
	Environments map[string]string `yaml:"environments"`
	// Refs are what may be deployed. The default is refs/heads/main.
	Refs []string `yaml:"refs"`
}

// KubernetesProject is a service account of the same name in some namespaces.
type KubernetesProject struct {
	Issuer         string `yaml:"issuer"`
	ServiceAccount string `yaml:"service_account"`
	// Namespaces has the Fob environment of each namespace.
	Namespaces map[string]string `yaml:"namespaces"`
}

// githubIssuer is the name of the issuer that projects use.
const githubIssuer = "github"

// The claims of GitHub's tokens that Fob knows. The sub is not among them: its
// format differs between repositories and can be customized.
const (
	claimRepository  = "repository_id"
	claimOwner       = "repository_owner_id"
	claimEvent       = "event_name"
	claimEnvironment = "environment"
	claimRef         = "ref"
	claimWorkflow    = "job_workflow_ref"
)

// untrustedEvents can be caused by people who cannot push to the repository,
// or run what they wrote.
var untrustedEvents = []string{"pull_request", "pull_request_target", "issue_comment", "workflow_run"}

// hostClaims are the claims of a role for a host. Its key says which host it
// is, and nothing else it could sign proves anything.
func hostClaims(issuer string) map[string]policy.Values {
	return map[string]policy.Values{"sub": {issuer}}
}

// expand adds the roles that projects stand for, the owner that a GitHub
// issuer sets for all its roles, and the claims of roles for hosts.
func (c *Config) expand() error {
	var errs []error
	roles := maps.Clone(c.Roles)
	if roles == nil {
		roles = map[string]policy.Role{}
	}
	for _, name := range slices.Sorted(maps.Keys(c.Projects)) {
		if !store.ValidName(name) {
			errs = append(errs, fmt.Errorf("projects: %q is not a project name", name))
			continue
		}
		errs = append(errs, prefix("projects: "+name, c.addProject(roles, name)))
	}
	for name, role := range roles {
		if c.Issuers[role.Issuer].HostKey != "" && len(role.Claims) == 0 {
			role.Claims = hostClaims(role.Issuer)
			roles[name] = role
			continue
		}
		owner := c.Issuers[role.Issuer].RepositoryOwnerID
		if _, ok := role.Claims[claimOwner]; ok || owner == "" || len(role.Claims) == 0 {
			continue
		}
		role.Claims = maps.Clone(role.Claims)
		role.Claims[claimOwner] = policy.Values{owner}
		roles[name] = role
	}
	c.Roles = roles
	return errors.Join(errs...)
}

func (c *Config) addProject(roles map[string]policy.Role, name string) error {
	var errs []error
	p := c.Projects[name]
	may := func(can policy.Verb, env ...string) []policy.Rule {
		return []policy.Rule{{Project: name, Env: env, Can: can}}
	}
	if p.GitHub == nil && p.Kubernetes == nil {
		errs = append(errs, errors.New("it is empty: add github or kubernetes"))
	}
	all := map[string]bool{}
	if k := p.Kubernetes; k != nil {
		if issuer, ok := c.Issuers[k.Issuer]; k.Issuer == "" || ok && issuer.Kubernetes == "" {
			errs = append(errs, errors.New("kubernetes.issuer must name an issuer that has kubernetes set"))
		}
		if k.ServiceAccount == "" {
			errs = append(errs, errors.New("kubernetes.service_account is required"))
		}
		if len(k.Namespaces) == 0 {
			errs = append(errs, errors.New("kubernetes.namespaces is required: give each namespace its Fob environment"))
		}
		for env, namespaces := range byEnvironment(k.Namespaces) {
			all[env] = true
			subjects := make(policy.Values, len(namespaces))
			for i, namespace := range namespaces {
				subjects[i] = "system:serviceaccount:" + namespace + ":" + k.ServiceAccount
			}
			roles[name+"/workload/"+env] = policy.Role{Issuer: k.Issuer, Claims: map[string]policy.Values{"sub": subjects}, Allow: may(policy.Read, env)}
		}
	}
	if g := p.GitHub; g != nil {
		refs := policy.Values(g.Refs)
		if len(refs) == 0 {
			refs = policy.Values{"refs/heads/main"}
		}
		if len(g.Environments) == 0 {
			errs = append(errs, errors.New("github.environments is required: give each GitHub environment its Fob environment"))
		}
		trusted := map[string]policy.Values{claimRepository: {g.RepositoryID}, claimRef: refs, claimEvent: {"push", "workflow_dispatch"}}
		for env, environments := range byEnvironment(g.Environments) {
			all[env] = true
			claims := maps.Clone(trusted)
			claims[claimEnvironment] = environments
			roles[name+"/deploy/"+env] = policy.Role{Issuer: githubIssuer, Claims: claims, Allow: may(policy.Read, env)}
		}
		if len(all) > 0 {
			everywhere := may(policy.Check, slices.Sorted(maps.Keys(all))...)
			roles[name+"/main"] = policy.Role{
				Issuer: githubIssuer, Claims: trusted,
				Allow: append(slices.Clone(everywhere), policy.Rule{Project: name, Shape: policy.Full}),
			}
			roles[name+"/pull-request"] = policy.Role{
				Issuer: githubIssuer, Allow: everywhere,
				Claims: map[string]policy.Values{claimRepository: {g.RepositoryID}, claimEvent: {"pull_request"}},
			}
		}
	}
	return errors.Join(errs...)
}

// byEnvironment turns a map to Fob environments around.
func byEnvironment(m map[string]string) map[string]policy.Values {
	out := map[string]policy.Values{}
	for _, from := range slices.Sorted(maps.Keys(m)) {
		out[m[from]] = append(out[m[from]], from)
	}
	return out
}

var (
	numericID      = regexp.MustCompile(`^[0-9]+$`)
	serviceAccount = regexp.MustCompile(`^system:serviceaccount:[a-z0-9-]+:[a-z0-9.-]+$`)
)

// checkWorkloadRole returns the mistakes that would let more workloads take
// the role than whoever wrote it is likely to want.
func (c Config) checkWorkloadRole(r policy.Role) error {
	if r.Issuer == "" {
		return nil
	}
	issuer, ok := c.Issuers[r.Issuer]
	if !ok {
		return fmt.Errorf("there is no issuer %q: add it under issuers", r.Issuer)
	}
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if issuer.Audience == "" {
		fail("the issuer %s has no audience", r.Issuer)
	}
	if issuer.HostKey != "" {
		if !maps.EqualFunc(r.Claims, hostClaims(r.Issuer), slices.Equal) {
			fail("claims say nothing about a host, which can sign any: remove them, since its key is enough")
		}
		return errors.Join(errs...)
	}
	if issuer.Kubernetes != "" {
		if len(r.Claims["sub"]) == 0 {
			fail("claims need sub, such as system:serviceaccount:NAMESPACE:NAME")
		}
		for _, sub := range r.Claims["sub"] {
			if !serviceAccount.MatchString(sub) {
				fail("sub: %q is not system:serviceaccount:NAMESPACE:NAME; there are no patterns", sub)
			}
		}
		return errors.Join(errs...)
	}

	for _, claim := range []string{claimRepository, claimOwner} {
		if len(r.Claims[claim]) == 0 {
			fail("claims need %s: names can be taken over, IDs cannot", claim)
		}
		for _, id := range r.Claims[claim] {
			if !numericID.MatchString(id) {
				fail("%s: %q is not a numeric ID: use the one from `gh api repos/OWNER/NAME`", claim, id)
			}
		}
	}
	if owner := issuer.RepositoryOwnerID; owner != "" && !slices.Equal(r.Claims[claimOwner], policy.Values{owner}) {
		fail("repository_owner_id is not the one of the issuer %s", r.Issuer)
	}
	events := r.Claims[claimEvent]
	if len(events) == 0 {
		fail("claims need event_name, such as [push, workflow_dispatch]")
	}
	// Nothing about a pull request's ref can be said in advance, so a role
	// for nothing else may leave it out, if it needs no trust.
	trusted := r.Reads() || slices.ContainsFunc(r.Allow, func(rule policy.Rule) bool { return rule.Shape == policy.Full })
	pullRequests := slices.Equal(events, policy.Values{"pull_request"}) && !trusted
	if len(r.Claims[claimEnvironment])+len(r.Claims[claimRef])+len(r.Claims[claimWorkflow]) == 0 && !pullRequests {
		fail("claims need environment, ref or job_workflow_ref: without one, every branch can take the role")
	}
	if trusted && !r.AllowUntrustedEvents {
		for _, event := range events {
			if slices.Contains(untrustedEvents, event) {
				fail("event_name %s can run what an outsider wrote, and the role reads values or has shape: full: remove it, or set allow_untrusted_events: true", event)
			}
		}
	}
	return errors.Join(errs...)
}

// prefix puts place before each line of err.
func prefix(place string, err error) error {
	if err == nil {
		return nil
	}
	return errors.New(place + ": " + strings.ReplaceAll(err.Error(), "\n", "\n"+place+": "))
}
