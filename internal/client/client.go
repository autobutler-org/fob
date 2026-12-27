// Package client talks to a Fob server's API. It sends its token to the one
// server it was made for and nowhere else: only over TLS with hybrid
// post-quantum key exchange, and never along a redirect. It can also ask
// GitHub Actions for the token of the job it runs in. It sends no telemetry.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/autobutler-org/fob/internal/hybridtls"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

const (
	// retryFor is how long a request is tried again while the server says it
	// is unavailable.
	retryFor = 30 * time.Second
	// maxWait is the most seconds that Retry-After counts for. A number too
	// large for a time.Duration would become a wait below zero.
	maxWait = 3600
	// reconnectFor is how long a request is tried again while no server takes or
	// finishes it, as when one is replaced or was killed.
	reconnectFor = 6 * time.Second
	// dialTimeout leaves time for a second try when a server's machine is gone.
	dialTimeout = 3 * time.Second
	// maxAnswer bounds what is read from a server.
	maxAnswer = 8 << 20
)

// Client calls one server.
type Client struct {
	origin   string
	token    redact.Value
	http     *http.Client
	retryFor time.Duration
}

// New returns a client for the server at address, an https:// URL with no
// path. caFile names extra certificate authorities to trust, and may be empty.
func New(address, caFile string, token redact.Value) (*Client, error) {
	origin, err := Origin(address)
	if err != nil {
		return nil, err
	}
	cfg := hybridtls.Config()
	if caFile != "" {
		if cfg.RootCAs, err = authorities(caFile); err != nil {
			return nil, err
		}
	}
	return &Client{origin: origin, token: token, retryFor: retryFor, http: httpClient(cfg)}, nil
}

func httpClient(cfg *tls.Config) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = cfg
	transport.DialContext = (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext
	return &http.Client{
		Transport:     transport,
		Timeout:       time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// authorities returns the system's certificate authorities and those in the
// file.
func authorities(caFile string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read the certificate authority file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no PEM certificate: point FOB_CA_FILE at the authority that signed the server's certificate", caFile)
	}
	return pool, nil
}

// Origin checks address and returns it in the one form a login is kept under.
func Origin(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("the server address is not an https:// URL with only a host and port: set FOB_SERVER to one such as https://fob.example.com")
	}
	host := u.Host
	if u.Port() == "443" {
		host = u.Host[:len(u.Host)-len(":443")]
	}
	return "https://" + string(bytes.ToLower([]byte(host))), nil
}

// Error is an answer that is not a success. Its text says what to do next.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

// IsStatus reports whether err is a server's answer with status.
func IsStatus(err error, status int) bool {
	answer, ok := errors.AsType[*Error](err)
	return ok && answer.Status == status
}

// Do sends in as JSON, unless it is nil, and decodes the answer into out,
// unless that is nil. A 503 is tried again for a while, so every write that
// must not happen twice needs a compare-and-set version. A lost connection is
// tried again for less long, and only if the request did not leave or is one
// that may be repeated.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	_, err := c.do(ctx, method, path, in, out, method == http.MethodGet || method == http.MethodPut)
	return err
}

// do is Do. repeatable is for a request that does no harm when an earlier try
// has worked and only its answer was lost. repeated reports whether that may
// have happened.
func (c *Client) do(ctx context.Context, method, path string, in, out any, repeatable bool) (repeated bool, err error) {
	var body []byte
	if in != nil {
		if body, err = json.Marshal(in); err != nil {
			return false, errors.New("encode the request")
		}
	}
	start, pause := time.Now(), 100*time.Millisecond
	for {
		wait, err := c.once(ctx, method, path, body, out)
		limit := c.retryFor
		if lost, ok := errors.AsType[*lostError](err); ok && (repeatable || !lost.sent) {
			limit, wait, pause = reconnectFor, pause, min(2*pause, time.Second)
			repeated = repeated || lost.sent
		} else if IsStatus(err, http.StatusServiceUnavailable) {
			repeated = true
		} else {
			return repeated, err
		}
		if time.Since(start)+wait > limit {
			return repeated, err
		}
		select {
		case <-ctx.Done():
			return repeated, err
		case <-time.After(wait):
		}
	}
}

// lostError is a connection that failed, or was never made. sent is false when
// the server cannot have the request.
type lostError struct {
	error
	sent bool
}

func (e *lostError) Unwrap() error { return e.error }

// lost makes err, from the transport, a lostError unless another try would end
// the same way.
func lost(ctx context.Context, err, explained error, sent bool) error {
	_, untrusted := errors.AsType[*tls.CertificateVerificationError](err)
	_, refused := errors.AsType[tls.AlertError](err)
	_, notTLS := errors.AsType[tls.RecordHeaderError](err)
	noName, isDNS := errors.AsType[*net.DNSError](err)
	if ctx.Err() != nil || untrusted || refused || notTLS || isDNS && noName.IsNotFound {
		return explained
	}
	return &lostError{explained, sent}
}

func (c *Client) once(ctx context.Context, method, path string, body []byte, out any) (wait time.Duration, err error) {
	sent := false
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { sent = true }})
	req, err := http.NewRequestWithContext(traced, method, c.origin+path, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("make the request: %w", err)
	}
	if len(c.token.Reveal()) > 0 {
		req.Header.Set("Authorization", "Bearer "+string(c.token.Reveal()))
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, lost(ctx, err, explain(c.origin, err), sent)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return 0, lost(ctx, err, fmt.Errorf("read the answer from %s (try again): %w", c.origin, err), true)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var failed struct {
			Errors []string `json:"errors"`
		}
		message := fmt.Sprintf("%s answered %s, which is not what a Fob server says: check FOB_SERVER", c.origin, resp.Status)
		if json.Unmarshal(raw, &failed) == nil && len(failed.Errors) > 0 {
			message = failed.Errors[0]
		}
		seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return time.Duration(min(max(1, seconds), maxWait)) * time.Second, &Error{resp.StatusCode, message}
	}
	if out != nil && json.Unmarshal(raw, out) != nil {
		return 0, fmt.Errorf("%s did not answer as a Fob server does: check FOB_SERVER", c.origin)
	}
	return 0, nil
}

// explain adds what to do to the errors people will meet.
func explain(origin string, err error) error {
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return fmt.Errorf("the certificate of %s is not trusted: if a private authority signed it, set FOB_CA_FILE to that authority's certificate: %w", origin, err)
	}
	if _, ok := errors.AsType[tls.AlertError](err); ok {
		return fmt.Errorf("%s refused the TLS connection: check that TLS ends inside Fob and not at a proxy: %w", origin, err)
	}
	return fmt.Errorf("reach %s (check FOB_SERVER, and that the server is running): %w", origin, err)
}

// Secret is one version of a secret.
type Secret struct {
	Fields  map[string]string
	Version int64
}

// Metadata is everything about a secret but its values.
type Metadata struct {
	Current  int64              `json:"current_version"` // 0 when deleted
	Latest   int64              `json:"latest_version"`
	Versions map[string]Version `json:"versions"`
	Custom   map[string]string  `json:"custom_metadata"`
	Revision int64              `json:"metadata_revision"`
}

// Version describes one version.
type Version struct {
	Number  int64  `json:"version"`
	State   string `json:"state"`
	Created string `json:"created_time"`
}

// Session describes the login in use.
type Session struct {
	ID       string   `json:"accessor"`
	Identity string   `json:"display_name"`
	Method   string   `json:"method"`
	Roles    []string `json:"policies"`
	Expires  string   `json:"expire_time"`
}

func dataPath(a store.Address) string { return "/v1/secret/data/" + escape(a) }

func metadataPath(a store.Address) string { return "/v1/secret/metadata/" + escape(a) }

func escape(a store.Address) string {
	return url.PathEscape(a.Project) + "/" + url.PathEscape(a.Secret) + "/" + url.PathEscape(a.Environment)
}

// Get reads a version of a secret, or the current one when version is 0.
func (c *Client) Get(ctx context.Context, a store.Address, version int64) (Secret, error) {
	path := dataPath(a)
	if version != 0 {
		path += "?version=" + strconv.FormatInt(version, 10)
	}
	var out struct {
		Data struct {
			Data     map[string]string `json:"data"`
			Metadata Version           `json:"metadata"`
		} `json:"data"`
	}
	err := c.Do(ctx, http.MethodGet, path, nil, &out)
	return Secret{out.Data.Data, out.Data.Metadata.Number}, err
}

// Put writes a new version, if cas is still the latest one. expires is its
// expiry date, or zero. The server can warn about a value that it accepts.
func (c *Client) Put(ctx context.Context, a store.Address, fields map[string]string, expires time.Time, cas int64) (version int64, warnings []string, err error) {
	var out struct {
		Data struct {
			Version int64 `json:"version"`
		} `json:"data"`
		Warnings []string `json:"warnings"`
	}
	in := map[string]any{"data": fields, "options": map[string]int64{"cas": cas}}
	if !expires.IsZero() {
		in["expires_at"] = expires
	}
	repeated, err := c.do(ctx, http.MethodPost, dataPath(a), in, &out, true)
	if repeated && IsStatus(err, http.StatusConflict) {
		// The conflict can be with an earlier try, whose answer was lost.
		if written, readErr := c.Get(ctx, a, cas+1); readErr == nil && maps.Equal(written.Fields, fields) {
			return written.Version, nil, nil
		}
	}
	return out.Data.Version, out.Warnings, err
}

// Metadata reads a secret's history and metadata.
func (c *Client) Metadata(ctx context.Context, a store.Address) (Metadata, error) {
	var out struct {
		Data Metadata `json:"data"`
	}
	err := c.Do(ctx, http.MethodGet, metadataPath(a), nil, &out)
	return out.Data, err
}

// SetMetadata replaces a secret's metadata, if cas is still its revision.
func (c *Client) SetMetadata(ctx context.Context, a store.Address, custom map[string]string, cas int64) error {
	return c.Do(ctx, http.MethodPost, metadataPath(a), map[string]any{"custom_metadata": custom, "options": map[string]int64{"cas": cas}}, nil)
}

// Delete removes a secret's current value, or every version when destroy is
// set.
func (c *Client) Delete(ctx context.Context, a store.Address, destroy bool) error {
	path := dataPath(a)
	if destroy {
		path = metadataPath(a)
	}
	return c.Do(ctx, http.MethodDelete, path, nil, nil)
}

// Rotation is one replacement of a credential. Times are empty until known.
type Rotation struct {
	Number     int64  `json:"number"`
	Rotator    string `json:"rotator"`
	State      string `json:"state"`
	Reason     string `json:"reason"`
	Old        int64  `json:"old_version"`
	New        int64  `json:"new_version"`
	Failures   int    `json:"failures"`
	Revoking   bool   `json:"revoking"`
	StartedAt  string `json:"started_at"`
	DrainUntil string `json:"drain_until"`
	NextAt     string `json:"next_at"`
	FinishedAt string `json:"finished_at"`
}

// StartRotation begins to replace the credential in a.
func (c *Client) StartRotation(ctx context.Context, a store.Address) (Rotation, error) {
	return c.rotation(ctx, http.MethodPost, a)
}

// Rotation returns the last rotation of a.
func (c *Client) Rotation(ctx context.Context, a store.Address) (Rotation, error) {
	return c.rotation(ctx, http.MethodGet, a)
}

// AbortRotation goes back to the version before the rotation in progress.
func (c *Client) AbortRotation(ctx context.Context, a store.Address) (Rotation, error) {
	return c.rotation(ctx, http.MethodDelete, a)
}

func (c *Client) rotation(ctx context.Context, method string, a store.Address) (Rotation, error) {
	var out struct {
		Data Rotation `json:"data"`
	}
	err := c.Do(ctx, method, "/v1/fob/rotations/"+escape(a), nil, &out)
	return out.Data, err
}

// List returns the "secret/environment" names in a project that the caller may
// check.
func (c *Client) List(ctx context.Context, project string) ([]string, error) {
	var out struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	err := c.Do(ctx, http.MethodGet, "/v1/secret/metadata/"+url.PathEscape(project), nil, &out)
	return out.Data.Keys, err
}

// Shape is a project's registered shape, as far as the caller may see it.
type Shape struct {
	Project      string                       `json:"project"`
	Revision     int64                        `json:"revision"`
	Commit       string                       `json:"commit"`
	Environments map[string]shape.Environment `json:"environments"`
	Previews     map[string]Preview           `json:"previews"`
	Secrets      map[string]ShapeSecret       `json:"secrets"`
}

// ShapeSecret is a declaration, its state, and where it has a value.
type ShapeSecret struct {
	shape.RegisteredSecret
	Values map[string]shape.Status `json:"values"`
	// Due is when an expiring value expires, or a stale one's rotation was
	// due.
	Due map[string]time.Time `json:"due,omitempty"`
	// SameAs lists, by protected environment, the others with the same value.
	SameAs map[string][]string `json:"same_as,omitempty"`
}

// Environment is one environment of a project. Preview is nil for a permanent
// one.
type Environment struct {
	Name      string   `json:"name"`
	Protected bool     `json:"protected"`
	Preview   *Preview `json:"preview,omitempty"`
}

// Preview says which environment a temporary one follows, and when it ends.
type Preview struct {
	From    string    `json:"from"`
	Expires time.Time `json:"expires_at"`
}

// Pruned is what a prune deleted, and what it kept because someone reads it.
type Pruned struct {
	Pruned []struct {
		Secret    string `json:"secret"`
		Owner     string `json:"owner,omitempty"`
		RenamedTo string `json:"renamed_to,omitempty"`
	} `json:"pruned"`
	Kept []struct {
		Secret      string    `json:"secret"`
		Environment string    `json:"environment"`
		Reader      string    `json:"reader"`
		ReadAt      time.Time `json:"read_at"`
	} `json:"kept"`
}

// AppliedShape is the registered shape after an apply, and what that changed.
type AppliedShape struct {
	shape.Changes
	Shape Shape `json:"shape"`
}

func shapePath(project string) string {
	return "/v1/fob/projects/" + url.PathEscape(project) + "/shape"
}

// Shape reads a project's registered shape.
func (c *Client) Shape(ctx context.Context, project string) (Shape, error) {
	var out struct {
		Data Shape `json:"data"`
	}
	err := c.Do(ctx, http.MethodGet, shapePath(project), nil, &out)
	return out.Data, err
}

// ApplyShape registers a project's shape. commit is where it comes from, or
// empty.
func (c *Client) ApplyShape(ctx context.Context, project string, s shape.Shape, commit string) (AppliedShape, error) {
	var out struct {
		Data AppliedShape `json:"data"`
	}
	err := c.Do(ctx, http.MethodPut, shapePath(project), map[string]any{"shape": s, "commit": commit}, &out)
	return out.Data, err
}

// PruneShape deletes the retired secrets that nobody has read for 7 days.
func (c *Client) PruneShape(ctx context.Context, project string) (Pruned, error) {
	var out struct {
		Data Pruned `json:"data"`
	}
	err := c.Do(ctx, http.MethodPost, shapePath(project)+"/prune", nil, &out)
	return out.Data, err
}

// What a check says of a secret that has no shape.Status.
const (
	// CheckDenied is for a secret that the caller may not check, whether or not
	// it exists.
	CheckDenied shape.Status = "denied"
	// CheckUndeclared is for one that the registered shape does not have.
	CheckUndeclared shape.Status = "undeclared"
)

// Check says whether what is deployed to an environment will find its secrets.
type Check struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
	// Workloads are the roles that something deployed there can run with.
	Workloads []string                 `json:"workloads"`
	Secrets   map[string]CheckedSecret `json:"secrets"`
}

// CheckedSecret is what a check says of one secret.
type CheckedSecret struct {
	Status shape.Status `json:"status"`
	// Declared has the owner, fields, expiry and required of its declaration.
	Declared shape.Secret `json:"declared"`
	State    shape.State  `json:"state"`
	// StoredAs is the name to write it by, if that is another one.
	StoredAs string     `json:"stored_as"`
	Expires  *time.Time `json:"expires_at"`
	// Missing are the fields that an incomplete secret lacks.
	Missing []string `json:"missing"`
	// UnreadableBy are those of the workloads that may not read it.
	UnreadableBy []string `json:"unreadable_by"`
}

// Check asks about secrets of project for a deployment of the project deploys.
func (c *Client) Check(ctx context.Context, project, env, deploys string, secrets []string) (Check, error) {
	var out struct {
		Data Check `json:"data"`
	}
	in := map[string]any{"project": project, "environment": env, "deploys": deploys, "secrets": secrets}
	_, err := c.do(ctx, http.MethodPost, "/v1/fob/check", in, &out, true) // it only reads
	return out.Data, err
}

func environmentsPath(project string) string {
	return "/v1/fob/projects/" + url.PathEscape(project) + "/environments"
}

// Environments lists the environments that the caller may see.
func (c *Client) Environments(ctx context.Context, project string) ([]Environment, error) {
	var out struct {
		Data struct {
			Environments []Environment `json:"environments"`
		} `json:"data"`
	}
	err := c.Do(ctx, http.MethodGet, environmentsPath(project), nil, &out)
	return out.Data.Environments, err
}

// CreatePreview makes a temporary environment that lasts for ttl, such as 7d.
func (c *Client) CreatePreview(ctx context.Context, project, name, from, ttl string, copyValues bool) (Environment, error) {
	out := struct {
		Data Environment `json:"data"`
	}{Environment{Preview: &Preview{}}}
	in := map[string]any{"name": name, "from": from, "ttl": ttl, "copy": copyValues}
	err := c.Do(ctx, http.MethodPost, environmentsPath(project), in, &out)
	return out.Data, err
}

// DeletePreview deletes a temporary environment and its values.
func (c *Client) DeletePreview(ctx context.Context, project, name string) error {
	return c.Do(ctx, http.MethodDelete, environmentsPath(project)+"/"+url.PathEscape(name), nil, nil)
}

// Self describes the session in use.
func (c *Client) Self(ctx context.Context) (Session, error) {
	var out struct {
		Data Session `json:"data"`
	}
	err := c.Do(ctx, http.MethodGet, "/v1/auth/token/lookup-self", nil, &out)
	return out.Data, err
}

// Login is a session as the server hands it out.
type Login struct {
	Token   redact.Value
	Expires time.Time
	Roles   []string
}

// LogIn exchanges a password for a session.
func (c *Client) LogIn(ctx context.Context, username string, password redact.Value) (Login, error) {
	return c.login(ctx, "/v1/fob/login", map[string]string{"username": username, "password": string(password.Reveal())})
}

// SetUp uses a one-time code to set a password, and starts a session.
func (c *Client) SetUp(ctx context.Context, username string, code, password redact.Value) (Login, error) {
	return c.login(ctx, "/v1/fob/login", map[string]string{"username": username, "setup_code": string(code.Reveal()), "new_password": string(password.Reveal())})
}

// LogInWorkload exchanges a token that issuer signed for a session with role.
func (c *Client) LogInWorkload(ctx context.Context, issuer, role string, token redact.Value) (Login, error) {
	return c.login(ctx, "/v1/auth/"+url.PathEscape(issuer)+"/login", map[string]string{"role": role, "jwt": string(token.Reveal())})
}

func (c *Client) login(ctx context.Context, path string, in map[string]string) (Login, error) {
	var out struct {
		Auth struct {
			Token   string    `json:"client_token"`
			Expires time.Time `json:"expire_time"`
			Roles   []string  `json:"policies"`
		} `json:"auth"`
	}
	err := c.Do(ctx, http.MethodPost, path, in, &out)
	return Login{redact.New([]byte(out.Auth.Token)), out.Auth.Expires, out.Auth.Roles}, err
}

// LogOut ends the session in use.
func (c *Client) LogOut(ctx context.Context) error {
	return c.Do(ctx, http.MethodPost, "/v1/auth/token/revoke-self", nil, nil)
}

// ChangePassword replaces the password of the person logged in.
func (c *Client) ChangePassword(ctx context.Context, current, next redact.Value) error {
	return c.Do(ctx, http.MethodPost, "/v1/fob/password",
		map[string]string{"current_password": string(current.Reveal()), "new_password": string(next.Reveal())}, nil)
}

// User describes an account.
type User struct {
	Username string   `json:"username"`
	State    string   `json:"state"`
	Roles    []string `json:"roles"`
	Created  string   `json:"created_time"`
}

// SetupCode is what a person sets their password with.
type SetupCode struct {
	Code    string   `json:"setup_code"`
	Expires string   `json:"expire_time"`
	Roles   []string `json:"roles"`
}

// AddUser creates an account.
func (c *Client) AddUser(ctx context.Context, username string) (SetupCode, error) {
	return c.setupCode(ctx, "/v1/fob/users", map[string]string{"username": username})
}

// ResetUser takes away an account's password.
func (c *Client) ResetUser(ctx context.Context, username string) (SetupCode, error) {
	return c.setupCode(ctx, userPath(username, "reset"), nil)
}

func (c *Client) setupCode(ctx context.Context, path string, in any) (SetupCode, error) {
	var out struct {
		Data SetupCode `json:"data"`
	}
	err := c.Do(ctx, http.MethodPost, path, in, &out)
	return out.Data, err
}

func userPath(username, action string) string {
	return "/v1/fob/users/" + url.PathEscape(username) + "/" + action
}

// DisableUser ends an account for good.
func (c *Client) DisableUser(ctx context.Context, username string) error {
	return c.Do(ctx, http.MethodPost, userPath(username, "disable"), nil, nil)
}

// UnlockUser lifts the login limits on an account.
func (c *Client) UnlockUser(ctx context.Context, username string) error {
	return c.Do(ctx, http.MethodPost, userPath(username, "unlock"), nil, nil)
}

// Users lists the accounts.
func (c *Client) Users(ctx context.Context) ([]User, error) {
	var out struct {
		Data struct {
			Users []User `json:"users"`
		} `json:"data"`
	}
	err := c.Do(ctx, http.MethodGet, "/v1/fob/users", nil, &out)
	return out.Data.Users, err
}

// Sessions lists the sessions that have not ended.
func (c *Client) Sessions(ctx context.Context) ([]Session, error) {
	var out struct {
		Data struct {
			Sessions []Session `json:"sessions"`
		} `json:"data"`
	}
	err := c.Do(ctx, http.MethodGet, "/v1/fob/sessions", nil, &out)
	return out.Data.Sessions, err
}

// RevokeSession ends one session.
func (c *Client) RevokeSession(ctx context.Context, id string) error {
	return c.Do(ctx, http.MethodDelete, "/v1/fob/sessions/"+url.PathEscape(id), nil, nil)
}

// RevokeSessionsOf ends every session of a person and returns how many.
func (c *Client) RevokeSessionsOf(ctx context.Context, username string) (int64, error) {
	var out struct {
		Data struct {
			Ended int64 `json:"ended"`
		} `json:"data"`
	}
	err := c.Do(ctx, http.MethodDelete, userPath(username, "sessions"), nil, &out)
	return out.Data.Ended, err
}

// Health asks whether the server can reach its database. It needs no login.
func (c *Client) Health(ctx context.Context) error {
	_, err := c.once(ctx, http.MethodGet, "/v1/fob/health", nil, nil)
	return err
}
