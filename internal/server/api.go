package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/telemetry"
)

// maxBody is the most bytes a request body may have.
const maxBody = 128 << 10

// Operations, as telemetry names them.
const (
	opRead    = "read"
	opWrite   = "write"
	opCheck   = "check"
	opSession = "session"
	opLogin   = "login"
	opAccount = "account"
	opShape   = "shape"

	opEnvironment = "environment"
)

// Denial reasons, as telemetry names them.
const (
	reasonNoToken    = "no_token"
	reasonBadToken   = "bad_token"
	reasonNotAllowed = "not_allowed"
	reasonBadLogin   = "bad_login"
	reasonBadJWT     = "bad_jwt"
	reasonExpiredJWT = "expired_jwt"
	reasonUnknownKey = "unknown_key"
	reasonBadClaims  = "bad_claims"
)

var (
	errNoToken = errors.New("no token")
	// errDenied is the answer both for a secret the caller may not see and
	// for one that does not exist where they may not see it.
	errDenied     = errors.New("denied")
	errBadRequest = errors.New("bad request")
	errTooLarge   = errors.New("body too large")
)

// caller is who sent the request, as of this request.
type caller struct {
	store.Session
	role  policy.Role
	roles []string // the names of what role is made of
	// store does everything in the transaction that also writes entry.
	store *store.Store
	// entry is what the audit log will say. A handler adds which version it
	// was about.
	entry *store.Entry
}

// route is one entry of the API.
type route struct {
	pattern   string
	operation string
	// action is what the audit log calls it.
	action string
	handle func(*Server, *http.Request, caller) (any, error)
	// writesEntry marks a handler that writes its entry of the audit log
	// itself, because it needs several transactions. It has no caller.store.
	writesEntry bool
}

// The routes of the API that are open to anyone.
const (
	loginRoute       = "POST /v1/fob/login"
	workloadLogin    = "POST /v1/auth/{issuer}/login"
	workloadLoginPut = "PUT /v1/auth/{issuer}/login"
)

func routes() []route {
	const (
		data     = " /v1/secret/data/{project}/{secret}/{environment}"
		metadata = " /v1/secret/metadata/{project}/{secret}/{environment}"
		rotation = " /v1/fob/rotations/{project}/{secret}/{environment}"
	)
	return []route{
		{"GET" + data, opRead, "read", (*Server).readSecret, false},
		{"POST" + data, opWrite, "write", (*Server).writeSecret, false},
		{"PUT" + data, opWrite, "write", (*Server).writeSecret, false},
		{"DELETE" + data, opWrite, "delete", (*Server).deleteSecret, false},
		{"GET" + metadata, opCheck, "check", (*Server).readMetadata, false},
		{"POST" + metadata, opWrite, "metadata.write", (*Server).writeMetadata, false},
		{"PUT" + metadata, opWrite, "metadata.write", (*Server).writeMetadata, false},
		{"DELETE" + metadata, opWrite, "destroy", (*Server).destroySecret, false},
		{"GET /v1/secret/metadata/{project}", opCheck, "list", (*Server).listSecrets, false},
		{"POST /v1/fob/check", opCheck, "deploy.check", (*Server).checkDeploy, false},
		{"GET /v1/fob/projects/{project}/shape", opShape, "shape.read", (*Server).readShape, false},
		{"PUT /v1/fob/projects/{project}/shape", opShape, "shape.apply", (*Server).applyShape, false},
		{"POST /v1/fob/projects/{project}/shape/prune", opShape, "shape.prune", (*Server).pruneShape, false},
		{"GET /v1/fob/projects/{project}/environments", opEnvironment, "env.list", (*Server).listEnvironments, false},
		{"POST /v1/fob/projects/{project}/environments", opEnvironment, "env.create", (*Server).createPreview, false},
		{"DELETE /v1/fob/projects/{project}/environments/{environment}", opEnvironment, "env.delete", (*Server).deletePreview, false},
		{"POST" + rotation, opRotation, "rotation.start", (*Server).startRotation, false},
		{"GET" + rotation, opRotation, "rotation.show", (*Server).readRotation, false},
		{"DELETE" + rotation, opRotation, "rotation.abort", (*Server).abortRotation, false},
		{"GET /v1/auth/token/lookup-self", opSession, "session.show", (*Server).lookupSelf, false},
		{"POST /v1/auth/token/revoke-self", opSession, "logout", (*Server).revokeSelf, false},
		{"PUT /v1/auth/token/revoke-self", opSession, "logout", (*Server).revokeSelf, false},
		{loginRoute, opLogin, "login", (*Server).login, true},
		{workloadLogin, opLogin, "login", (*Server).loginWorkload, true},
		{workloadLoginPut, opLogin, "login", (*Server).loginWorkload, true},
		{"POST /v1/fob/password", opAccount, "password.change", (*Server).changePassword, true},
		{"GET /v1/fob/users", opAccount, "user.list", manages((*Server).listUsers), false},
		{"POST /v1/fob/users", opAccount, "user.add", manages((*Server).addUser), false},
		{"POST /v1/fob/users/{username}/reset", opAccount, "user.reset", manages((*Server).resetUser), false},
		{"POST /v1/fob/users/{username}/disable", opAccount, "user.disable", manages((*Server).disableUser), false},
		{"POST /v1/fob/users/{username}/unlock", opAccount, "user.unlock", manages((*Server).unlockUser), false},
		{"DELETE /v1/fob/users/{username}/sessions", opAccount, "session.revoke", manages((*Server).revokeSessionsOf), false},
		{"GET /v1/fob/sessions", opAccount, "session.list", manages((*Server).listSessions), false},
		{"DELETE /v1/fob/sessions/{id}", opAccount, "session.revoke", manages((*Server).revokeSession), false},
	}
}

// Handler serves the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, r := range routes() {
		mux.HandleFunc(r.pattern, func(w http.ResponseWriter, req *http.Request) {
			describe(req, r.pattern, r.operation)
			ctx, cancel := context.WithTimeout(req.Context(), requestTimeout)
			defer cancel()
			req = req.WithContext(ctx)
			req.Body = http.MaxBytesReader(w, req.Body, maxBody)
			entry := newEntry(req, r.action)
			body, err := s.serve(req, r, entry)
			if err != nil {
				err = s.auditFailure(ctx, entry, err)
			}
			respond(w, req, body, err)
		})
	}
	probe := func(pattern string, check func(context.Context) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, req *http.Request) {
			describe(req, pattern, "")
			respond(w, req, map[string]string{"status": "ok"}, check(req.Context()))
		})
	}
	probe("GET /healthz", func(context.Context) error { return nil })
	// Not false when Postgres is down: every server would drop out at once,
	// and clients would see refused connections instead of a clear 503.
	probe("GET /readyz", func(context.Context) error {
		if s.stopping.Load() {
			return errStopping
		}
		return nil
	})
	probe("GET /v1/fob/health", func(ctx context.Context) error { return s.health.check(ctx, s.pool.Ping) })
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) { respond(w, req, nil, errNoRoute) })
	return s.telemetry.Middleware(mux)
}

// serve runs one route. Unless it fails, its entry has been written to the audit
// log when it returns, so only then may anything leave the server.
func (s *Server) serve(req *http.Request, r route, entry *store.Entry) (body any, err error) {
	who := caller{entry: entry}
	switch r.pattern {
	case loginRoute:
		who.Method = store.MethodPassword
	case workloadLogin, workloadLoginPut:
		who.Method = s.workloads.Method(req.PathValue("issuer"))
	default:
		if who, err = s.authenticate(req); err != nil {
			return nil, err
		}
		who.entry = entry
		entry.Subject, entry.Role, entry.Session = who.Identity, strings.Join(who.roles, ", "), who.ID
	}
	telemetry.Describe(req.Context()).AuthMethod = who.Method
	entry.Method = who.Method
	if r.writesEntry {
		return r.handle(s, req, who)
	}
	// Read before the transaction begins, so that a client who sends slowly
	// does not hold a database connection.
	raw, readErr := io.ReadAll(req.Body)
	req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), failing{readErr}))
	err = s.store.Do(req.Context(), entry, func(st *store.Store) error {
		who.store = st
		body, err = r.handle(s, req, who)
		return err
	})
	if err != nil {
		return nil, err
	}
	return body, nil
}

// failing ends a request body as it ended when it was read the first time.
type failing struct{ err error }

func (f failing) Read([]byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	return 0, io.EOF
}

func describe(req *http.Request, pattern, operation string) {
	info := telemetry.Describe(req.Context())
	_, info.Route, _ = strings.Cut(pattern, " ")
	info.Operation = operation
}

// authenticate reads the token from either header Vault's clients use, and
// asks the database about it.
func (s *Server) authenticate(req *http.Request) (caller, error) {
	token := req.Header.Get("X-Vault-Token")
	if token == "" {
		scheme, rest, _ := strings.Cut(req.Header.Get("Authorization"), " ")
		if strings.EqualFold(scheme, "Bearer") {
			token = strings.TrimSpace(rest)
		}
	}
	if token == "" {
		return caller{}, errNoToken
	}
	session, err := s.store.Authenticate(req.Context(), redact.New([]byte(token)))
	if err != nil {
		return caller{}, err
	}
	// A role that is no longer in the config allows nothing.
	if session.Method == store.MethodPassword {
		role, names := policy.OfPerson(s.roles, session.Identity)
		return caller{Session: session, role: role, roles: names}, nil
	}
	if !s.workloads.Current(session) {
		return caller{Session: session, roles: []string{}}, nil
	}
	return caller{Session: session, role: s.roles[session.Role], roles: []string{session.Role}}, nil
}

// address returns the secret req names if the caller may use verb on it. A
// caller who may not even check it learns nothing: the database is not asked.
func (c caller) address(req *http.Request, verb policy.Verb) (store.Address, error) {
	a := store.Address{Project: req.PathValue("project"), Secret: req.PathValue("secret"), Environment: req.PathValue("environment")}
	if !c.role.Can(verb, a) {
		return a, errDenied
	}
	return a, nil
}

// reader is who the last read of a secret is put down to.
func (c caller) reader() string {
	if c.Method == store.MethodPassword {
		return c.Identity
	}
	return c.Identity + " as " + c.Role
}

// locate is address for reading, and follows renames. at is where the values
// are, and used is the name that this counts as a use of.
func locate(req *http.Request, who caller, verb policy.Verb) (at, used store.Address, err error) {
	asked, err := who.address(req, verb)
	if err != nil {
		return asked, asked, err
	}
	at, pending, err := who.store.Resolve(req.Context(), asked)
	if err != nil {
		return at, asked, err
	}
	if !pending {
		if at != asked {
			who.entry.Target = at.Secret
		}
		return at, asked, nil
	}
	// Whoever may add to the shape can say that a name of theirs was another
	// secret's. That must not let them see it.
	if !who.role.Can(verb, at) {
		return at, at, errDenied
	}
	who.entry.Target = at.Secret
	return at, at, nil
}

func (s *Server) readSecret(req *http.Request, who caller) (any, error) {
	a, used, err := locate(req, who, policy.Read)
	if err != nil {
		return nil, err
	}
	var v store.Version
	if raw := req.URL.Query().Get("version"); raw == "" || raw == "0" {
		v, err = who.store.Get(req.Context(), a)
		err = explainMissing(req.Context(), who.store, a, err)
	} else {
		number, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil {
			return nil, errBadRequest
		}
		who.entry.Version = number
		v, err = who.store.GetVersion(req.Context(), a, number)
	}
	if err != nil {
		return nil, err
	}
	who.entry.Version = v.Number
	if err := who.store.RecordRead(req.Context(), used, who.reader()); err != nil {
		return nil, err
	}
	fields := make(map[string]string, len(v.Fields))
	for name, value := range v.Fields {
		fields[name] = string(value.Reveal())
	}
	return data(map[string]any{"data": fields, "metadata": describeVersion(store.Summary{Number: v.Number, State: v.State, CreatedAt: v.CreatedAt})}), nil
}

const sameValue = "this value is the same as in another environment, so whoever can read it there has this one too: use a value of its own, or give the reason in fob.yaml as same_value_ok"

func (s *Server) writeSecret(req *http.Request, who caller) (any, error) {
	a, err := who.address(req, policy.Write)
	if err != nil {
		return nil, err
	}
	var in struct {
		Data    map[string]string `json:"data"`
		Expires time.Time         `json:"expires_at"`
		Options options           `json:"options"`
	}
	if err := decode(req, &in); err != nil {
		return nil, err
	}
	fields := make(map[string]redact.Value, len(in.Data))
	for name, value := range in.Data {
		fields[name] = redact.New([]byte(value))
	}
	cas, err := in.Options.expect()
	if err != nil {
		return nil, err
	}
	number, err := who.store.Put(req.Context(), a, fields, in.Expires, cas)
	if err != nil {
		return nil, err
	}
	who.entry.Version = number
	version := map[string]any{"version": number}
	if sharesValue(req.Context(), a, who) {
		return map[string]any{"data": version, "warnings": []string{sameValue}}, nil
	}
	return data(version), nil
}

func (s *Server) deleteSecret(req *http.Request, who caller) (any, error) {
	a, err := who.address(req, policy.Write)
	if err != nil {
		return nil, err
	}
	return nil, who.store.Delete(req.Context(), a)
}

func (s *Server) destroySecret(req *http.Request, who caller) (any, error) {
	a, err := who.address(req, policy.Write)
	if err != nil {
		return nil, err
	}
	return nil, who.store.Destroy(req.Context(), a)
}

func (s *Server) readMetadata(req *http.Request, who caller) (any, error) {
	a, _, err := locate(req, who, policy.Check)
	if err != nil {
		return nil, err
	}
	history, latest, err := who.store.History(req.Context(), a)
	if err != nil {
		return nil, explainMissing(req.Context(), who.store, a, err)
	}
	custom, revision, err := who.store.Metadata(req.Context(), a)
	if err != nil {
		return nil, err
	}
	versions := make(map[string]any, len(history))
	var current int64
	for _, v := range history {
		versions[strconv.FormatInt(v.Number, 10)] = describeVersion(v)
		if v.Current() {
			current = v.Number
		}
	}
	return data(map[string]any{
		"current_version": current, "latest_version": latest, "versions": versions,
		"custom_metadata": custom, "metadata_revision": revision,
	}), nil
}

func (s *Server) writeMetadata(req *http.Request, who caller) (any, error) {
	a, err := who.address(req, policy.Write)
	if err != nil {
		return nil, err
	}
	var in struct {
		Custom  map[string]string `json:"custom_metadata"`
		Options options           `json:"options"`
	}
	if err := decode(req, &in); err != nil {
		return nil, err
	}
	cas, err := in.Options.expect()
	if err != nil {
		return nil, err
	}
	revision, err := who.store.SetMetadata(req.Context(), a, in.Custom, cas)
	if err != nil {
		return nil, err
	}
	who.entry.Version = revision
	return data(map[string]any{"metadata_revision": revision}), nil
}

// listSecrets lists only what the caller may check. A project with nothing in
// it and one the caller may not see give the same answer.
func (s *Server) listSecrets(req *http.Request, who caller) (any, error) {
	secrets, err := who.store.List(req.Context(), req.PathValue("project"))
	if err != nil {
		return nil, err
	}
	keys := []string{}
	for _, a := range secrets {
		if who.role.Can(policy.Check, a) {
			keys = append(keys, a.Secret+"/"+a.Environment)
		}
	}
	return data(map[string]any{"keys": keys}), nil
}

func (s *Server) lookupSelf(_ *http.Request, who caller) (any, error) {
	return data(map[string]any{
		// Vault's clients, External Secrets among them, refuse a token without a
		// type. This is the one that can be looked up and revoked.
		"type":     "service",
		"accessor": who.ID, "display_name": who.Identity, "method": who.Method, "policies": who.roles,
		"creation_time": who.CreatedAt.Unix(), "expire_time": who.ExpiresAt.UTC().Format(time.RFC3339),
		"ttl": max(0, int64(time.Until(who.ExpiresAt).Seconds())),
	}), nil
}

func (s *Server) revokeSelf(req *http.Request, who caller) (any, error) {
	return nil, who.store.EndSession(req.Context(), who.ID)
}

// options is Vault's check-and-set. Without cas a write always happens.
type options struct {
	CAS *int64 `json:"cas"`
}

// expect returns the store's cas argument. A negative cas is refused, because
// store.AnyVersion is one.
func (o options) expect() (int64, error) {
	if o.CAS == nil {
		return store.AnyVersion, nil
	}
	if *o.CAS < 0 {
		return 0, errBadRequest
	}
	return *o.CAS, nil
}

func data(v any) any { return map[string]any{"data": v} }

func describeVersion(v store.Summary) map[string]any {
	return map[string]any{
		"version": v.Number, "state": v.State, "destroyed": v.Destroyed(),
		"created_time": v.CreatedAt.UTC().Format(time.RFC3339Nano), "deletion_time": "",
	}
}

// decode reads a JSON body. Its errors do not say what was wrong with which
// text, because the text can be a value.
func decode(req *http.Request, into any) error {
	raw, err := io.ReadAll(req.Body)
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return errTooLarge
	}
	// encoding/json would replace bytes that are not UTF-8 and store another
	// value than the one sent.
	if err != nil || !utf8.Valid(raw) || json.Unmarshal(raw, into) != nil {
		return errBadRequest
	}
	return nil
}
