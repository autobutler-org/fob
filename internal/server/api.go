package server

import (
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
}

// route is one entry of the API.
type route struct {
	pattern   string
	operation string
	handle    func(*Server, *http.Request, caller) (any, error)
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
	)
	return []route{
		{"GET" + data, opRead, (*Server).readSecret},
		{"POST" + data, opWrite, (*Server).writeSecret},
		{"PUT" + data, opWrite, (*Server).writeSecret},
		{"DELETE" + data, opWrite, (*Server).deleteSecret},
		{"GET" + metadata, opCheck, (*Server).readMetadata},
		{"POST" + metadata, opWrite, (*Server).writeMetadata},
		{"PUT" + metadata, opWrite, (*Server).writeMetadata},
		{"DELETE" + metadata, opWrite, (*Server).destroySecret},
		{"GET /v1/secret/metadata/{project}", opCheck, (*Server).listSecrets},
		{"GET /v1/fob/projects/{project}/shape", opShape, (*Server).readShape},
		{"PUT /v1/fob/projects/{project}/shape", opShape, (*Server).applyShape},
		{"GET /v1/auth/token/lookup-self", opSession, (*Server).lookupSelf},
		{"POST /v1/auth/token/revoke-self", opSession, (*Server).revokeSelf},
		{"PUT /v1/auth/token/revoke-self", opSession, (*Server).revokeSelf},
		{loginRoute, opLogin, (*Server).login},
		{workloadLogin, opLogin, (*Server).loginWorkload},
		{workloadLoginPut, opLogin, (*Server).loginWorkload},
		{"POST /v1/fob/password", opAccount, (*Server).changePassword},
		{"GET /v1/fob/users", opAccount, manages((*Server).listUsers)},
		{"POST /v1/fob/users", opAccount, manages((*Server).addUser)},
		{"POST /v1/fob/users/{username}/reset", opAccount, manages((*Server).resetUser)},
		{"POST /v1/fob/users/{username}/disable", opAccount, manages((*Server).disableUser)},
		{"POST /v1/fob/users/{username}/unlock", opAccount, manages((*Server).unlockUser)},
		{"DELETE /v1/fob/users/{username}/sessions", opAccount, manages((*Server).revokeSessionsOf)},
		{"GET /v1/fob/sessions", opAccount, manages((*Server).listSessions)},
		{"DELETE /v1/fob/sessions/{id}", opAccount, manages((*Server).revokeSession)},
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
			var who caller
			switch r.pattern {
			case loginRoute:
				who.Method = store.MethodPassword
			case workloadLogin, workloadLoginPut:
				who.Method = s.workloads.Method(req.PathValue("issuer"))
			default:
				var err error
				if who, err = s.authenticate(req); err != nil {
					respond(w, req, nil, err)
					return
				}
			}
			telemetry.Describe(ctx).AuthMethod = who.Method
			body, err := r.handle(s, req, who)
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
		return caller{session, role, names}, nil
	}
	if !s.workloads.Current(session) {
		return caller{session, policy.Role{}, []string{}}, nil
	}
	return caller{session, s.roles[session.Role], []string{session.Role}}, nil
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

func (s *Server) readSecret(req *http.Request, who caller) (any, error) {
	a, err := who.address(req, policy.Read)
	if err != nil {
		return nil, err
	}
	var v store.Version
	if raw := req.URL.Query().Get("version"); raw == "" || raw == "0" {
		v, err = s.store.Get(req.Context(), a)
		err = s.explainMissing(req.Context(), a, err)
	} else {
		number, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil {
			return nil, errBadRequest
		}
		v, err = s.store.GetVersion(req.Context(), a, number)
	}
	if err != nil {
		return nil, err
	}
	fields := make(map[string]string, len(v.Fields))
	for name, value := range v.Fields {
		fields[name] = string(value.Reveal())
	}
	return data(map[string]any{"data": fields, "metadata": describeVersion(store.Summary{Number: v.Number, State: v.State, CreatedAt: v.CreatedAt})}), nil
}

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
	number, err := s.store.Put(req.Context(), a, fields, in.Expires, in.Options.expect())
	if err != nil {
		return nil, err
	}
	return data(map[string]any{"version": number}), nil
}

func (s *Server) deleteSecret(req *http.Request, who caller) (any, error) {
	a, err := who.address(req, policy.Write)
	if err != nil {
		return nil, err
	}
	return nil, s.store.Delete(req.Context(), a)
}

func (s *Server) destroySecret(req *http.Request, who caller) (any, error) {
	a, err := who.address(req, policy.Write)
	if err != nil {
		return nil, err
	}
	return nil, s.store.Destroy(req.Context(), a)
}

func (s *Server) readMetadata(req *http.Request, who caller) (any, error) {
	a, err := who.address(req, policy.Check)
	if err != nil {
		return nil, err
	}
	history, latest, err := s.store.History(req.Context(), a)
	if err != nil {
		return nil, s.explainMissing(req.Context(), a, err)
	}
	custom, revision, err := s.store.Metadata(req.Context(), a)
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
	revision, err := s.store.SetMetadata(req.Context(), a, in.Custom, in.Options.expect())
	if err != nil {
		return nil, err
	}
	return data(map[string]any{"metadata_revision": revision}), nil
}

// listSecrets lists only what the caller may check. A project with nothing in
// it and one the caller may not see give the same answer.
func (s *Server) listSecrets(req *http.Request, who caller) (any, error) {
	secrets, err := s.store.List(req.Context(), req.PathValue("project"))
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
		"accessor": who.ID, "display_name": who.Identity, "method": who.Method, "policies": who.roles,
		"creation_time": who.CreatedAt.Unix(), "expire_time": who.ExpiresAt.UTC().Format(time.RFC3339),
		"ttl": max(0, int64(time.Until(who.ExpiresAt).Seconds())),
	}), nil
}

func (s *Server) revokeSelf(req *http.Request, who caller) (any, error) {
	return nil, s.store.EndSession(req.Context(), who.ID)
}

// options is Vault's check-and-set. Without cas a write always happens.
type options struct {
	CAS *int64 `json:"cas"`
}

func (o options) expect() int64 {
	if o.CAS == nil {
		return store.AnyVersion
	}
	return *o.CAS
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
