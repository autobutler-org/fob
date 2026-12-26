package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
)

// login takes a password, or a setup code and the password it is to set.
func (s *Server) login(req *http.Request, who caller) (any, error) {
	var in struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		SetupCode   string `json:"setup_code"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(req, &in); err != nil {
		return nil, err
	}
	_, names := policy.OfPerson(s.roles, in.Username)
	who.entry.Claimed, who.entry.Role = in.Username, strings.Join(names, ", ")
	var token redact.Value
	var session store.Session
	var err error
	if in.SetupCode != "" {
		token, session, err = s.accounts.Setup(req.Context(), who.entry, in.Username, value(in.SetupCode), value(in.NewPassword), req.RemoteAddr)
	} else {
		token, session, err = s.accounts.Login(req.Context(), who.entry, in.Username, value(in.Password), req.RemoteAddr)
	}
	if err != nil {
		return nil, err
	}
	return startedSession(token, session, names), nil
}

// loginWorkload takes the token a platform signed for a job or a pod, in the
// shape of Vault's JWT and Kubernetes logins.
func (s *Server) loginWorkload(req *http.Request, who caller) (any, error) {
	var in struct {
		Role string `json:"role"`
		JWT  string `json:"jwt"`
	}
	if err := decode(req, &in); err != nil {
		return nil, err
	}
	token, session, err := s.workloads.Login(req.Context(), who.entry, req.PathValue("issuer"), in.Role, value(in.JWT), req.RemoteAddr)
	if err != nil {
		return nil, err
	}
	return startedSession(token, session, []string{session.Role}), nil
}

func startedSession(token redact.Value, session store.Session, roles []string) any {
	return map[string]any{"auth": map[string]any{
		"client_token": string(token.Reveal()), "accessor": session.ID, "policies": roles,
		"expire_time":    session.ExpiresAt.UTC().Format(time.RFC3339),
		"lease_duration": int64(session.ExpiresAt.Sub(session.CreatedAt).Seconds()), "renewable": false,
	}}
}

func (s *Server) changePassword(req *http.Request, who caller) (any, error) {
	if who.Method != store.MethodPassword {
		return nil, errDenied
	}
	var in struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if err := decode(req, &in); err != nil {
		return nil, err
	}
	return nil, s.accounts.ChangePassword(req.Context(), who.entry, who.Session, value(in.Current), value(in.New), req.RemoteAddr)
}

func value(s string) redact.Value { return redact.New([]byte(s)) }

// manages wraps a handler that only a role with accounts: true may use.
func manages(handle func(*Server, *http.Request, caller) (any, error)) func(*Server, *http.Request, caller) (any, error) {
	return func(s *Server, req *http.Request, who caller) (any, error) {
		if !who.role.Accounts {
			return nil, errDenied
		}
		return handle(s, req, who)
	}
}

func (s *Server) listUsers(req *http.Request, who caller) (any, error) {
	accounts, err := who.store.Accounts(req.Context())
	if err != nil {
		return nil, err
	}
	users := make([]map[string]any, len(accounts))
	for i, a := range accounts {
		state := "waiting for setup"
		switch {
		case a.Disabled:
			state = "disabled"
		case a.HasPassword:
			state = "active"
		}
		_, names := policy.OfPerson(s.roles, a.Username)
		users[i] = map[string]any{"username": a.Username, "state": state, "roles": names, "created_time": a.CreatedAt.UTC().Format(time.RFC3339)}
	}
	return data(map[string]any{"users": users}), nil
}

func (s *Server) addUser(req *http.Request, who caller) (any, error) {
	var in struct {
		Username string `json:"username"`
	}
	if err := decode(req, &in); err != nil {
		return nil, err
	}
	who.entry.Target = in.Username
	code, expires, err := who.store.AddAccount(req.Context(), in.Username)
	return s.setupCode(in.Username, code, expires, err)
}

func (s *Server) resetUser(req *http.Request, who caller) (any, error) {
	username := req.PathValue("username")
	code, expires, err := who.store.ResetAccount(req.Context(), username)
	return s.setupCode(username, code, expires, err)
}

func (s *Server) setupCode(username string, code redact.Value, expires time.Time, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	_, names := policy.OfPerson(s.roles, username)
	return data(map[string]any{"setup_code": string(code.Reveal()), "expire_time": expires.UTC().Format(time.RFC3339), "roles": names}), nil
}

func (s *Server) disableUser(req *http.Request, who caller) (any, error) {
	return nil, who.store.DisableAccount(req.Context(), req.PathValue("username"))
}

func (s *Server) unlockUser(req *http.Request, who caller) (any, error) {
	return nil, who.store.UnlockAccount(req.Context(), req.PathValue("username"))
}

func (s *Server) listSessions(req *http.Request, who caller) (any, error) {
	list, err := who.store.Sessions(req.Context())
	if err != nil {
		return nil, err
	}
	sessions := make([]map[string]any, len(list))
	for i, v := range list {
		names := []string{v.Role}
		if v.Method == store.MethodPassword {
			_, names = policy.OfPerson(s.roles, v.Identity)
		}
		sessions[i] = map[string]any{
			"accessor": v.ID, "display_name": v.Identity, "method": v.Method, "policies": names, "expire_time": v.ExpiresAt.UTC().Format(time.RFC3339),
		}
	}
	return data(map[string]any{"sessions": sessions}), nil
}

func (s *Server) revokeSession(req *http.Request, who caller) (any, error) {
	err := who.store.EndSession(req.Context(), req.PathValue("id"))
	if errors.Is(err, store.ErrNoSession) {
		return nil, store.ErrNotFound // the caller's own session is fine
	}
	return nil, err
}

func (s *Server) revokeSessionsOf(req *http.Request, who caller) (any, error) {
	n, err := who.store.EndSessionsOf(req.Context(), req.PathValue("username"))
	return data(map[string]any{"ended": n}), err
}
