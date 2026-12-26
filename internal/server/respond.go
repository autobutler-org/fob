package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/telemetry"
)

var (
	errNoRoute  = errors.New("no route")
	errStopping = errors.New("stopping")
)

// answer is how one kind of error is shown to the client and to telemetry.
// message is fixed text: the error's own text can hold a secret's name, a
// field or a database URL.
type answer struct {
	status  int
	outcome string
	// reason is the denial reason, or the error type of a fault.
	reason  string
	message string
}

func answerFor(ctx context.Context, err error) answer {
	const (
		denied   = telemetry.OutcomeDenied
		rejected = telemetry.OutcomeRejected
		fault    = telemetry.OutcomeFault
	)
	known := []struct {
		err error
		answer
	}{
		{errNoToken, answer{http.StatusUnauthorized, denied, reasonNoToken, "log in first: send a token"}},
		{store.ErrNoSession, answer{http.StatusUnauthorized, denied, reasonBadToken, "this session has ended or never existed: log in again"}},
		{errDenied, answer{http.StatusForbidden, denied, reasonNotAllowed, "your role does not allow this, or there is no such secret: ask whoever keeps the server config"}},
		{store.ErrNotFound, answer{http.StatusNotFound, rejected, "", "there is no such secret or version: check `fob ls` and `fob history`"}},
		{errNoRoute, answer{http.StatusNotFound, rejected, "", "no such route"}},
		{store.ErrConflict, answer{http.StatusConflict, rejected, "", "it changed since you read it: read it again, then retry"}},
		{store.ErrInvalid, answer{http.StatusBadRequest, rejected, "", "not accepted: names are 1 to 63 lowercase letters, digits, dots, dashes or underscores; a version needs at least one field and at most 64 KiB; versions start at 1"}},
		{errBadRequest, answer{http.StatusBadRequest, rejected, "", "the request is not valid: send UTF-8 JSON whose values are strings"}},
		{errTooLarge, answer{http.StatusRequestEntityTooLarge, rejected, "", "the request is over 128 KiB"}},
		{errStopping, answer{http.StatusServiceUnavailable, fault, "stopping", "this server is stopping: try again"}},
		{envelope.ErrOpen, answer{http.StatusInternalServerError, fault, "decrypt", "stored data does not decrypt: tell whoever runs the server"}},
		{store.ErrWrongRootKey, answer{http.StatusInternalServerError, fault, "root_key", "this server lacks the store's root key: tell whoever runs it"}},
		{store.ErrNoSessionKey, answer{http.StatusInternalServerError, fault, "session_key", "the store has no session key: whoever runs the server must run `fob keys init` again"}},
	}
	for _, k := range known {
		if errors.Is(err, k.err) {
			return k.answer
		}
	}
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return answer{499, rejected, "", "canceled"} // the client left; nobody reads this
	case store.Unavailable(err):
		return answer{http.StatusServiceUnavailable, fault, "database_unavailable", "the server cannot reach its database: try again"}
	}
	return answer{http.StatusInternalServerError, fault, "internal", "internal error: tell whoever runs the server"}
}

// respond writes body, or the answer for err.
func respond(w http.ResponseWriter, req *http.Request, body any, err error) {
	status := http.StatusOK
	if err != nil {
		a := answerFor(req.Context(), err)
		info := telemetry.Describe(req.Context())
		info.Outcome = a.outcome
		switch a.outcome {
		case telemetry.OutcomeDenied:
			info.DenialReason = a.reason
		case telemetry.OutcomeFault:
			info.ErrorType = a.reason
		}
		if a.status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "1")
		}
		status, body = a.status, map[string][]string{"errors": {a.message}}
	}
	w.Header().Set("Cache-Control", "no-store")
	if body == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	raw, err := json.Marshal(body)
	if err != nil {
		panic("server: an answer does not marshal")
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n'))
}
