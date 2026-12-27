package server

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/password"
	"github.com/autobutler-org/fob/internal/rotate"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/telemetry"
	"github.com/autobutler-org/fob/internal/workload"
)

var (
	errNoRoute  = errors.New("no route")
	errStopping = errors.New("stopping")
	errUnset    = errors.New("declared but unset")
	// errBadShape is for a shape that this server does not accept.
	errBadShape = errors.New("bad shape")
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
	// retryAfter is set when trying again later can work.
	retryAfter time.Duration
}

func answerFor(ctx context.Context, err error) answer {
	const (
		denied   = telemetry.OutcomeDenied
		rejected = telemetry.OutcomeRejected
		fault    = telemetry.OutcomeFault
	)
	if t, ok := errors.AsType[*store.ThrottledError](err); ok {
		return answer{http.StatusTooManyRequests, telemetry.OutcomeThrottled, "", "too many failed logins: wait, then try again", t.Wait}
	}
	if t, ok := errors.AsType[*shape.TypeError](err); ok && t.Type.Valid() {
		return answer{http.StatusUnprocessableEntity, rejected, "", "a value does not have the type that fob.yaml declares for its field: it must be of type " + string(t.Type), 0}
	}
	known := []struct {
		err error
		answer
	}{
		{errNoToken, answer{http.StatusUnauthorized, denied, reasonNoToken, "log in first: send a token", 0}},
		{store.ErrNoSession, answer{http.StatusUnauthorized, denied, reasonBadToken, "this session has ended or never existed: log in again", 0}},
		{errDenied, answer{http.StatusForbidden, denied, reasonNotAllowed, "your role does not allow this, or there is no such secret: ask whoever keeps the server config", 0}},
		{store.ErrLogin, answer{http.StatusUnauthorized, denied, reasonBadLogin, "login failed: check the username and the password or setup code, or ask an operator for `fob user reset`", 0}},
		{workload.ErrToken, answer{http.StatusUnauthorized, denied, reasonBadJWT, "the server refused this token: check that it is from the issuer in the server config, and made for the audience there; for a host, check its clock too", 0}},
		{workload.ErrExpired, answer{http.StatusUnauthorized, denied, reasonExpiredJWT, "this token has expired: ask for a new one, and check the clocks", 0}},
		{workload.ErrUnknownKey, answer{http.StatusUnauthorized, denied, reasonUnknownKey, "this token's signing key is unknown: if the issuer has changed its keys, wait a minute and try again, or ask whoever keeps the server config to replace keys_file, or a host's host_key", 0}},
		{workload.ErrClaims, answer{http.StatusUnauthorized, denied, reasonBadClaims, "this token cannot take that role, or there is no such role or issuer: ask whoever keeps the server config to compare the role's claims with `fob doctor --roles`", 0}},
		{workload.ErrUnavailable, answer{http.StatusServiceUnavailable, fault, "issuer_unavailable", "the server cannot get the issuer's keys: try again, and if it goes on, ask whoever runs the server to check `fob doctor --config`", 10 * time.Second}},
		{password.ErrBusy, answer{http.StatusServiceUnavailable, telemetry.OutcomeThrottled, "", "too many people are logging in: try again", time.Second}},
		{password.ErrWeak, answer{http.StatusBadRequest, rejected, "", "use a password of 15 to 128 characters that does not contain the username", 0}},
		{store.ErrTaken, answer{http.StatusConflict, rejected, "", "that username has an account already, and usernames are not reused: use another, or `fob user reset`", 0}},
		{store.ErrDisabled, answer{http.StatusConflict, rejected, "", "this account is disabled for good: use another username", 0}},
		{store.ErrNotFound, answer{http.StatusNotFound, rejected, "", "not found: check the name with `fob ls`, `fob history`, `fob user ls` or `fob session ls`", 0}},
		{errUnset, answer{http.StatusNotFound, rejected, "", "declared in fob.yaml, but unset in this environment: write it with `fob set`", 0}},
		{shape.ErrUndeclared, answer{http.StatusUnprocessableEntity, rejected, "", "the registered shape does not have this secret, field or environment: declare it in fob.yaml, then run `fob shape apply`", 0}},
		{shape.ErrRenamed, answer{http.StatusUnprocessableEntity, rejected, "", "this secret was renamed, and this is its old name: write or delete it by the new name, which `fob status` shows", 0}},
		{shape.ErrRenamePending, answer{http.StatusUnprocessableEntity, rejected, "", "this is a new name that the main branch has not applied yet: write the secret by its old name until then", 0}},
		{shape.ErrOldName, answer{http.StatusConflict, rejected, "", "this fob.yaml declares a secret under a name that is still the old name of another one: run `fob shape prune` first, or use another name", 0}},
		{store.ErrNewNameTaken, answer{http.StatusConflict, rejected, "", "a renamed secret has values under both names in some environment: delete the one that is not needed with `fob rm`, then apply again", 0}},
		{store.ErrBadPreview, answer{http.StatusBadRequest, rejected, "", "not accepted: the name of a preview environment starts with preview-, and it lasts a number of hours or days, such as 12h or 7d, up to 30d", 0}},
		{store.ErrPreviewExists, answer{http.StatusConflict, rejected, "", "there is a preview environment of that name already: use another, or delete it with `fob env rm`", 0}},
		{store.ErrNoPreview, answer{http.StatusNotFound, rejected, "", "there is no such preview environment: check `fob env ls`, or make it with `fob env create`. A permanent one is a line in fob.yaml", 0}},
		{store.ErrProtected, answer{http.StatusConflict, rejected, "", "values are never copied from a protected environment: use another one as the source, or leave out --copy", 0}},
		{shape.ErrRetired, answer{http.StatusUnprocessableEntity, rejected, "", "this secret is retired: it can be read and not written. To use it again, declare it in fob.yaml on the main branch", 0}},
		{shape.ErrNotApplicable, answer{http.StatusUnprocessableEntity, rejected, "", "fob.yaml marks this secret not_applicable in this environment: remove the marker there and apply it with `shape: full` to set a value", 0}},
		{shape.ErrConflict, answer{http.StatusConflict, rejected, "", "something in this fob.yaml is registered with another declaration already: use the registered one or another name. Only a role with `shape: full` may change it", 0}},
		{store.ErrShapeMisfit, answer{http.StatusConflict, rejected, "", "a current value does not fit its new declaration: write one that does first, or declare a new secret", 0}},
		{store.ErrNoExpiry, answer{http.StatusUnprocessableEntity, rejected, "", "this needs an expiry date in the future: run `fob set` with --expires, such as --expires 2030-01-31", 0}},
		{store.ErrRotating, answer{http.StatusConflict, rejected, "", "a rotation of this secret is in progress: wait for it, or run `fob rotate --abort` to go back", 0}},
		{store.ErrNoRotation, answer{http.StatusNotFound, rejected, "", "there is no such rotation: check the last one of a secret with `fob rotate --status`, or run `fob rotate` to start one", 0}},
		{store.ErrRevoking, answer{http.StatusConflict, rejected, "", "too late: the old credential is being revoked, so there is nothing to go back to. Check `fob rotate --status`, and once it is done, run `fob rotate` for another", 0}},
		{store.ErrRotationPaused, answer{http.StatusConflict, rejected, "", "rotation is paused since a restore: whoever runs the server ends that with `fob rotate --resume`", 0}},
		{store.ErrRotationChanged, answer{http.StatusConflict, rejected, "", "the rotation went on in the meantime: look at `fob rotate --status`, then try again", 0}},
		{rotate.ErrNoRotator, answer{http.StatusUnprocessableEntity, rejected, "", "the servers do not rotate this secret: whoever keeps the server config can name a rotator for it under rotators, or write a new value with `fob set`", 0}},
		{rotate.ErrUnsuitable, answer{http.StatusUnprocessableEntity, rejected, "", "the rotator does not fit the fields of this secret: random needs one of type string; postgres needs url of type url, with at most username and password beside it; digitalocean-spaces needs access_key_id and secret_access_key and no other, both of type string. Change the server config or fob.yaml", 0}},
		{errBadShape, answer{http.StatusBadRequest, rejected, "", "the server does not accept this shape: check fob.yaml, and that the server is not older than this fob", 0}},
		{errNoRoute, answer{http.StatusNotFound, rejected, "", "no such route", 0}},
		{store.ErrConflict, answer{http.StatusConflict, rejected, "", "it changed since you read it: read it again, then retry", 0}},
		{store.ErrInvalid, answer{http.StatusBadRequest, rejected, "", "not accepted: names are 1 to 63 lowercase letters, digits, dots, dashes or underscores; a version needs at least one field and at most 64 KiB; versions start at 1", 0}},
		{errBadRequest, answer{http.StatusBadRequest, rejected, "", "the request is not valid: send UTF-8 JSON whose values are strings, and no cas below 0", 0}},
		{errTooLarge, answer{http.StatusRequestEntityTooLarge, rejected, "", "the request is over 128 KiB", 0}},
		{errStopping, answer{http.StatusServiceUnavailable, fault, "stopping", "this server is stopping: try again", time.Second}},
		{envelope.ErrOpen, answer{http.StatusInternalServerError, fault, "decrypt", "stored data does not decrypt: tell whoever runs the server", 0}},
		{store.ErrWrongRootKey, answer{http.StatusInternalServerError, fault, "root_key", "this server lacks the store's root key: tell whoever runs it", 0}},
		{store.ErrNoSessionKey, answer{http.StatusInternalServerError, fault, "session_key", "the store has no session key: whoever runs the server must run `fob keys init` again", 0}},
	}
	for _, k := range known {
		if errors.Is(err, k.err) {
			return k.answer
		}
	}
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return answer{499, rejected, "canceled", "canceled", 0} // the client left; nobody reads this
	case store.Unavailable(err):
		return answer{http.StatusServiceUnavailable, fault, "database_unavailable", "the server cannot reach its database: try again", time.Second}
	case errors.Is(err, store.ErrAudit):
		return answer{http.StatusInternalServerError, fault, "audit", "the server cannot write its audit log, so it did nothing: tell whoever runs it", 0}
	}
	return answer{http.StatusInternalServerError, fault, "internal", "internal error: tell whoever runs the server", 0}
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
		if a.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(a.retryAfter.Seconds()))))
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
