package client

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
)

type answering func(*http.Request) (*http.Response, error)

func (a answering) RoundTrip(req *http.Request) (*http.Response, error) { return a(req) }

// FuzzAnswers gives the client whatever an address that is not a Fob server may
// answer. A wait before the next try is never less than a second, or the client
// would flood a server that is down.
func FuzzAnswers(f *testing.F) {
	for _, body := range []string{
		"", "null", "<html>", `{"errors":["conflict"]}`, `{"errors":[]}`, `{"errors":[null]}`, `{"errors":"x"}`, `{"data":null}`,
		`{"data":{"data":{"value":"x"},"metadata":{"version":4,"state":"current","created_time":"2026-01-02T03:04:05Z"}}}`,
		`{"data":{"version":4},"warnings":["same value"]}`,
		`{"data":{"current_version":2,"latest_version":2,"versions":{"2":{"version":2,"state":"current"}},"custom_metadata":{"a":"b"},"metadata_revision":1}}`,
		`{"data":{"keys":["db/dev"]}}`, `{"auth":{"client_token":"fob_x_y","expire_time":"2026-01-02T03:04:05Z","policies":["dev"]}}`,
		`{"data":{"project":"p","revision":3,"environments":{"dev":{}},"secrets":{"db":{"fields":{"url":"url"},"state":"active","values":{"dev":"set"},"due":{"dev":"2026-01-02T03:04:05Z"}}}}}`,
		`{"data":{"project":"p","environment":"dev","workloads":["w"],"secrets":{"db":{"status":"unset","declared":{"fields":{"url":"url"}},"missing":["url"]}}}}`,
		`{"data":{"environments":[{"name":"preview-1","preview":{"from":"dev","expires_at":"2026-01-02T03:04:05Z"}}],"users":[{"username":"dana"}],"sessions":[{"accessor":"x"}],"ended":2}}`,
	} {
		for _, status := range []uint16{200, 409, 503} {
			f.Add(status, "", []byte(body))
		}
	}
	for _, wait := range []string{"5", "-5", "0", "x", "9223372037"} {
		f.Add(uint16(503), wait, []byte(`{"errors":["try again"]}`))
	}
	f.Fuzz(func(t *testing.T, code uint16, retryAfter string, body []byte) {
		status := 100 + int(code)%500
		c := &Client{origin: "https://fob.example.com", token: redact.New([]byte("fob_x_y")), http: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: answering(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: status, Status: http.StatusText(status), Header: http.Header{"Retry-After": {retryAfter}},
					Body: io.NopCloser(bytes.NewReader(body)), Request: req,
				}, nil
			}),
		}}
		ctx, failed := t.Context(), status < 200 || status > 299
		var out any
		if wait, err := c.once(ctx, http.MethodGet, "/", nil, &out); failed && (!IsStatus(err, status) || wait < time.Second) {
			t.Fatalf("the answer %d with Retry-After %q = %v, wait %v", status, retryAfter, err, wait)
		}
		for name, call := range map[string]func(context.Context) error{
			"Get":          func(ctx context.Context) error { _, err := c.Get(ctx, address, 0); return err },
			"Put":          func(ctx context.Context) error { _, _, err := c.Put(ctx, address, nil, time.Time{}, 1); return err },
			"Metadata":     func(ctx context.Context) error { _, err := c.Metadata(ctx, address); return err },
			"Rotation":     func(ctx context.Context) error { _, err := c.Rotation(ctx, address); return err },
			"List":         func(ctx context.Context) error { _, err := c.List(ctx, "p"); return err },
			"Shape":        func(ctx context.Context) error { _, err := c.Shape(ctx, "p"); return err },
			"ApplyShape":   func(ctx context.Context) error { _, err := c.ApplyShape(ctx, "p", shape.Shape{}, ""); return err },
			"PruneShape":   func(ctx context.Context) error { _, err := c.PruneShape(ctx, "p"); return err },
			"Check":        func(ctx context.Context) error { _, err := c.Check(ctx, "p", "dev", "", nil); return err },
			"Environments": func(ctx context.Context) error { _, err := c.Environments(ctx, "p"); return err },
			"CreatePreview": func(ctx context.Context) error {
				_, err := c.CreatePreview(ctx, "p", "x", "dev", "1d", false)
				return err
			},
			"Self":             func(ctx context.Context) error { _, err := c.Self(ctx); return err },
			"LogIn":            func(ctx context.Context) error { _, err := c.LogIn(ctx, "dana", redact.Value{}); return err },
			"AddUser":          func(ctx context.Context) error { _, err := c.AddUser(ctx, "dana"); return err },
			"Users":            func(ctx context.Context) error { _, err := c.Users(ctx); return err },
			"Sessions":         func(ctx context.Context) error { _, err := c.Sessions(ctx); return err },
			"RevokeSessionsOf": func(ctx context.Context) error { _, err := c.RevokeSessionsOf(ctx, "dana"); return err },
		} {
			if err := call(ctx); failed && err == nil {
				t.Errorf("%s took the answer %d for a success", name, status)
			} else if err != nil && strings.Contains(err.Error(), "fob_x_y") && !bytes.Contains(body, []byte("fob_x_y")) {
				t.Errorf("%s has the token in its error", name)
			}
		}
	})
}
