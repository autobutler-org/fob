package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

var (
	// ErrNoAddress is returned when the secret with an address cannot be used.
	ErrNoAddress = errors.New("no address to call: store a URL that starts with https:// in the field " + shape.ValueField + " of the secret that alerts names in the server config")
	// ErrDelivery is returned when a call did not work.
	ErrDelivery = errors.New("the service did not take the call")
)

// callTimeout is the most time one call may take.
const callTimeout = 10 * time.Second

// Address returns the URL that is stored at a.
func Address(ctx context.Context, st *store.Store, a store.Address) (redact.Value, error) {
	secret, err := st.Get(ctx, a)
	if errors.Is(err, store.ErrNotFound) {
		return redact.Value{}, ErrNoAddress
	}
	if err != nil {
		return redact.Value{}, err
	}
	value := secret.Fields[shape.ValueField]
	u, err := url.Parse(string(value.Reveal()))
	if err != nil || u.Hostname() == "" || u.Scheme != "https" && (u.Scheme != "http" || !db.Loopback(u.Hostname())) {
		return redact.Value{}, ErrNoAddress
	}
	return value, nil
}

// Beat calls the heartbeat address, which is stored at a. Whoever watches that
// raises the alarm when the calls stop. The caller has a lease on the work.
func Beat(ctx context.Context, st *store.Store, l store.Lease, a store.Address, observe func(ctx context.Context, took time.Duration, ok bool)) error {
	to, err := Address(ctx, st, a)
	if err != nil {
		return err
	}
	if err := st.Holds(ctx, l); err != nil {
		return err
	}
	return call(ctx, http.MethodGet, to, nil, observe)
}

func post(ctx context.Context, to redact.Value, text string, observe func(context.Context, time.Duration, bool)) error {
	body, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		return err
	}
	return call(ctx, http.MethodPost, to, body, observe)
}

// call never returns the error of net/http, which has the URL in it.
func call(ctx context.Context, method string, to redact.Value, body []byte, observe func(context.Context, time.Duration, bool)) (err error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, string(to.Reveal()), bytes.NewReader(body))
	if err != nil {
		return ErrNoAddress
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	start := time.Now()
	defer func() { observe(ctx, time.Since(start), err == nil) }()
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return ErrDelivery
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%w: it answered %d", ErrDelivery, resp.StatusCode)
	}
	return nil
}
