package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"

	"github.com/autobutler-org/fob/internal/redact"
)

// GitHubToken asks GitHub Actions for a token about the job this runs in, made
// for audience. caFile names extra certificate authorities, as for New. The
// request may use classical TLS, which is what GitHub offers.
func GitHubToken(ctx context.Context, caFile, audience string) (redact.Value, error) {
	fail := func(err error) (redact.Value, error) { return redact.Value{}, err }
	address, bearer := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if address == "" || bearer == "" {
		return fail(errors.New("GitHub gives this job no token: set `permissions: {id-token: write}` in the workflow. Outside GitHub Actions, pass --token-file and --issuer"))
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" {
		return fail(errors.New("ACTIONS_ID_TOKEN_REQUEST_URL is not an https:// URL: use the one GitHub sets"))
	}
	query := u.Query()
	query.Set("audience", audience)
	u.RawQuery = query.Encode()

	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		if cfg.RootCAs, err = authorities(caFile); err != nil {
			return fail(err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fail(errors.New("ACTIONS_ID_TOKEN_REQUEST_URL is not a URL: use the one GitHub sets"))
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := httpClient(cfg).Do(req)
	if err != nil {
		return fail(fmt.Errorf("ask GitHub for a token (run the job again if this passes): %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("GitHub answered %s when asked for a token: check the workflow's id-token permission, and run the job again", resp.Status))
	}
	var out struct {
		Value string `json:"value"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(&out) != nil || out.Value == "" {
		return fail(errors.New("GitHub's answer holds no token: run the job again"))
	}
	return redact.New([]byte(out.Value)), nil
}
