package rotate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

// ErrToken is returned when a provider's API does not take the token, or there
// is none.
var ErrToken = errors.New("no token that may do this: store one in the field " + shape.ValueField + " of the secret that token names in the server config, with the scopes in docs/rotation.md")

const (
	wordDigitalOcean = "digitalocean"
	keysURL          = "https://api.digitalocean.com/v2/spaces/keys"
	// signingRegion is what Spaces expects in a signature, wherever a bucket is.
	signingRegion = "us-east-1"
	// maxAnswer is far more than a page of keys needs.
	maxAnswer = 8 << 20
	keysPage  = 200
)

var (
	spacesRegion = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
	// accessKeyID keeps a stored value from being another path of the API.
	accessKeyID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

// checkSpaces returns every mistake in the settings for access keys.
func (s Settings) checkSpaces() error {
	var errs []error
	if !reflect.DeepEqual(s, Settings{With: s.With, Grace: s.Grace, Token: s.Token, Region: s.Region, Buckets: s.Buckets, FullAccess: s.FullAccess}) {
		errs = append(errs, errors.New("digitalocean-spaces takes only grace, token, region, buckets and full_access"))
	}
	if _, ok := store.ParseAddress(s.Token); !ok {
		errs = append(errs, errors.New("token: name the secret in Fob that has the DigitalOcean token, as PROJECT/SECRET/ENV"))
	}
	if !spacesRegion.MatchString(s.Region) {
		errs = append(errs, errors.New("region: name the region of the buckets, such as nyc3"))
	}
	switch {
	case s.FullAccess && len(s.Buckets) > 0:
		errs = append(errs, errors.New("use buckets or full_access, not both"))
	case !s.FullAccess && len(s.Buckets) == 0:
		errs = append(errs, errors.New("buckets: list what a key may do in each bucket, such as {example-assets: readwrite}, or set full_access: true for every bucket of the account"))
	}
	for _, bucket := range slices.Sorted(maps.Keys(s.Buckets)) {
		if !backup.ValidBucketName(bucket) {
			errs = append(errs, fmt.Errorf("buckets: %q is not the name of a bucket", bucket))
		}
		if can := s.Buckets[bucket]; can != "read" && can != "readwrite" {
			errs = append(errs, fmt.Errorf("buckets: %s: use read or readwrite", bucket))
		}
	}
	return errors.Join(errs...)
}

// CheckToken reports whether the store has a token for s. It does not try it.
func CheckToken(ctx context.Context, st *store.Store, s Settings) error {
	_, err := readToken(ctx, st, s)
	return err
}

func readToken(ctx context.Context, st *store.Store, s Settings) (redact.Value, error) {
	at, _ := store.ParseAddress(s.Token) // checked with the config
	secret, err := st.Get(ctx, at)
	if errors.Is(err, store.ErrNotFound) {
		return redact.Value{}, ErrToken
	}
	if err != nil {
		return redact.Value{}, err
	}
	token := secret.Fields[shape.ValueField]
	if len(token.Reveal()) == 0 {
		return redact.Value{}, ErrToken
	}
	return token, nil
}

// spaces makes access keys for DigitalOcean Spaces. A key is named after its
// rotation, and the API tells its secret half only once: one that was not saved
// is of no use, and Sweep deletes it.
//
// No error of its own has more than a status in it. Those of net/http have the
// URL, and with it the ID of a key.
type spaces struct {
	store   *store.Store
	client  http.Client
	observe Observe
	// A new key takes a moment to work. Verify tries for patience, with a pause in
	// between, and after that the rotation goes by its own schedule.
	patience, pause time.Duration
}

func newSpaces(st *store.Store, outside http.RoundTripper, observe Observe) spaces {
	client := http.Client{Transport: outside, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return spaces{st, client, observe, 20 * time.Second, 2 * time.Second}
}

type spacesGrant struct {
	Bucket     string `json:"bucket"`
	Permission string `json:"permission"`
}

func keyName(j Job) string { return "fob-" + j.ID }

// keyID returns the ID in f, if it is one.
func keyID(f Fields) (string, bool) {
	id := string(f[backup.FieldKeyID].Reveal())
	return id, accessKeyID.MatchString(id)
}

func (s spaces) Create(ctx context.Context, j Job) (Fields, error) {
	if _, ok := keyID(j.Old); !ok {
		return nil, ErrUnsuitable // it could not be revoked
	}
	grants := []spacesGrant{}
	for _, bucket := range slices.Sorted(maps.Keys(j.Settings.Buckets)) {
		grants = append(grants, spacesGrant{bucket, j.Settings.Buckets[bucket]})
	}
	if j.Settings.FullAccess {
		grants = []spacesGrant{{"", "fullaccess"}}
	}
	var made struct {
		Key struct {
			ID     string `json:"access_key"`
			Secret string `json:"secret_key"`
		} `json:"key"`
	}
	if err := s.api(ctx, j, http.MethodPost, "", map[string]any{"name": keyName(j), "grants": grants}, &made, http.StatusCreated); err != nil {
		return nil, err
	}
	fields := Fields{backup.FieldKeyID: redact.New([]byte(made.Key.ID)), backup.FieldSecretKey: redact.New([]byte(made.Key.Secret))}
	if _, ok := keyID(fields); !ok || made.Key.Secret == "" {
		return nil, errors.New("the answer has no key")
	}
	return fields, nil
}

// Verify asks for each bucket with the new key, or for the list of buckets if it
// is for all of them. It writes nothing.
func (s spaces) Verify(ctx context.Context, j Job, made Fields) error {
	paths := []string{""}
	if !j.Settings.FullAccess {
		paths = slices.Sorted(maps.Keys(j.Settings.Buckets))
	}
	until := time.Now().Add(s.patience)
	for _, path := range paths {
		for {
			err := s.reach(ctx, j.Settings.Region, path, made)
			if err == nil {
				break
			}
			if time.Now().Add(s.pause).After(until) {
				return err
			}
			select {
			case <-ctx.Done():
				return err
			case <-time.After(s.pause):
			}
		}
	}
	return nil
}

func (s spaces) reach(ctx context.Context, region, path string, login Fields) error {
	method := http.MethodHead
	if path == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+region+".digitaloceanspaces.com/"+path, http.NoBody)
	if err != nil {
		return errors.New("the region or the bucket does not make a URL")
	}
	empty := sha256.Sum256(nil)
	backup.Sign(req, backup.Credentials{KeyID: login[backup.FieldKeyID], SecretKey: login[backup.FieldSecretKey]}, signingRegion, hex.EncodeToString(empty[:]), time.Now())
	status, _, err := s.do(req, http.StatusOK)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("the storage answered %d", status)
	}
	return err
}

// Enable has nothing to do: a key works once it is made.
func (spaces) Enable(context.Context, Job, Fields) error { return nil }

// Unused cannot tell: the API does not say who uses a key.
func (spaces) Unused(context.Context, Job) error { return nil }

func (s spaces) Revoke(ctx context.Context, j Job) error {
	id, ok := keyID(j.Old)
	if !ok {
		return ErrUnsuitable
	}
	return s.remove(ctx, j, id)
}

func (s spaces) Remove(ctx context.Context, j Job, _ Fields) error { return s.Sweep(ctx, j, nil) }

func (s spaces) Sweep(ctx context.Context, j Job, keep Fields) error {
	kept, ok := keyID(keep)
	if keep != nil && !ok {
		return ErrUnsuitable // or the key in use would be deleted
	}
	type key struct {
		Name string `json:"name"`
		ID   string `json:"access_key"`
	}
	var orphans []string
	for page, more := 1, true; more; page++ {
		var list struct {
			Keys  []key `json:"keys"`
			Links struct {
				Pages struct {
					Next string `json:"next"`
				} `json:"pages"`
			} `json:"links"`
		}
		// Not filtered by name: whether the API then wants all of it is not
		// documented.
		if err := s.api(ctx, j, http.MethodGet, "?per_page="+strconv.Itoa(keysPage)+"&page="+strconv.Itoa(page), nil, &list, http.StatusOK); err != nil {
			return err
		}
		for _, k := range list.Keys {
			if k.Name == keyName(j) && k.ID != kept && accessKeyID.MatchString(k.ID) {
				orphans = append(orphans, k.ID)
			}
		}
		more = list.Links.Pages.Next != "" && len(list.Keys) > 0
	}
	var errs []error
	for _, id := range orphans {
		errs = append(errs, s.remove(ctx, j, id))
	}
	return errors.Join(errs...)
}

// remove deletes the key with an ID. One that is gone already is no error.
func (s spaces) remove(ctx context.Context, j Job, id string) error {
	return s.api(ctx, j, http.MethodDelete, "/"+id, nil, nil, http.StatusNoContent, http.StatusNotFound)
}

// api calls the API for keys and reads its answer into out, unless that is nil. An
// answer with a status that is not among fine is an error.
func (s spaces) api(ctx context.Context, j Job, method, path string, in, out any, fine ...int) error {
	token, err := readToken(ctx, s.store, j.Settings)
	if err != nil {
		return err
	}
	var body []byte
	if in != nil {
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, keysURL+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("the ID of the key does not make a URL")
	}
	req.Header.Set("Authorization", "Bearer "+string(token.Reveal()))
	req.Header.Set("Content-Type", "application/json")
	status, answer, err := s.do(req, fine...)
	switch {
	case err != nil:
		return err
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return ErrToken
	case !slices.Contains(fine, status):
		return fmt.Errorf("the API answered %d", status)
	}
	if out != nil && json.Unmarshal(answer, out) != nil {
		return errors.New("the API's answer is not what its documentation says")
	}
	return nil
}

func (s spaces) do(req *http.Request, fine ...int) (status int, answer []byte, err error) {
	start := time.Now()
	defer func() {
		s.observe(req.Context(), wordDigitalOcean, time.Since(start), err == nil && slices.Contains(fine, status))
	}()
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, errNoAnswer
	}
	defer resp.Body.Close()
	answer, err = io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return 0, nil, errNoAnswer
	}
	return resp.StatusCode, answer, nil
}

var errNoAnswer = errors.New("no answer: check that the servers can reach api.digitalocean.com and the region's digitaloceanspaces.com")
