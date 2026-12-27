// Package rotatetest is a DigitalOcean for tests: its API for Spaces keys, and
// the storage that takes them. Nothing leaves the process.
package rotatetest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/redact"
)

// Grant is what a key may do in a bucket.
type Grant struct {
	Bucket     string `json:"bucket"`
	Permission string `json:"permission"`
}

// Key is one access key.
type Key struct {
	Name   string  `json:"name"`
	ID     string  `json:"access_key"`
	Secret string  `json:"secret_key,omitempty"`
	Grants []Grant `json:"grants"`
	// Inactive is how many more requests the storage refuses it.
	Inactive int `json:"-"`
}

// DigitalOcean answers requests to api.digitalocean.com and to Spaces. Use it as
// the transport of a client.
type DigitalOcean struct {
	// Token is the one that the API takes.
	Token string
	// Prefix is what the ID and the secret half of each new key begin with.
	Prefix string
	// PerPage is the most keys in one page of the list, if not 0.
	PerPage int
	// Inactive is that of new keys.
	Inactive int
	// Next gets the requests to other hosts.
	Next http.RoundTripper
	// Before is called with each request before it has its effect, and After when it
	// has had it. If either returns a status, that is the answer, and -1 is a broken
	// connection. Both may be nil.
	Before, After func(*http.Request) int

	mu   sync.Mutex
	keys []Key
	made int
	// deleted are the IDs of the keys that were, in order.
	deleted []string
}

// Add gives the account a key that was made elsewhere.
func (d *DigitalOcean) Add(k Key) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.keys = append(d.keys, k)
}

// Keys returns the keys of the account.
func (d *DigitalOcean) Keys() []Key {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.keys)
}

// Deleted returns the IDs of the keys that were deleted, in order.
func (d *DigitalOcean) Deleted() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.deleted)
}

// RoundTrip implements http.RoundTripper.
func (d *DigitalOcean) RoundTrip(req *http.Request) (*http.Response, error) {
	answer := d.api
	if region, ok := strings.CutSuffix(req.URL.Host, ".digitaloceanspaces.com"); ok && region != "" {
		answer = d.storage
	} else if req.URL.Host != "api.digitalocean.com" {
		if d.Next == nil {
			return nil, errors.New("a request to another host: " + req.URL.Host)
		}
		return d.Next.RoundTrip(req)
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	w := httptest.NewRecorder()
	refused := func(hook func(*http.Request) int) bool {
		if hook == nil {
			return false
		}
		status := hook(req)
		if status == 0 {
			return false
		}
		w = httptest.NewRecorder()
		if w.Code = status; status > 0 {
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"id":"refused","message":"%s"}`, req.URL)
		}
		return true
	}
	if !refused(d.Before) {
		d.mu.Lock()
		answer(w, req)
		d.mu.Unlock()
		refused(d.After)
	}
	if w.Code < 0 {
		return nil, errors.New("the connection broke")
	}
	resp := w.Result()
	resp.Request = req
	return resp, nil
}

func (d *DigitalOcean) api(w http.ResponseWriter, req *http.Request) {
	const path = "/v2/spaces/keys"
	reply := func(status int, body any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	id, one := strings.CutPrefix(req.URL.Path, path+"/")
	switch {
	case req.Header.Get("Authorization") != "Bearer "+d.Token:
		w.WriteHeader(http.StatusUnauthorized)
	case req.Method == http.MethodPost && req.URL.Path == path:
		var k Key
		if err := json.NewDecoder(req.Body).Decode(&k); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		d.made++
		k.ID, k.Secret, k.Inactive = fmt.Sprintf("%skey-%d", d.Prefix, d.made), fmt.Sprintf("%ssecret-%d", d.Prefix, d.made), d.Inactive
		d.keys = append(d.keys, k)
		reply(http.StatusCreated, map[string]any{"key": k})
	case req.Method == http.MethodGet && req.URL.Path == path:
		size, _ := strconv.Atoi(req.URL.Query().Get("per_page"))
		page, _ := strconv.Atoi(req.URL.Query().Get("page"))
		if d.PerPage > 0 {
			size = min(size, d.PerPage)
		}
		if size < 1 || size > 200 || page < 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		list := []Key{}
		for _, k := range d.keys[min(len(d.keys), (page-1)*size):min(len(d.keys), page*size)] {
			k.Secret = ""
			list = append(list, k)
		}
		links := map[string]any{}
		if page*size < len(d.keys) {
			links["pages"] = map[string]string{"next": "https://api.digitalocean.com" + path + "?page=" + strconv.Itoa(page+1)}
		}
		reply(http.StatusOK, map[string]any{"keys": list, "links": links, "meta": map[string]int{"total": len(d.keys)}})
	case req.Method == http.MethodDelete && one:
		i := slices.IndexFunc(d.keys, func(k Key) bool { return k.ID == id })
		if i < 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		d.keys = slices.Delete(d.keys, i, i+1)
		d.deleted = append(d.deleted, id)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// storage takes a request for a bucket, or for the list of them, that is signed
// with a key that may do that.
func (d *DigitalOcean) storage(w http.ResponseWriter, req *http.Request) {
	w.WriteHeader(func() int {
		bucket := strings.TrimPrefix(req.URL.Path, "/")
		for i, k := range d.keys {
			if !signedWith(req, k) {
				continue
			}
			if d.keys[i].Inactive > 0 {
				d.keys[i].Inactive--
				return http.StatusForbidden
			}
			for _, g := range k.Grants {
				if g.Permission == "fullaccess" || bucket != "" && g.Bucket == bucket {
					return http.StatusOK
				}
			}
		}
		return http.StatusForbidden
	}())
}

func signedWith(req *http.Request, k Key) bool {
	at, err := time.Parse("20060102T150405Z", req.Header.Get("X-Amz-Date"))
	if err != nil {
		return false
	}
	again := req.Clone(req.Context())
	again.Header = maps.Clone(req.Header)
	again.Header.Del("Authorization")
	empty := sha256.Sum256(nil)
	backup.Sign(again, backup.Credentials{KeyID: redact.New([]byte(k.ID)), SecretKey: redact.New([]byte(k.Secret))}, "us-east-1", hex.EncodeToString(empty[:]), at)
	return again.Header.Get("Authorization") == req.Header.Get("Authorization")
}
