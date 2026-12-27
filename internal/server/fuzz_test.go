package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/rotate"
)

// FuzzRequests sends any body to any route as someone who may do everything.
// Whatever a client sends, it must not look like a fault of the server. What
// earlier requests stored stays, so a failure may need them too.
func FuzzRequests(f *testing.F) {
	site := newSite(f)
	site.cfg.Roles["all"] = policy.Role{Accounts: true, Allow: append(slices.Clone(site.cfg.Roles["admin"].Allow),
		policy.Rule{Project: "*", Shape: policy.Full}, policy.Rule{Project: "*", Env: []string{"previews"}, Can: policy.Write})}
	site.cfg.Rotators = map[string]rotate.Settings{"demo/db/dev": {With: rotate.KindRandom}}
	s := site.start(f)
	token := site.token(f, "all")

	all := slices.DeleteFunc(routes(), func(r route) bool { return r.action == "logout" }) // it would end the session
	const good = `{"data":{"value":"x"},"expires_at":"2100-01-02T03:04:05Z","options":{"cas":0},"custom_metadata":{"a":"b"},"commit":"abcdef1",
		"shape":{"environments":{"dev":{},"staging":{},"prod":{}},"secrets":{"db":{"fields":{"value":"string"}}}},
		"project":"demo","environment":"dev","secrets":["db"],"deploys":"demo","name":"preview-1","from":"dev","ttl":"1d","copy":true,
		"username":"dana","password":"correct horse battery","setup_code":"x","current_password":"x","new_password":"correct horse staple","role":"x","jwt":"a.b.c"}`
	for i := range all {
		f.Add(uint8(i), "db", "1", good)
		f.Add(uint8(i), "\x00", "\x00", strings.NewReplacer(`"dev"`, `"\u0000"`, `"dana"`, `"\u0000"`, `"db"`, `"\u0000"`, `"x"`, `"\u0000"`).Replace(good))
	}
	for _, body := range []string{"", "null", "[]", `{"data":null}`, `{"data":{"":""}}`, `{"options":{"cas":-1}}`, "\xff", "not JSON"} {
		f.Add(uint8(1), "db", "-1", body)
	}
	f.Fuzz(func(t *testing.T, which uint8, name, version, body string) {
		method, path, _ := strings.Cut(all[int(which)%len(all)].pattern, " ")
		fill := strings.NewReplacer("{project}", "demo", "{environment}", "dev", "{issuer}", "github", "{secret}", url.PathEscape(name), "{username}", url.PathEscape(name), "{id}", url.PathEscape(name))
		path = fill.Replace(path)
		s.log.mu.Lock()
		s.log.buf.Reset() // it would grow for as long as this runs
		s.log.mu.Unlock()
		path += "?version=" + url.QueryEscape(version)
		got := s.call(t, method, path, token, body)
		// Under this load a connection to Postgres can take too long. That passes,
		// unlike what the request itself has caused.
		for try := 0; try < 5 && got.status == http.StatusServiceUnavailable; try++ {
			time.Sleep(time.Second)
			got = s.call(t, method, path, token, body)
		}
		if got.status >= 500 {
			t.Fatalf("%s %s = %d %s\n%s", method, path, got.status, got.body, s.log)
		}
		if got.status != 204 && !json.Valid([]byte(got.body)) {
			t.Errorf("%s %s = %d %q, which is not JSON", method, path, got.status, got.body)
		}
	})
}
