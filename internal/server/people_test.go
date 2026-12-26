package server

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/password"
)

const goodPassword = "correct horse battery staple"

func TestPersonLifecycle(t *testing.T) {
	site := newSite(t)
	a, b := site.start(t), site.start(t)
	sam := a.person(t, "sam", goodPassword)

	added := a.want(t, 200, "POST", "/v1/fob/users", sam, `{"username":"dana"}`)
	code, _ := added.field(t, "setup_code").(string)
	if len(code) < 26 {
		t.Fatalf("setup code = %q", code)
	}
	for pw, why := range map[string]string{"fourteen chars": "too short", "my name is dana 123": "holds the username"} {
		a.want(t, 400, "POST", "/v1/fob/login", "", setupBody("dana", code, pw))
		_ = why
	}
	a.want(t, 401, "POST", "/v1/fob/login", "", setupBody("dana", "wrong", goodPassword))
	a.want(t, 401, "POST", "/v1/fob/login", "", setupBody("sam", code, goodPassword))
	dana := b.want(t, 200, "POST", "/v1/fob/login", "", setupBody("dana", code, goodPassword)).token(t)
	a.want(t, 401, "POST", "/v1/fob/login", "", setupBody("dana", code, goodPassword+"2"))

	// What the developers role says, and nothing else.
	admin := site.token(t, "admin")
	a.want(t, 200, "POST", "/v1/secret/data/"+demoProd, admin, `{"data":{"value":"live"}}`)
	b.want(t, 200, "POST", "/v1/secret/data/"+demoDev, dana, `{"data":{"value":"mine"}}`)
	b.want(t, 200, "GET", "/v1/secret/metadata/"+demoProd, dana, "")
	b.want(t, 403, "GET", "/v1/secret/data/"+demoProd, dana, "")
	b.want(t, 403, "POST", "/v1/secret/data/"+demoProd, dana, `{"data":{"value":"x"}}`)
	b.want(t, 403, "GET", "/v1/fob/users", dana, "")
	b.want(t, 403, "POST", "/v1/fob/users/sam/reset", dana, "")
	b.want(t, 403, "GET", "/v1/fob/users", admin, "")

	// A change of password ends the other sessions, on every server.
	other := a.want(t, 200, "POST", "/v1/fob/login", "", loginBody("dana", goodPassword)).token(t)
	b.want(t, 401, "POST", "/v1/fob/password", dana, `{"current_password":"not it at all, sorry","new_password":"another good long one"}`)
	b.want(t, 400, "POST", "/v1/fob/password", dana, fmt.Sprintf(`{"current_password":%q,"new_password":"short"}`, goodPassword))
	b.want(t, 204, "POST", "/v1/fob/password", dana, fmt.Sprintf(`{"current_password":%q,"new_password":"another good long one"}`, goodPassword))
	a.want(t, 403, "POST", "/v1/fob/password", admin, `{}`)
	for _, s := range []*running{a, b} {
		s.want(t, 401, "GET", "/v1/auth/token/lookup-self", other, "")
		s.want(t, 200, "GET", "/v1/auth/token/lookup-self", dana, "")
	}
	a.want(t, 401, "POST", "/v1/fob/login", "", loginBody("dana", goodPassword))

	// So does a reset, which also ends the password.
	reset := a.want(t, 200, "POST", "/v1/fob/users/dana/reset", sam, "")
	b.want(t, 401, "GET", "/v1/auth/token/lookup-self", dana, "")
	a.want(t, 401, "POST", "/v1/fob/login", "", loginBody("dana", "another good long one"))
	code, _ = reset.field(t, "setup_code").(string)
	dana = a.want(t, 200, "POST", "/v1/fob/login", "", setupBody("dana", code, goodPassword)).token(t)

	// Sessions.
	if got := a.want(t, 200, "GET", "/v1/fob/sessions", sam, ""); !strings.Contains(got.body, `"dana"`) || strings.Contains(got.body, dana) {
		t.Errorf("sessions = %s", got.body)
	}
	a.want(t, 404, "DELETE", "/v1/fob/sessions/nope", sam, "")
	if got := a.want(t, 200, "DELETE", "/v1/fob/users/dana/sessions", sam, ""); got.field(t, "ended") != 1.0 {
		t.Errorf("ended = %s", got.body)
	}
	b.want(t, 401, "GET", "/v1/auth/token/lookup-self", dana, "")

	// Disabling is for good.
	dana = b.want(t, 200, "POST", "/v1/fob/login", "", loginBody("dana", goodPassword)).token(t)
	a.want(t, 204, "POST", "/v1/fob/users/dana/disable", sam, "")
	b.want(t, 401, "GET", "/v1/auth/token/lookup-self", dana, "")
	a.want(t, 401, "POST", "/v1/fob/login", "", loginBody("dana", goodPassword))
	a.want(t, 409, "POST", "/v1/fob/users", sam, `{"username":"dana"}`)
	a.want(t, 409, "POST", "/v1/fob/users/dana/reset", sam, "")
	a.want(t, 404, "POST", "/v1/fob/users/nobody/disable", sam, "")
	a.want(t, 400, "POST", "/v1/fob/users", sam, `{"username":"Not A Name"}`)
	if got := a.want(t, 200, "GET", "/v1/fob/users", sam, ""); !strings.Contains(got.body, `"disabled"`) || !strings.Contains(got.body, `"active"`) {
		t.Errorf("users = %s", got.body)
	}
}

func TestFailedLoginsLookTheSame(t *testing.T) {
	site := newSite(t)
	site.cfg.ProxyProtocol = []string{"127.0.0.0/8"}
	site.cost = password.Params{MemoryKiB: 16 << 10, Passes: 3, Lanes: 1}
	s := site.start(t)
	s.person(t, "dana", goodPassword)
	s.person(t, "gone", goodPassword)
	if err := site.store.DisableAccount(t.Context(), "gone"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := site.store.AddAccount(t.Context(), "waiting"); err != nil {
		t.Fatal(err)
	}
	kinds := []string{"dana", "gone", "waiting", "nobody", "Not a username \u0000"}
	took := map[string][]time.Duration{}
	var first reply
	for round := range 7 {
		for i, username := range kinds {
			from := s.from(t, fmt.Sprintf("192.0.2.%d", 1+round*len(kinds)+i))
			from.call(t, "GET", "/healthz", "", "") // so that the handshake is not timed
			before, start := site.hashes.Load(), time.Now()
			got := from.want(t, 401, "POST", "/v1/fob/login", "", strings.ReplaceAll(loginBody(username, "wrong, but long enough"), `\x00`, `\u0000`))
			took[username] = append(took[username], time.Since(start))
			if n := site.hashes.Load() - before; n != 1 {
				t.Errorf("%q cost %d hashes, want 1", username, n)
			}
			got.header.Del("Date")
			if first.status == 0 {
				first = got
			}
			if got.body != first.body || !maps.EqualFunc(got.header, first.header, slices.Equal) {
				t.Errorf("%q: %v %s, but another failure is %v %s", username, got.header, got.body, first.header, first.body)
			}
		}
	}
	median := func(username string) time.Duration {
		slices.Sort(took[username])
		return took[username][len(took[username])/2]
	}
	// Leaving the hash out would make a kind many times faster.
	for _, username := range kinds {
		if m, want := median(username), median("dana"); m < want*6/10 || m > want*16/10 {
			t.Errorf("%q takes %s, a wrong password %s", username, m, want)
		}
	}
}

func TestParallelGuessesOverTwoServers(t *testing.T) {
	site := newSite(t)
	servers := []*running{site.start(t), site.start(t)}
	servers[0].person(t, "dana", goodPassword)
	var mu sync.Mutex
	statuses := map[int]int{}
	var wg sync.WaitGroup
	start := time.Now()
	for i := range 50 {
		wg.Go(func() {
			got := servers[i%2].call(t, "POST", "/v1/fob/login", "", loginBody("dana", fmt.Sprintf("guess number %d, long", i)))
			mu.Lock()
			defer mu.Unlock()
			statuses[got.status]++
			if got.status == 429 && got.header.Get("Retry-After") == "" {
				t.Error("a 429 without Retry-After")
			}
		})
	}
	wg.Wait()
	// Five are free. Then one more each time a delay of 1, 2, 4... s is over.
	allowed := 5
	for spent := time.Second; spent <= time.Since(start); spent = spent*2 + time.Second {
		allowed++
	}
	if statuses[401] < 5 || statuses[401] > allowed || statuses[401]+statuses[429] != 50 {
		t.Errorf("statuses = %v, want from 5 to %d guesses checked", statuses, allowed)
	}
	// Even the right password waits, and an operator can lift that.
	servers[1].want(t, 429, "POST", "/v1/fob/login", "", loginBody("dana", goodPassword))
	sam := servers[0].person(t, "sam", goodPassword)
	servers[0].want(t, 204, "POST", "/v1/fob/users/dana/unlock", sam, "")
	servers[1].want(t, 200, "POST", "/v1/fob/login", "", loginBody("dana", goodPassword))
}

func TestLoginFloodLeavesReadsAlone(t *testing.T) {
	site := newSite(t)
	site.cfg.ProxyProtocol = []string{"127.0.0.1/32"}
	site.cost = password.Standard
	s := site.start(t)
	token := site.token(t, "admin")
	var wg sync.WaitGroup
	var mu sync.Mutex
	statuses := map[int]int{}
	for i := range 100 {
		from := s.from(t, fmt.Sprintf("198.51.100.%d", i+1))
		wg.Go(func() {
			got := from.call(t, "POST", "/v1/fob/login", "", loginBody(fmt.Sprintf("user-%d", i), goodPassword))
			mu.Lock()
			defer mu.Unlock()
			statuses[got.status]++
			if got.status == 503 && got.header.Get("Retry-After") == "" {
				t.Error("a 503 without Retry-After")
			}
		})
	}
	for range 20 {
		s.want(t, 200, "GET", "/v1/auth/token/lookup-self", token, "")
	}
	wg.Wait()
	if statuses[401] < 4 || statuses[401]+statuses[503] != 100 {
		t.Errorf("statuses = %v, want only 401 and 503", statuses)
	}
}

func TestProxyAddress(t *testing.T) {
	for name, tt := range map[string]struct {
		trusted string
		last    int
	}{
		"from the balancer":     {"127.0.0.1/32", 401}, // each address has its own five
		"from an untrusted one": {"10.0.0.0/8", 429},   // all count as 127.0.0.1
	} {
		t.Run(name, func(t *testing.T) {
			site := newSite(t)
			site.cfg.ProxyProtocol = []string{tt.trusted}
			s := site.start(t)
			var last int
			for i := range 6 {
				last = s.from(t, fmt.Sprintf("203.0.113.%d", i+1)).call(t, "POST", "/v1/fob/login", "", loginBody("dana", goodPassword)).status
			}
			if last != tt.last {
				t.Errorf("the sixth login = %d, want %d", last, tt.last)
			}
			s.want(t, 200, "GET", "/healthz", "", "") // no header at all is fine
		})
	}
}
