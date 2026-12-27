package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// scrape returns what /metrics says.
func (r *running) scrape(t *testing.T) string {
	t.Helper()
	rec := httptest.NewRecorder()
	r.metrics.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	return rec.Body.String()
}

func TestServersCountEachOther(t *testing.T) {
	site := newSite(t)
	site.cfg.Digest = "one"
	first := site.start(t)
	site.cfg.Digest = "two"
	second := site.start(t)
	says := func(r *running, servers, configs string) func() bool {
		return func() bool {
			body := r.scrape(t)
			return strings.Contains(body, "\nfob_replicas{") && metricIs(body, "fob_replicas", servers) && metricIs(body, "fob_replica_configs", configs)
		}
	}
	eventually(t, "the first server to see both", says(first, "2", "2"))
	eventually(t, "the second server to see both", says(second, "2", "2"))
	if err := second.stop(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the second server to be gone", says(first, "1", "1"))
}

// metricIs reports whether a sample of the metric has the value.
func metricIs(body, name, value string) bool {
	for line := range strings.Lines(body) {
		if strings.HasPrefix(line, name+"{") && strings.HasSuffix(strings.TrimSpace(line), "} "+value) {
			return true
		}
	}
	return false
}
