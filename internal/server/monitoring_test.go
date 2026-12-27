package server

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// prometheusNames returns the names that the catalog's metrics have in
// Prometheus, with the labels of each.
func prometheusNames(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile("../../docs/observability.md")
	if err != nil {
		t.Fatal(err)
	}
	units := map[string]string{"s": "_seconds", "By": "_bytes", "1": "_ratio", "%": "_percent"}
	row := regexp.MustCompile("^\\| `([^`]+)` \\| ([a-z -]+) \\| (\\S+) \\|")
	names := map[string][]string{}
	for line := range strings.Lines(string(raw)) {
		m := row.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		var labels []string
		for _, attribute := range catalog(t)[m[1]] {
			labels = append(labels, strings.ReplaceAll(attribute, ".", "_"))
		}
		name := strings.ReplaceAll(m[1], ".", "_") + units[m[3]]
		switch m[2] {
		case "counter":
			names[name+"_total"] = labels
		case "histogram":
			names[name+"_bucket"], names[name+"_sum"], names[name+"_count"] = append(labels, "le"), labels, labels
		default:
			names[name] = labels
		}
	}
	return names
}

// TestMonitoringUsesTheCatalog: a metric or a label that Fob does not export
// would leave a panel empty and an alert silent.
func TestMonitoringUsesTheCatalog(t *testing.T) {
	known := prometheusNames(t)
	ofProbe := []string{"probe_success", "probe_ssl_earliest_cert_expiry"} // the blackbox exporter's
	fromPrometheus := []string{"job", "instance"}
	metric := regexp.MustCompile(`\b((?:fob|http|db|go|probe)_[a-z0-9_]+)(?:\{([^}]*)\})?`)
	label := regexp.MustCompile(`([a-z_]+)\s*(?:=~|!=|!~|=)`)
	for _, file := range []string{"rules.yaml", "dashboard.json"} {
		raw, err := os.ReadFile("../../packaging/monitoring/" + file)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for line := range strings.Lines(string(raw)) {
			if strings.Contains(line, "description") || strings.Contains(line, "summary") || strings.HasPrefix(line, "#") {
				continue
			}
			line = strings.ReplaceAll(line, `\"`, `"`)
			for _, m := range metric.FindAllStringSubmatch(line, -1) {
				labels, ok := known[m[1]]
				if isLabel(known, m[1]) {
					continue // in a by (...) or a legend
				}
				if !ok && !slices.Contains(ofProbe, m[1]) {
					t.Errorf("%s uses %s, which is not in docs/observability.md", file, m[1])
					continue
				}
				found++
				for _, l := range label.FindAllStringSubmatch(m[2], -1) {
					if !slices.Contains(labels, l[1]) && !slices.Contains(fromPrometheus, l[1]) {
						t.Errorf("%s selects %s by %s, which it does not have", file, m[1], l[1])
					}
				}
			}
		}
		if found < 10 {
			t.Errorf("only %d metrics found in %s; does this test still read it?", found, file)
		}
	}

	// The names above are worked out from the catalog, so compare them with real
	// ones.
	clearOTel(t)
	site := newSite(t)
	s := site.start(t)
	s.want(t, 404, "GET", "/v1/secret/data/"+demoDev, site.token(t, "dev"), "")
	for line := range strings.Lines(s.scrape(t)) {
		name, _, _ := strings.Cut(line, "{")
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "target_info") || strings.HasPrefix(line, "otel_") {
			continue
		}
		if _, ok := known[name]; !ok {
			t.Errorf("/metrics has %s, and the catalog would give no such name", name)
		}
	}
}

func isLabel(known map[string][]string, name string) bool {
	for _, labels := range known {
		if slices.Contains(labels, name) {
			return true
		}
	}
	return false
}
