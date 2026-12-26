package redact_test

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/redact"
)

const marker = "hunter2-marker"

type nested struct {
	Exported redact.Value
	hidden   redact.Value
}

func TestValueNeverPrintsItsContent(t *testing.T) {
	v := redact.New([]byte(marker))
	n := nested{Exported: v, hidden: v}
	outputs := map[string]string{"String": v.String()}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%p"} {
		outputs[verb] = fmt.Sprintf(verb, v)
		outputs["pointer "+verb] = fmt.Sprintf(verb, &v)
		outputs["nested "+verb] = fmt.Sprintf(verb, n)
		outputs["map "+verb] = fmt.Sprintf(verb, map[string]redact.Value{"k": v})
		outputs["slice "+verb] = fmt.Sprintf(verb, []nested{n})
	}
	outputs["error"] = fmt.Errorf("wrap %v: %w", v, errors.New("x")).Error()
	for name, h := range map[string]func(*bytes.Buffer) slog.Handler{
		"slog text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		"slog json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	} {
		var b bytes.Buffer
		slog.New(h(&b)).Info("m", "value", v, "nested", n, "map", map[string]redact.Value{"k": v})
		outputs[name] = b.String()
	}
	j, err := json.Marshal(map[string]any{"value": v, "pointer": &v, "nested": n})
	if err != nil {
		t.Fatal(err)
	}
	outputs["json"] = string(j)
	x, err := xml.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	outputs["xml"] = string(x)

	hexed, decimal := fmt.Sprintf("%x", marker), strings.Trim(fmt.Sprintf("%d", []byte(marker)), "[]")
	for name, got := range outputs {
		for _, bad := range []string{marker, hexed, strings.ToUpper(hexed), decimal} {
			if strings.Contains(got, bad) {
				t.Errorf("%s printed the secret: %s", name, got)
			}
		}
	}
	for _, name := range []string{"String", "%v", "%+v", "%#v", "%s", "%x"} {
		if outputs[name] != "[redacted]" {
			t.Errorf("%s = %q, want [redacted]", name, outputs[name])
		}
	}
	if string(j) != `{"nested":{"Exported":"[redacted]"},"pointer":"[redacted]","value":"[redacted]"}` {
		t.Errorf("json = %s", j)
	}
}

func TestReveal(t *testing.T) {
	source := []byte(marker)
	v := redact.New(source)
	source[0] = 'X'
	if string(v.Reveal()) != marker {
		t.Errorf("Reveal = %q, want an unchanged copy", v.Reveal())
	}
	if got := (redact.Value{}).Reveal(); got != nil {
		t.Errorf("zero Value reveals %q", got)
	}
}
