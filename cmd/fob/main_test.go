package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestMain lets a test run this binary as fob itself, to kill it partway.
func TestMain(m *testing.M) {
	if os.Getenv("FOB_TEST_AS_COMMAND") != "" {
		main()
	}
	os.Exit(m.Run())
}

// nextStep matches an error message that says what to do next.
var nextStep = regexp.MustCompile(`(?i)\b(run|set|pass|use|check|start|install|fix|point|log in|ask)\b`)

// golden compares got with testdata/<name>.golden. UPDATE_GOLDEN=1
// (make test/golden) rewrites the file instead.
func golden(t *testing.T, name, got string) {
	t.Helper()
	if strings.Contains(got, "\nexit ") && !strings.Contains(got, "\nexit 0\n") {
		_, stderr, _ := strings.Cut(got, "--- stderr\n")
		if !nextStep.MatchString(stderr) {
			t.Errorf("%s fails without saying what to do next:\n%s", name, stderr)
		}
	}
	path := filepath.Join("testdata", name+".golden")
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v; run `make test/golden` to write it", err)
	}
	if got != string(want) {
		t.Errorf("%s differs from the golden file; if the change is intended, run `make test/golden`.\ngot:\n%s\nwant:\n%s", path, got, want)
	}
}

// transcript runs fob with args and renders the exit code and both
// streams, for a golden file.
func transcript(ctx context.Context, args ...string) string {
	var stdout, stderr bytes.Buffer
	code := run(ctx, args, &stdout, &stderr)
	return fmt.Sprintf("$ fob %s\nexit %d\n--- stdout\n%s--- stderr\n%s", strings.Join(args, " "), code, stdout.String(), stderr.String())
}

// TestHelp pins the usage text of fob itself, every group, and every
// command in the table.
func TestHelp(t *testing.T) {
	cases := map[string][]string{
		"fob":          nil,
		"fob_-h":       {"-h"},
		"fob_--help":   {"--help"},
		"keys":         {"keys"},
		"keys_--help":  {"keys", "--help"},
		"keys_unknown": {"keys", "nope"},
		"unknown":      {"nope"},
		"unknown_flag": {"--nope"},
		"help":         {"help"},
		"help_version": {"help", "version"},
		"help_unknown": {"help", "nope"},
	}
	for _, c := range commands() {
		cases[strings.ReplaceAll(c.name, " ", "_")+"_-h"] = append(strings.Fields(c.name), "-h")
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			golden(t, "help/"+name, transcript(t.Context(), args...))
		})
	}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "version unstamped", args: []string{"version"}, wantStdout: "fob dev (commit none, built unknown)\n"},
		{
			name: "version extra argument", args: []string{"version", "extra"}, wantCode: 2,
			wantStderr: "fob version: unexpected argument \"extra\"\nRun 'fob version --help' for usage.\n",
		},
		{
			name: "bad flag", args: []string{"version", "--nope"}, wantCode: 2,
			wantStderr: "fob version: flag provided but not defined: -nope\nRun 'fob version --help' for usage.\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := run(context.Background(), tt.args, &stdout, &stderr); got != tt.wantCode {
				t.Errorf("exit code = %d, want %d", got, tt.wantCode)
			}
			if got := stdout.String(); got != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", got, tt.wantStdout)
			}
			if got := stderr.String(); got != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", got, tt.wantStderr)
			}
		})
	}
}
