package backup

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/autobutler-org/fob/internal/redact"
)

func TestParseRecipients(t *testing.T) {
	var keys []string
	for range 3 {
		public, private, err := NewRecoveryKey()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(public, "age1pq1") || !strings.HasPrefix(string(private.Reveal()), "AGE-SECRET-KEY-PQ-1") {
			t.Fatalf("not a post-quantum key: %.20s", public)
		}
		keys = append(keys, public)
	}
	old, err := age.GenerateX25519Identity() //nolint:staticcheck // a classical key is what is tested
	if err != nil {
		t.Fatal(err)
	}
	classical := old.Recipient().String()
	tests := []struct {
		name        string
		keys        []string
		development bool
		want        string // in the error, if any
	}{
		{"two", keys[:2], false, ""},
		{"three", keys, false, ""},
		{"none", nil, false, "at least 2"},
		{"one", keys[:1], false, "at least 2"},
		{"one twice", []string{keys[0], keys[0]}, false, "the same key"},
		{"a classical one", []string{keys[0], keys[1], classical}, false, "classical"},
		{"a private one", []string{keys[0], old.String()}, false, "not the public half"},
		{"none in development", nil, true, ""},
		{"one in development", keys[:1], true, ""},
		{"a classical one in development", []string{classical}, true, ""},
		{"a mix in development", []string{classical, keys[0]}, true, "undo the protection"},
		{"nonsense in development", []string{"age1"}, true, "not the public half"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseRecipients(tt.keys, tt.development)
			if tt.want == "" && (err != nil || len(got) != len(tt.keys)) {
				t.Errorf("ParseRecipients = %d keys, %v", len(got), err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("err = %v, want it to say %q", err, tt.want)
			}
			if err != nil && slices.ContainsFunc(append(tt.keys, old.String()), func(k string) bool { return len(k) > 10 && strings.Contains(err.Error(), k) }) {
				t.Errorf("the error quotes a key: %v", err)
			}
		})
	}
}

// TestSign checks the example of a PUT in the Amazon S3 documentation of
// Signature Version 4.
func TestSign(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://examplebucket.s3.amazonaws.com/test%24file.text", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Date", "Fri, 24 May 2013 00:00:00 GMT")
	req.Header.Set("X-Amz-Storage-Class", "REDUCED_REDUNDANCY")
	login := Credentials{redact.New([]byte("AKIAIOSFODNN7EXAMPLE")), redact.New([]byte("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"))}
	Sign(req, login, "us-east-1", "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072", time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	const want = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class,Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("Authorization =\n%s, want\n%s", got, want)
	}
}
