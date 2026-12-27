package backup

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
)

// ErrStorage is returned when the storage did not take a backup.
var ErrStorage = errors.New("the storage did not take the backup")

// Bucket is where backups go: S3-compatible storage, addressed by path.
type Bucket struct {
	// Endpoint is an origin, such as https://nyc3.digitaloceanspaces.com.
	Endpoint string
	Name     string
	Region   string
	// Secret has the credentials.
	Secret store.Address
}

// Credentials are the two halves of an access key for S3-compatible storage.
type Credentials struct{ KeyID, SecretKey redact.Value }

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// ValidBucketName reports whether name can be the name of a bucket. Such a name is
// safe in a path.
func ValidBucketName(name string) bool { return bucketName.MatchString(name) }

// s3Code matches the word in an S3 error that says what went wrong. The rest of
// an answer is not shown: it can repeat the request.
var s3Code = regexp.MustCompile(`<Code>([A-Za-z]{1,64})</Code>`)

// put uploads size bytes of body, whose SHA-256 is sum, as name.
//
// ponytail: one PUT, which S3 limits to 5 GB. Use a multipart upload when a
// store outgrows that.
func (b Bucket) put(ctx context.Context, login Credentials, name string, body io.ReaderAt, size int64, sum []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, b.Endpoint+"/"+b.Name+"/"+name, io.NewSectionReader(body, 0, size))
	if err != nil {
		return fmt.Errorf("%w: backup.bucket.endpoint is not a URL", ErrStorage)
	}
	req.ContentLength = size
	Sign(req, login, b.Region, hex.EncodeToString(sum), time.Now())
	req.Header.Set("Expect", "100-continue") // a refusal then comes before the body, not as a broken connection
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	code := ""
	if m := s3Code.FindSubmatch(answer); m != nil {
		code = " " + string(m[1])
	}
	return fmt.Errorf("%w: it answered %d%s: check backup.bucket in the server config, and that its credentials may write there", ErrStorage, resp.StatusCode, code)
}

// Sign adds AWS Signature Version 4 to req, over its host and every header it
// has. Its path must not need escaping and it must have no query. payload is the
// SHA-256 of the body in hexadecimal.
func Sign(req *http.Request, login Credentials, region, payload string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	req.Header.Set("X-Amz-Content-Sha256", payload)
	req.Header.Set("X-Amz-Date", stamp)

	signed := map[string]string{"host": req.URL.Host}
	for name, values := range req.Header {
		signed[strings.ToLower(name)] = strings.Join(values, ",")
	}
	names := slices.Sorted(maps.Keys(signed))
	var canonical strings.Builder
	fmt.Fprintf(&canonical, "%s\n%s\n\n", req.Method, req.URL.EscapedPath())
	for _, name := range names {
		fmt.Fprintf(&canonical, "%s:%s\n", name, signed[name])
	}
	list := strings.Join(names, ";")
	fmt.Fprintf(&canonical, "\n%s\n%s", list, payload)

	scope := strings.Join([]string{stamp[:8], region, "s3", "aws4_request"}, "/")
	hash := sha256.Sum256([]byte(canonical.String()))
	key := append([]byte("AWS4"), login.SecretKey.Reveal()...)
	for part := range strings.SplitSeq(scope, "/") {
		key = hmacSHA256(key, part)
	}
	signature := hmacSHA256(key, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+hex.EncodeToString(hash[:]))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s,SignedHeaders=%s,Signature=%x", login.KeyID.Reveal(), scope, list, signature))
}

func hmacSHA256(key []byte, text string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(text))
	return mac.Sum(nil)
}
