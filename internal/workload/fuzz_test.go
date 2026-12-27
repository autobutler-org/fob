package workload

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/hostkey"
	test "github.com/autobutler-org/fob/internal/workload/workloadtest"
	"github.com/go-jose/go-jose/v4"
)

const fuzzISS = "https://issuer.example.com"

// fuzzIssuers returns an OIDC issuer and a host with their keys. The keys are
// always the same, because go test fuzzes in several processes, and they share
// the tokens.
func fuzzIssuers(f *testing.F) (remote, host *issuer, job, web test.Key) {
	f.Helper()
	seed := bytes.Repeat([]byte{7}, 32)
	private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed)
	if err != nil {
		f.Fatal(err)
	}
	job = test.Key{ID: "e", Algorithm: jose.ES256, Private: private}
	own := ed25519.NewKeyFromSeed(seed)
	public := own.Public().(ed25519.PublicKey)
	web = test.Key{ID: hostkey.ID(public), Algorithm: jose.EdDSA, Private: own}
	remote = newIssuer("test", config.Issuer{URL: fuzzISS, Audience: test.Audience, KeysFile: test.WriteJWKS(f, job)}, nil, nil)
	host = newIssuer("web1", config.Issuer{HostKey: base64.StdEncoding.EncodeToString(public), Audience: test.Audience}, nil, nil)
	return remote, host, job, web
}

func checkRefusal(t *testing.T, claims map[string]any, err error) {
	t.Helper()
	if claims != nil || !errors.Is(err, ErrToken) && !errors.Is(err, ErrExpired) && !errors.Is(err, ErrUnknownKey) {
		t.Errorf("refused with %v, %v", claims, err)
	}
}

// FuzzVerify checks that no token is accepted but the one that was signed.
func FuzzVerify(f *testing.F) {
	remote, _, job, web := fuzzIssuers(f)
	good := test.With(test.GitHub(fuzzISS), map[string]any{"iat": 1.7e9, "nbf": 1.7e9, "exp": 4.1e9})
	valid := job.Sign(f, good)
	parts := strings.Split(valid, ".")
	header := func(text string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(text)) + "." + parts[1] + "." + parts[2]
	}
	for _, token := range []string{
		"", "..", "fob_x_y", valid, valid + ".", parts[0] + "." + parts[1] + ".", web.Sign(f, good), job.Sign(f, test.With(good, map[string]any{"exp": 1})),
		header(`{"alg":"none","kid":"e"}`), header(`{"alg":"HS256","kid":"e"}`), header(`{"alg":"ES256","kid":"x"}`), header(`{"alg":"ES256","kid":"e","crit":["b64"],"b64":false}`),
		`{"payload":"` + parts[1] + `","protected":"` + parts[0] + `","signature":"` + parts[2] + `"}`,
	} {
		f.Add(token)
	}
	f.Fuzz(func(t *testing.T, token string) {
		claims, err := remote.verify(t.Context(), token)
		if err != nil {
			checkRefusal(t, claims, err)
			return
		}
		if !reflect.DeepEqual(claims, good) {
			t.Errorf("accepted %q with the claims %v, want %v", token, claims, good)
		}
	})
}

// FuzzVerifyClaims checks tokens whose signature is genuine: one is accepted
// only from its issuer, for this server and in its time. iat and exp are seconds
// from now, and rest is what comes after them.
func FuzzVerifyClaims(f *testing.F) {
	remote, host, job, web := fuzzIssuers(f)
	rest := func(claims map[string]any) string {
		claims = maps.Clone(claims)
		delete(claims, "iat")
		delete(claims, "exp")
		raw, err := json.Marshal(claims)
		if err != nil {
			f.Fatal(err)
		}
		return string(raw[1:])
	}
	for _, claims := range []map[string]any{test.GitHub(fuzzISS), test.Kubernetes(fuzzISS, "demo", "app"), test.HostClaims("web1")} {
		f.Add(int64(0), int64(300), rest(claims))
		f.Add(int64(0), int64(301), rest(claims))
		f.Add(int64(-600), int64(-300), rest(claims))
		f.Add(int64(3600), int64(3900), rest(claims))
	}
	f.Add(int64(0), int64(300), `"exp":1e300,"iat":-1e300,"iss":"web1","aud":["`+test.Audience+`",null]}`)
	f.Add(int64(0), int64(300), `"exp":null,"iss":1,"aud":{}}`)
	f.Fuzz(func(t *testing.T, iat, exp int64, rest string) {
		now := time.Now().Unix()
		payload := fmt.Appendf(nil, `{"iat":%d,"exp":%d,%s`, now+iat, now+exp, rest)
		for _, from := range []struct {
			*issuer
			key test.Key
			iss string
		}{{remote, job, fuzzISS}, {host, web, "web1"}} {
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: from.key.Algorithm, Key: jose.JSONWebKey{Key: from.key.Private, KeyID: from.key.ID}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signer.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			token, err := signed.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			claims, err := from.verify(t.Context(), token)
			if err != nil {
				checkRefusal(t, claims, err)
				continue
			}
			var said struct {
				Issuer   string  `json:"iss"`
				Audience any     `json:"aud"`
				IssuedAt float64 `json:"iat"`
				Expiry   float64 `json:"exp"`
			}
			if err := json.Unmarshal(payload, &said); err != nil {
				t.Fatalf("accepted %s: %v", payload, err)
			}
			audiences, _ := said.Audience.([]any)
			if said.Issuer != from.iss || said.Audience != any(test.Audience) && !slices.Contains(audiences, any(test.Audience)) {
				t.Errorf("accepted %s from %s", payload, from.iss)
			}
			if said.Expiry < float64(now) {
				t.Errorf("accepted %s, which has expired", payload)
			}
			if from.HostKey != "" && said.Expiry-said.IssuedAt > hostkey.TokenLife.Seconds()+1 {
				t.Errorf("accepted %s, which a host made to last", payload)
			}
		}
	})
}

// FuzzParseKeys checks that only keys that a signature can be checked with are
// kept from an issuer's answer.
func FuzzParseKeys(f *testing.F) {
	_, _, job, web := fuzzIssuers(f)
	f.Add(test.JWKS(f, job, web, test.RSA(f, "a")))
	for _, text := range []string{
		"", "null", `{"keys":null}`, `{"keys":[null,1,{}]}`, `{"keys":[{"kty":"RSA","kid":"a","n":"AQ","e":"AQAB"}]}`, `{"keys":[{"kty":"RSA","kid":"a","n":"","e":""}]}`,
		`{"keys":[{"kty":"EC","kid":"a","crv":"P-256","x":"AQ","y":"AQ"}]}`, `{"keys":[{"kty":"oct","kid":"a","k":"AQ"}]}`,
	} {
		f.Add([]byte(text))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		set, err := parseKeys(raw)
		if err != nil {
			return
		}
		if len(set.byID) == 0 || len(set.byID[""]) > 0 {
			t.Errorf("accepted the keys %v", set.byID)
		}
		for kid, keys := range set.byID {
			for _, key := range keys {
				switch key.(type) {
				case *rsa.PublicKey, *ecdsa.PublicKey:
				default:
					t.Errorf("the key %q is a %T", kid, key)
				}
			}
		}
	})
}
