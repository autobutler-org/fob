// Package hybridtls is the TLS both ends of Fob use: version 1.3 with hybrid
// post-quantum key exchange and nothing else. There is no option to allow a
// classical one. The certificates are still signed classically.
package hybridtls

import "crypto/tls"

// Config returns a new configuration, for the caller to add certificates to.
func Config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024},
	}
}
