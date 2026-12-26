package server

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/autobutler-org/fob/internal/config"
)

// certificate serves the certificate in two files and picks up a renewed one
// without a restart.
type certificate struct {
	files config.TLS
	log   *slog.Logger

	mu       sync.Mutex
	current  *tls.Certificate
	modified [2]time.Time
}

func newCertificate(files config.TLS, log *slog.Logger) (*certificate, error) {
	c := &certificate{files: files, log: log}
	modified, err := c.stat()
	if err != nil {
		return nil, fmt.Errorf("read the TLS certificate (set tls in the config): %w", err)
	}
	pair, err := tls.LoadX509KeyPair(files.Cert, files.Key)
	if err != nil {
		return nil, fmt.Errorf("load the TLS certificate (check tls in the config): %w", err)
	}
	c.current, c.modified = &pair, modified
	return c, nil
}

func (c *certificate) stat() (modified [2]time.Time, err error) {
	for i, path := range []string{c.files.Cert, c.files.Key} {
		info, err := os.Stat(path)
		if err != nil {
			return modified, err
		}
		modified[i] = info.ModTime()
	}
	return modified, nil
}

// get is tls.Config.GetCertificate. A new pair that does not load, such as one
// whose second file is not written yet, leaves the old one in use and is tried
// again at the next handshake.
func (c *certificate) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	modified, err := c.stat()
	if err == nil && modified == c.modified {
		return c.current, nil
	}
	if err == nil {
		var pair tls.Certificate
		if pair, err = tls.LoadX509KeyPair(c.files.Cert, c.files.Key); err == nil {
			c.current, c.modified = &pair, modified
			c.log.Info("loaded a new TLS certificate")
			return c.current, nil
		}
	}
	c.log.Warn("the TLS certificate files changed but do not load; still using the old certificate")
	return c.current, nil
}
