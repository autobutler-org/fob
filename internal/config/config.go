// Package config reads and checks the server's config file. Parsing is strict:
// a key Fob does not know is an error, so a misspelled setting cannot be
// ignored. The file never holds a secret; it names files the platform
// provides. Every server gets the same file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/store"
	"go.yaml.in/yaml/v3"
)

// Config is the config file. A key exists here only once something uses it.
type Config struct {
	Listen string `yaml:"listen"`
	// MetricsListen serves /metrics with no login, so keep it internal.
	MetricsListen string   `yaml:"metrics_listen"`
	TLS           TLS      `yaml:"tls"`
	Database      Database `yaml:"database"`
	// ProxyProtocol lists the networks of load balancers whose word is taken
	// for a client's address. Login limits count by address.
	ProxyProtocol []string `yaml:"proxy_protocol"`
	// RootKeys has the store's root key file, and a second one only while
	// changing it.
	RootKeys []string `yaml:"root_keys"`
	// RootKeyGroupReadable accepts how Kubernetes mounts a secret for a pod
	// with an fsGroup.
	RootKeyGroupReadable bool `yaml:"root_key_group_readable"`
	// AuditRetentionDays is how long entries of the audit log are kept.
	AuditRetentionDays int               `yaml:"audit_retention_days"`
	Issuers            map[string]Issuer `yaml:"issuers"`
	// Projects are shorthand. Parse adds the roles they stand for to Roles.
	Projects map[string]Project     `yaml:"projects"`
	Roles    map[string]policy.Role `yaml:"roles"`
}

// TLS names the server's certificate and key files. They are read again when
// they change.
type TLS struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// Database is the Postgres that holds all state.
type Database struct {
	// URLFile holds one line, a postgres:// URL. It is read again for each
	// new connection.
	URLFile string `yaml:"url_file"`
	// Pool is the most connections one server opens.
	Pool int32 `yaml:"pool"`
}

// maxRetentionDays is about a hundred years, for those who keep everything.
const maxRetentionDays = 36500

var unknownKey = regexp.MustCompile(`field (\S+) not found in type \S+`)

// Load reads and validates the config file at path.
func Load(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read the server config (point --config at it): %w", err)
	}
	cfg, err := Parse(raw)
	if err != nil {
		return Config{}, fmt.Errorf("fix %s:\n%w", path, err)
	}
	return cfg, nil
}

// Parse validates a config file's contents. The error lists every problem.
func Parse(raw []byte) (Config, error) {
	cfg := Config{Listen: ":8443", MetricsListen: "127.0.0.1:9090", Database: Database{Pool: 10}, AuditRetentionDays: 365}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		if typeErr, ok := errors.AsType[*yaml.TypeError](err); ok {
			var errs []error
			for _, e := range typeErr.Errors {
				errs = append(errs, errors.New(unknownKey.ReplaceAllString(e, `unknown key "$1"`)))
			}
			return Config{}, errors.Join(errs...)
		}
		return Config{}, fmt.Errorf("parse YAML: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("the file holds more than one YAML document; keep one")
	}
	err := errors.Join(cfg.checkRoleNames(), cfg.expand())
	return cfg, errors.Join(err, cfg.validate())
}

// checkRoleNames comes before the roles of projects are added. Theirs have
// slashes, so that they are never the name of another.
func (c Config) checkRoleNames() error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(c.Roles)) {
		if !store.ValidName(name) {
			errs = append(errs, fmt.Errorf("roles: %q is not a role name: use lowercase letters, digits, dots, dashes or underscores", name))
		}
	}
	return errors.Join(errs...)
}

func (c Config) validate() error {
	var errs []error
	for _, l := range []struct{ key, address string }{{"listen", c.Listen}, {"metrics_listen", c.MetricsListen}} {
		if _, _, err := net.SplitHostPort(l.address); err != nil {
			errs = append(errs, fmt.Errorf("%s: %q is not an address such as :8443", l.key, l.address))
		}
	}
	errs = append(errs, checkFile("tls.cert", c.TLS.Cert), checkFile("tls.key", c.TLS.Key), checkFile("database.url_file", c.Database.URLFile))
	for _, network := range c.ProxyProtocol {
		if _, err := netip.ParsePrefix(network); err != nil {
			errs = append(errs, fmt.Errorf("proxy_protocol: %q is not a network such as 10.0.0.0/8", network))
		}
	}
	if c.Database.Pool < 2 {
		errs = append(errs, errors.New("database.pool must be at least 2: logins use up to half of it, and the rest is for everything else"))
	}
	if c.AuditRetentionDays < 1 || c.AuditRetentionDays > maxRetentionDays {
		errs = append(errs, fmt.Errorf("audit_retention_days must be from 1 to %d", maxRetentionDays))
	}
	if n := len(c.RootKeys); n < 1 || n > 2 {
		errs = append(errs, errors.New("root_keys needs the store's root key file, and a second one only while changing it"))
	}
	for i, path := range c.RootKeys {
		errs = append(errs, checkFile(fmt.Sprintf("root_keys[%d]", i), path))
	}
	for _, name := range slices.Sorted(maps.Keys(c.Issuers)) {
		errs = append(errs, prefix("issuers: "+name, errors.Join(checkIssuerName(name), c.Issuers[name].validate())))
	}
	for _, name := range slices.Sorted(maps.Keys(c.Roles)) {
		role := c.Roles[name]
		errs = append(errs, prefix("roles: "+name, errors.Join(role.Validate(), c.checkWorkloadRole(role))))
	}
	return errors.Join(errs...)
}

func checkFile(key, path string) error {
	switch {
	case path == "":
		return fmt.Errorf("%s is required; it names a file", key)
	case !filepath.IsAbs(path):
		return fmt.Errorf("%s must be an absolute path", key)
	}
	return nil
}

// LoadRootKeys reads the root key files.
func (c Config) LoadRootKeys() ([]envelope.RootKey, error) {
	roots := make([]envelope.RootKey, len(c.RootKeys))
	for i, path := range c.RootKeys {
		root, err := envelope.LoadRootKey(path, c.RootKeyGroupReadable)
		if err != nil {
			return nil, err
		}
		roots[i] = root
	}
	return roots, nil
}
