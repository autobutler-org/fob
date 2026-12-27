// Package config reads and checks the server's config file. Parsing is strict:
// a key Fob does not know is an error, so a misspelled setting cannot be
// ignored. The file never holds a secret; it names files the platform
// provides. Every server gets the same file.
package config

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"filippo.io/age"
	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/rotate"
	"github.com/autobutler-org/fob/internal/shape"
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
	// RecoveryRecipients are the public halves of the recovery keys, which
	// backups are encrypted to.
	RecoveryRecipients []string `yaml:"recovery_recipients"`
	Backup             Backup   `yaml:"backup"`
	Alerts             Alerts   `yaml:"alerts"`
	// Rotators says who rotates which secret, by PROJECT/SECRET/ENV.
	Rotators map[string]rotate.Settings `yaml:"rotators"`
	// Development marks a server that has no real secrets, and may do without
	// recovery keys.
	Development bool `yaml:"development"`
	// AuditRetentionDays is how long entries of the audit log are kept.
	AuditRetentionDays int               `yaml:"audit_retention_days"`
	Issuers            map[string]Issuer `yaml:"issuers"`
	// Projects are shorthand. Parse adds the roles they stand for to Roles.
	Projects map[string]Project     `yaml:"projects"`
	Roles    map[string]policy.Role `yaml:"roles"`
	// Digest stands for the file's content, so that servers can tell that
	// theirs differ. Load sets it.
	Digest string `yaml:"-"`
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

// Backup says where the hourly backups go.
type Backup struct {
	// Bucket is nil when the server makes none.
	Bucket *Bucket `yaml:"bucket"`
}

// Alerts says whom to call. Each is the PROJECT/SECRET/ENV in this store that has
// the URL, or empty for nobody.
type Alerts struct {
	// Webhook takes the messages.
	Webhook string `yaml:"webhook"`
	// Heartbeat is called while the servers do their work.
	Heartbeat string `yaml:"heartbeat"`
}

// Webhook returns where the messages go. It reports false when there is none.
func (c Config) Webhook() (store.Address, bool) { return store.ParseAddress(c.Alerts.Webhook) }

// Heartbeat returns what is called while the servers do their work. It reports
// false when there is none.
func (c Config) Heartbeat() (store.Address, bool) { return store.ParseAddress(c.Alerts.Heartbeat) }

// Rotations returns how to rotate each secret that the config names, with every
// default filled in.
func (c Config) Rotations() (map[store.Address]rotate.Settings, error) {
	all := make(map[store.Address]rotate.Settings, len(c.Rotators))
	var errs []error
	taken := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(c.Rotators)) {
		a, ok := store.ParseAddress(name)
		settings, err := c.Rotators[name].Complete()
		switch {
		case !ok:
			err = errors.Join(errors.New("name the secret as PROJECT/SECRET/ENV"), err)
		case shape.IsPreview(a.Environment):
			err = errors.Join(errors.New("nothing is rotated in a preview environment"), err)
		case settings.Admin == name:
			err = errors.Join(errors.New("admin: name another secret: this one cannot change its own password"), err)
		}
		if settings.With == rotate.KindPostgres {
			for _, role := range settings.Roles {
				at := settings.Admin + " " + role
				if other, ok := taken[at]; ok {
					err = errors.Join(err, fmt.Errorf("roles: %s is one of the roles of %s already: give each secret two of its own", role, other))
				}
				taken[at] = name
			}
		}
		if settings.Automatic() {
			settings.NeedsBackup = c.Backup.Bucket != nil
			if !settings.NeedsBackup && !c.Development {
				err = errors.Join(err, errors.New("this needs backup.bucket: an old credential is only revoked once a backup has the new one"))
			}
		}
		errs = append(errs, prefix("rotators: "+name, err))
		all[a] = settings
	}
	return all, errors.Join(errs...)
}

func (a Alerts) validate() error {
	var errs []error
	for _, to := range []struct{ key, address string }{{"webhook", a.Webhook}, {"heartbeat", a.Heartbeat}} {
		if _, ok := store.ParseAddress(to.address); !ok && to.address != "" {
			errs = append(errs, fmt.Errorf("alerts.%s must name the secret in Fob that has the URL, as PROJECT/SECRET/ENV", to.key))
		}
	}
	return errors.Join(errs...)
}

// Bucket is a bucket in S3-compatible storage.
type Bucket struct {
	Endpoint string `yaml:"endpoint"`
	Name     string `yaml:"name"`
	Region   string `yaml:"region"`
	// Secret is the PROJECT/SECRET/ENV in this store that has the credentials.
	Secret string `yaml:"secret"`
}

// defaultRegion is what storage that has no regions expects.
const defaultRegion = "us-east-1"

var (
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	regionName = regexp.MustCompile(`^[a-z0-9-]{0,63}$`)
)

// Recipients returns what backups are encrypted to.
func (c Config) Recipients() ([]age.Recipient, error) {
	recipients, err := backup.ParseRecipients(c.RecoveryRecipients, c.Development)
	return recipients, prefix("recovery_recipients", err)
}

// Destination returns the bucket that backups go to. It reports false when
// there is none.
func (b Backup) Destination() (backup.Bucket, bool) {
	if b.Bucket == nil {
		return backup.Bucket{}, false
	}
	secret, _ := store.ParseAddress(b.Bucket.Secret)
	return backup.Bucket{
		Endpoint: strings.TrimSuffix(b.Bucket.Endpoint, "/"), Name: b.Bucket.Name,
		Region: cmp.Or(b.Bucket.Region, defaultRegion), Secret: secret,
	}, true
}

func (b Bucket) validate() error {
	var errs []error
	u, err := url.Parse(b.Endpoint)
	switch {
	case err != nil || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "":
		errs = append(errs, errors.New("endpoint must be the storage's address, such as https://nyc3.digitaloceanspaces.com, without the bucket"))
	case u.Scheme != "https" && (u.Scheme != "http" || !db.Loopback(u.Hostname())):
		errs = append(errs, errors.New("endpoint must start with https://"))
	}
	if !bucketName.MatchString(b.Name) {
		errs = append(errs, errors.New("name must be the name of a bucket"))
	}
	if !regionName.MatchString(b.Region) {
		errs = append(errs, errors.New("region must be the name of a region, such as us-east-1"))
	}
	if _, ok := store.ParseAddress(b.Secret); !ok {
		errs = append(errs, errors.New("secret must name the secret in Fob that has the bucket's credentials, as PROJECT/SECRET/ENV"))
	}
	return errors.Join(errs...)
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
	cfg.Digest = fmt.Sprintf("%x", sha256.Sum256(raw))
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
	recipients, err := c.Recipients()
	errs = append(errs, err)
	if c.Backup.Bucket != nil {
		errs = append(errs, prefix("backup.bucket", c.Backup.Bucket.validate()))
		if err == nil && len(recipients) == 0 {
			errs = append(errs, errors.New("backup.bucket needs recovery_recipients: make keys with `fob keys recovery`"))
		}
	}
	_, err = c.Rotations()
	errs = append(errs, c.Alerts.validate(), err)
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
