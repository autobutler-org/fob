package rotate

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	urlField, usernameField, passwordField = "url", "username", "password"
	// caField of the admin's secret has the certificate authority of the server,
	// for both connections.
	caField = "ca"

	// oldestPostgres is 16, because before that a role that may change these two
	// may change every other one as well.
	oldestPostgres = 160000

	// adminTimeout is how long Postgres waits for the next statement of an admin
	// connection, and how long it lets one run. A server that was paused in the
	// middle of a call then has no connection left to finish it with, hours later,
	// when the role may have another password. It is short enough that both
	// together end before the lease does.
	adminTimeout = "15s"
)

var rolePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,62}$`)

// checkPostgres returns the mistakes in the settings of KindPostgres.
func (s Settings) checkPostgres() error {
	var errs []error
	if !reflect.DeepEqual(s, Settings{With: s.With, Grace: s.Grace, Admin: s.Admin, Roles: s.Roles}) {
		errs = append(errs, errors.New("postgres takes only grace, admin and roles"))
	}
	if _, ok := store.ParseAddress(s.Admin); !ok {
		errs = append(errs, errors.New("admin: name the secret in Fob that has the URL of a role which may change the two roles, as PROJECT/SECRET/ENV"))
	}
	if !rolePattern.MatchString(s.Roles[0]) || !rolePattern.MatchString(s.Roles[1]) || s.Roles[0] == s.Roles[1] {
		errs = append(errs, errors.New("roles: name two different login roles, such as [quark_a, quark_b]"))
	}
	return errors.Join(errs...)
}

func suitsPostgres(declared shape.Secret) error {
	fields := maps.Clone(declared.Fields)
	ok := fields[urlField] == shape.URL
	delete(fields, urlField)
	for name, t := range fields {
		ok = ok && t == shape.String && (name == usernameField || name == passwordField)
	}
	if !ok {
		return fmt.Errorf("%w: postgres needs a field url of type url, with at most username and password beside it, of type string", ErrUnsuitable)
	}
	return nil
}

// readAdmin returns the fields of the secret that s.Admin names.
func readAdmin(ctx context.Context, st *store.Store, s Settings) (Fields, error) {
	a, ok := store.ParseAddress(s.Admin)
	if !ok {
		return nil, ErrAdmin
	}
	v, err := st.Get(ctx, a)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrAdmin
	}
	if err != nil {
		return nil, err
	}
	if len(v.Fields[urlField].Reveal()) == 0 {
		return nil, ErrAdmin
	}
	return v.Fields, nil
}

// CheckPostgres returns what would keep Fob from rotating a, with the SQL that
// puts it right. It changes nothing. Its text can name roles and hosts.
func CheckPostgres(ctx context.Context, st *store.Store, a store.Address, s Settings, declared shape.Secret) error {
	if err := suitsPostgres(declared); err != nil {
		return err
	}
	current, err := st.Get(ctx, a)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("the secret is not set: store the URL of the first of the two roles in it")
	}
	if err != nil {
		return err
	}
	admin, err := readAdmin(ctx, st, s)
	if err != nil {
		return fmt.Errorf("%s: %w", s.Admin, err)
	}
	j := Job{Address: a, Settings: s, Old: current.Fields, Admin: admin}
	if _, err := j.idle(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	p := postgres{func(context.Context, string, time.Duration, bool) {}}
	return p.asAdmin(ctx, j, func(conn *pgx.Conn) error { return p.check(ctx, conn, j) })
}

// postgres alternates between two login roles. The one that the current URL does
// not have is idle, and gets a new password. That is saved before Postgres hears
// of it, so whoever comes later sets the same one.
type postgres struct {
	observe Observe
}

func (p postgres) Create(ctx context.Context, j Job) (Fields, error) {
	idle, err := j.idle()
	if err != nil {
		return nil, err
	}
	err = p.asAdmin(ctx, j, func(conn *pgx.Conn) error {
		if err := p.check(ctx, conn, j); err != nil {
			return err
		}
		return unused(ctx, conn, idle) // or the new password would break it
	})
	if err != nil {
		return nil, err
	}
	password := rand.Text()
	fresh, err := replaceLogin(j.Old[urlField], idle, password)
	if err != nil {
		return nil, err
	}
	made := Fields{urlField: fresh}
	for name, value := range map[string]string{usernameField: idle, passwordField: password} {
		if _, ok := j.Old[name]; ok {
			made[name] = redact.New([]byte(value))
		}
	}
	return made, nil
}

// check returns what would keep a rotation from working. admin is the connection
// that would change the roles.
func (p postgres) check(ctx context.Context, admin *pgx.Conn, j Job) error {
	if err := checkRoles(ctx, admin, j.Settings.Roles); err != nil {
		return err
	}
	// Another server could have roles of the same names, which others use.
	login, err := connConfig(j.Old[urlField], j.Admin[caField].Reveal())
	if err != nil {
		return err
	}
	const started = `SELECT pg_postmaster_start_time()`
	var here, there time.Time
	if err := admin.QueryRow(ctx, started).Scan(&here); err != nil {
		return err
	}
	if err := p.connect(ctx, login, func(conn *pgx.Conn) error { return conn.QueryRow(ctx, started).Scan(&there) }); err != nil {
		return fmt.Errorf("log in with the current url: %w", err)
	}
	if !here.Equal(there) {
		return errServers
	}
	return nil
}

func (p postgres) Enable(ctx context.Context, j Job, made Fields) error {
	login, err := connConfig(made[urlField], nil)
	if err != nil {
		return err
	}
	if idle, err := j.idle(); err != nil || login.User != idle {
		return errors.Join(err, errUser)
	}
	verifier, err := scramVerifier(login.Password)
	if err != nil {
		return err
	}
	return p.asAdmin(ctx, j, func(conn *pgx.Conn) error {
		return alter(ctx, conn, login.User, "LOGIN PASSWORD '"+verifier+"'") // base64, digits, $ and :
	})
}

// Verify logs in the way that an application does, and sees that what it makes
// will belong to the role that both have in common.
func (p postgres) Verify(ctx context.Context, j Job, made Fields) error {
	login, err := connConfig(made[urlField], j.Admin[caField].Reveal())
	if err != nil {
		return err
	}
	return p.connect(ctx, login, func(conn *pgx.Conn) error {
		if err := refuseOwnStore(ctx, conn); err != nil {
			return err
		}
		var ok bool
		if err := conn.QueryRow(ctx, `SELECT current_user <> session_user AND EXISTS (SELECT FROM pg_roles
			WHERE rolname = session_user AND 'role=' || current_user = ANY (rolconfig))`).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: ALTER ROLE %s SET role = <the role that owns the objects>", ErrPrivileges, quote(login.User))
		}
		return nil
	})
}

func (p postgres) Unused(ctx context.Context, j Job) error {
	user, err := j.user(j.Old)
	if err != nil {
		return err
	}
	return p.asAdmin(ctx, j, func(conn *pgx.Conn) error { return unused(ctx, conn, user) })
}

func (p postgres) Revoke(ctx context.Context, j Job) error { return p.disable(ctx, j, j.Old) }

func (p postgres) Remove(ctx context.Context, j Job, made Fields) error {
	if made == nil {
		return nil // Postgres never heard of it
	}
	return p.disable(ctx, j, made)
}

// Sweep has nothing to look for: a password that was not saved was not set either.
func (postgres) Sweep(context.Context, Job, Fields) error { return nil }

func (p postgres) disable(ctx context.Context, j Job, credential Fields) error {
	user, err := j.user(credential)
	if err != nil {
		return err
	}
	return p.asAdmin(ctx, j, func(conn *pgx.Conn) error {
		if err := unused(ctx, conn, user); err != nil {
			return err
		}
		err := alter(ctx, conn, user, "NOLOGIN PASSWORD NULL")
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "42704" { // undefined_object
			return nil
		}
		return err
	})
}

// connect observes one connection and what f does with it. That f does not like
// what Postgres says is no failure of Postgres.
func (p postgres) connect(ctx context.Context, cfg *pgx.ConnConfig, f func(*pgx.Conn) error) (err error) {
	start := time.Now()
	defer func() {
		answered := err == nil || errors.Is(err, ErrInUse) || errors.Is(err, ErrPrivileges) || errors.Is(err, ErrOwnStore)
		p.observe(ctx, KindPostgres, time.Since(start), answered)
	}()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	return f(conn)
}

// asAdmin connects as the admin to the database that the secret is for. So this
// is also where Fob's own is recognized.
func (p postgres) asAdmin(ctx context.Context, j Job, f func(*pgx.Conn) error) error {
	ca := j.Admin[caField].Reveal()
	target, err := connConfig(j.Old[urlField], ca)
	if err != nil {
		return err
	}
	cfg, err := connConfig(j.Admin[urlField], ca)
	if err != nil {
		return fmt.Errorf("%s: %w", j.Settings.Admin, err)
	}
	cfg.Database = target.Database
	for _, name := range []string{"idle_session_timeout", "idle_in_transaction_session_timeout", "statement_timeout"} {
		cfg.RuntimeParams[name] = adminTimeout
	}
	err = p.connect(ctx, cfg, func(conn *pgx.Conn) error {
		if err := refuseOwnStore(ctx, conn); err != nil {
			return err
		}
		return f(conn)
	})
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "42501" { // insufficient_privilege
		if strings.HasPrefix(pgErr.Message, "permission denied for database") {
			return fmt.Errorf("%w: GRANT CONNECT ON DATABASE %s TO %s", ErrPrivileges, quote(cfg.Database), quote(cfg.User))
		}
		return fmt.Errorf("%w what `fob doctor --config` prints: %w", ErrPrivileges, err)
	}
	return err
}

func refuseOwnStore(ctx context.Context, conn *pgx.Conn) error {
	holds, err := db.HoldsStore(ctx, conn)
	if err == nil && holds {
		err = ErrOwnStore
	}
	return err
}

func alter(ctx context.Context, conn *pgx.Conn, role, how string) error {
	_, err := conn.Exec(ctx, "ALTER ROLE "+quote(role)+" "+how)
	return err
}

func quote(role string) string { return pgx.Identifier{role}.Sanitize() }

// unused returns ErrInUse while role has a session, in any database.
func unused(ctx context.Context, conn *pgx.Conn, role string) error {
	var sessions int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename = $1`, role).Scan(&sessions); err != nil {
		return err
	}
	if sessions > 0 {
		return fmt.Errorf("the role %s has %d open sessions: %w", role, sessions, ErrInUse)
	}
	return nil
}

// checkRoles returns ErrPrivileges with the statements that are missing until conn
// can alternate between two roles which make objects for a third.
func checkRoles(ctx context.Context, conn *pgx.Conn, roles [2]string) error {
	var version int
	var self string
	var creates bool
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version_num')::int, rolname::text, rolsuper OR rolcreaterole
		FROM pg_roles WHERE rolname = current_user`).Scan(&version, &self, &creates); err != nil {
		return err
	}
	if version < oldestPostgres {
		return errors.New("the Postgres server is older than version 16, where a role that may change two others may change every one: upgrade it first")
	}
	if slices.Contains(roles[:], self) {
		return fmt.Errorf("the credential in admin is the role %s, which is one of those that it is to change: use another", self)
	}
	type role struct {
		Name, Owner          string
		Exists, Super, Admin bool
		Connects             bool
	}
	rows, _ := conn.Query(ctx, `SELECT wanted.name, coalesce(own.name, '') AS owner, r.oid IS NOT NULL AS exists, coalesce(r.rolsuper, false) AS super,
			coalesce(pg_has_role(current_user, r.oid, 'MEMBER WITH ADMIN OPTION'), false) AS admin,
			coalesce(has_database_privilege(r.oid, current_database()::text, 'CONNECT'), false) AS connects
		FROM unnest($1::text[]) WITH ORDINALITY wanted (name, n)
		LEFT JOIN pg_roles r ON r.rolname = wanted.name
		LEFT JOIN LATERAL (SELECT substr(c, 6) AS name FROM unnest(r.rolconfig) c WHERE c LIKE 'role=%') own ON own.name <> 'none'
		ORDER BY wanted.n`, roles[:])
	found, err := pgx.CollectRows(rows, pgx.RowToStructByName[role])
	if err != nil {
		return err
	}
	common, owner := "", "<the role that owns the objects>"
	for _, r := range slices.Backward(found) {
		if r.Owner != "" && !slices.Contains(roles[:], r.Owner) {
			common, owner = r.Owner, quote(r.Owner)
		}
	}
	rows, _ = conn.Query(ctx, `SELECT r.rolname::text FROM pg_roles r, pg_roles o WHERE r.rolname = ANY ($1) AND o.rolname = $2 AND pg_has_role(r.oid, o.oid, 'SET')`, roles[:], common)
	members, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var fixes []string
	if !creates {
		fixes = append(fixes, fmt.Sprintf("ALTER ROLE %s CREATEROLE", quote(self)))
	}
	for _, r := range found {
		name := quote(r.Name)
		if !r.Exists {
			fixes = append(fixes, fmt.Sprintf("CREATE ROLE %s NOLOGIN", name))
		}
		if r.Super {
			fixes = append(fixes, fmt.Sprintf("ALTER ROLE %s NOSUPERUSER", name))
		}
		if !r.Admin {
			fixes = append(fixes, fmt.Sprintf("GRANT %s TO %s WITH ADMIN OPTION", name, quote(self)))
		}
		if !slices.Contains(members, r.Name) {
			fixes = append(fixes, fmt.Sprintf("GRANT %s TO %s WITH SET TRUE", owner, name))
		}
		if common == "" || r.Owner != common {
			fixes = append(fixes, fmt.Sprintf("ALTER ROLE %s SET role = %s", name, owner))
		}
		if r.Exists && !r.Connects {
			fixes = append(fixes, fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s", quote(conn.Config().Database), name))
		}
	}
	if len(fixes) > 0 {
		return fmt.Errorf("%w: %s", ErrPrivileges, strings.Join(fixes, "; "))
	}
	return nil
}

var (
	errURL     = fmt.Errorf("%w: its url is not a postgres:// URL with a user and a password in front of the host", ErrUnsuitable)
	errServers = errors.New("its url and that of admin lead to two different Postgres servers: correct one of them")
	errUser    = fmt.Errorf("%w: the user in its url is neither of the two roles", ErrUnsuitable)
)

// user returns which of the two roles credential is for.
func (j Job) user(credential Fields) (string, error) {
	cfg, err := connConfig(credential[urlField], nil)
	if err != nil {
		return "", err
	}
	if !slices.Contains(j.Settings.Roles[:], cfg.User) {
		return "", errUser
	}
	return cfg.User, nil
}

// idle returns the one of the two roles that the old credential is not for.
func (j Job) idle() (string, error) {
	user, err := j.user(j.Old)
	if err != nil {
		return "", err
	}
	if user == j.Settings.Roles[0] {
		return j.Settings.Roles[1], nil
	}
	return j.Settings.Roles[0], nil
}

// connConfig says how Fob connects to the server in a URL that an application
// uses. The certificate is always checked, whatever the URL says, unless it has
// sslmode=disable for this machine. A path to an authority in it is one on the
// application's machine, so ca is used instead, or the system's if that is empty.
func connConfig(databaseURL redact.Value, ca []byte) (*pgx.ConnConfig, error) {
	base, rawQuery, _ := strings.Cut(string(databaseURL.Reveal()), "?")
	query, err := url.ParseQuery(rawQuery)
	if err != nil || !strings.Contains(base, "://") {
		return nil, errURL
	}
	query.Del("sslrootcert")
	if query.Get("sslmode") != "disable" {
		query.Set("sslmode", "verify-full")
	}
	cfg, err := db.ConnConfig(base+"?"+query.Encode(), "the field url")
	if err != nil {
		return nil, err
	}
	// What only the application's driver knows would be a setting to Postgres, which
	// refuses those that it does not have.
	maps.DeleteFunc(cfg.RuntimeParams, func(name, _ string) bool { return name != "options" })
	cfg.RuntimeParams["application_name"] = "fob"
	if len(ca) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("the field ca of the admin's secret has no certificate in it")
		}
		if cfg.TLSConfig != nil {
			cfg.TLSConfig.RootCAs = pool
		}
		for _, f := range cfg.Fallbacks {
			if f.TLSConfig != nil {
				f.TLSConfig.RootCAs = pool
			}
		}
	}
	return cfg, nil
}

// replaceLogin returns databaseURL with another user and password, neither of which
// needs escaping. Everything else stays as it is: net/url would refuse a URL with
// several hosts.
func replaceLogin(databaseURL redact.Value, user, password string) (redact.Value, error) {
	scheme, rest, ok := strings.Cut(string(databaseURL.Reveal()), "://")
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	at := strings.LastIndex(rest[:end], "@")
	if !ok || at < 0 {
		return redact.Value{}, errURL
	}
	fresh := redact.New([]byte(scheme + "://" + user + ":" + password + rest[at:]))
	// Its parameters could have a login too, and that would win.
	if cfg, err := connConfig(fresh, nil); err != nil || cfg.User != user || cfg.Password != password {
		return redact.Value{}, errURL
	}
	return fresh, nil
}

// scramVerifier returns what Postgres stores for a password, so that the password
// itself is in no statement and in no log. See RFC 5802, and pg_authid in the
// manual of Postgres for the format. The password is ASCII, so it needs no
// normalization.
func scramVerifier(password string) (string, error) {
	const iterations = 4096 // Postgres's own default; the password is random
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return "", err
	}
	sign := func(text string) []byte {
		mac := hmac.New(sha256.New, salted)
		mac.Write([]byte(text))
		return mac.Sum(nil)
	}
	stored := sha256.Sum256(sign("Client Key"))
	encode := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, encode(salt), encode(stored[:]), encode(sign("Server Key"))), nil
}
