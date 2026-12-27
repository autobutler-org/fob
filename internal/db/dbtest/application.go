package dbtest

import (
	"context"
	"crypto/rand"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/jackc/pgx/v5"
)

// Application is the database of an application, on the test server, whose
// credential is to be rotated. Its roles are those that docs/postgres.md sets up.
type Application struct {
	Database, Owner, Rotator string
	Roles                    [2]string
	// Superuser is connected to the database.
	Superuser *pgx.Conn
}

// Password is that of the first role and of the rotator, until it is rotated.
const Password = "canary-first-password"

var setupSQL = regexp.MustCompile("(?s)```sql\n(CREATE ROLE.*?)```")

// NewApplication makes a database and runs the SQL of the guide in it. prefix
// begins the name of the database and of every role. All are dropped when the test
// ends.
func NewApplication(t testing.TB, prefix string) *Application {
	t.Helper()
	URL(t) // skips without Postgres
	name := prefix + strings.ToLower(rand.Text()[:10])
	a := &Application{Database: name, Owner: name + "_owner", Rotator: name + "_rotator", Roles: [2]string{name + "_a", name + "_b"}}
	ctx := context.Background()
	admin := connect(t, os.Getenv(db.DatabaseURLEnv))
	exec := func(conn *pgx.Conn, sql string) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql); err != nil {
			t.Fatalf("dbtest: %v in\n%s", err, sql)
		}
	}
	exec(admin, "CREATE DATABASE "+name)
	t.Cleanup(func() {
		for _, sql := range []string{"DROP DATABASE " + name + " WITH (FORCE)", "DROP ROLE IF EXISTS " + strings.Join([]string{a.Roles[0], a.Roles[1], a.Rotator, a.Owner}, ", ")} {
			if _, err := admin.Exec(ctx, sql); err != nil {
				t.Errorf("dbtest: %v", err)
			}
		}
	})
	found := setupSQL.FindSubmatch(readFile(t, "docs/postgres.md"))
	if found == nil {
		t.Fatal("dbtest: docs/postgres.md has no SQL that sets up the roles")
	}
	a.Superuser = connect(t, a.url(os.Getenv(db.DatabaseURLEnv)))
	exec(a.Superuser, strings.NewReplacer("quark", name, "fob_rotator", a.Rotator).Replace(string(found[1])))
	for _, role := range []string{a.Roles[0], a.Rotator} {
		exec(a.Superuser, "ALTER ROLE "+role+" PASSWORD '"+Password+"'")
	}
	return a
}

// URL is that of role in the application's database.
func (a *Application) URL(role, password string) string {
	u, _ := url.Parse(a.url(os.Getenv(db.DatabaseURLEnv)))
	u.User = url.UserPassword(role, password)
	return u.String()
}

func (a *Application) url(base string) string {
	u, _ := url.Parse(base)
	u.Path = "/" + a.Database
	return u.String()
}

func connect(t testing.TB, databaseURL string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), databaseURL)
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

// readFile reads a file of the repository, from wherever the test runs.
func readFile(t testing.TB, name string) []byte {
	t.Helper()
	dir, err := os.Getwd()
	for err == nil && dir != filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			break
		}
		dir = filepath.Dir(dir)
	}
	content, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	return content
}
