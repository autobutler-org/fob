package db_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
)

func TestMigrationsAreNumbered(t *testing.T) {
	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no migrations")
	}
	for i, e := range entries {
		if want := fmt.Sprintf("%03d_", i+1); !strings.HasPrefix(e.Name(), want) || !strings.HasSuffix(e.Name(), ".sql") {
			t.Errorf("migration %s: want %sname.sql, with no gap or repeat", e.Name(), want)
		}
	}
}

func TestConcurrentMigrate(t *testing.T) {
	databaseURL := dbtest.URL(t)
	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	const servers = 8
	applied, errs := make([]int, servers), make([]error, servers)
	var wg sync.WaitGroup
	for i := range servers {
		pool := dbtest.OpenPool(t, databaseURL)
		wg.Go(func() { applied[i], _, errs[i] = db.Migrate(context.Background(), pool) })
	}
	wg.Wait()
	total := 0
	for i := range servers {
		if errs[i] != nil {
			t.Errorf("server %d: %v", i, errs[i])
		}
		total += applied[i]
	}
	if total != len(entries) {
		t.Errorf("%d migrations applied in total, want each of %d once", total, len(entries))
	}
}

func TestCheckSchema(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.OpenPool(t, dbtest.URL(t))
	err := db.CheckSchema(ctx, pool)
	if !errors.Is(err, db.ErrSchemaOld) || !strings.Contains(err.Error(), "fob migrate") {
		t.Fatalf("empty database: %v, want ErrSchemaOld naming fob migrate", err)
	}
	if _, _, err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckSchema(ctx, pool); err != nil {
		t.Fatalf("after migrate: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES (999)`); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckSchema(ctx, pool); err != nil {
		t.Errorf("newer schema: %v, want it accepted during a rollout", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE schema_support SET oldest_server = 999`); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckSchema(ctx, pool); !errors.Is(err, db.ErrSchemaNew) || !strings.Contains(err.Error(), "upgrade fob") {
		t.Errorf("a schema that dropped support for this release: %v, want ErrSchemaNew naming the upgrade", err)
	}
	if applied, version, err := db.Migrate(ctx, pool); applied != 0 || version != 999 || err != nil {
		t.Errorf("Migrate on a newer schema = %d, %d, %v; want nothing done", applied, version, err)
	}
}

func TestOpenRequiresURL(t *testing.T) {
	if _, err := db.Open(context.Background(), ""); !errors.Is(err, db.ErrNoDatabaseURL) {
		t.Fatalf("Open(\"\") = %v, want ErrNoDatabaseURL", err)
	}
}
