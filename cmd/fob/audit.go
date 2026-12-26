package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/store"
)

func auditCommand() command {
	const name = "audit"
	return command{
		name:    name,
		summary: "Show or check the audit log, from where the server runs.",
		about: `Show the newest entries of the audit log, newest first: who read, wrote, checked
or was refused what. It uses the database and the root key directly, and leaves
an entry of its own.

With --verify, check that no entry was changed and that none was removed since it
was sealed, which happens about every 10 seconds. It exits 1 and names the first
problem if there is one. docs/audit.md says what this can and cannot detect.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			verify := fs.Bool("verify", false, "check the whole log and show nothing of it")
			limit := fs.Int("limit", 100, "show the newest `n` entries")
			asJSON := jsonFlag(fs)
			return func(ctx context.Context, _ []string, s streams) int {
				if *limit < 1 || *limit > math.MaxInt32 {
					return usageError(s, name, "--limit must be at least 1")
				}
				return withStore(ctx, s, name, *path, func(_ config.Config, st *store.Store) error {
					if *verify {
						return verifyAudit(ctx, s, st, *asJSON)
					}
					var entries []store.Entry
					err := st.Do(ctx, store.Operator("audit.read"), func(st *store.Store) (err error) {
						entries, err = st.AuditEntries(ctx, int32(*limit))
						return err
					})
					if err != nil {
						return err
					}
					if *asJSON {
						return printJSON(s.out, entries)
					}
					return printEntries(s, entries)
				})
			}
		},
	}
}

func verifyAudit(ctx context.Context, s streams, st *store.Store, asJSON bool) error {
	found, err := st.VerifyAudit(ctx)
	_, changed := errors.AsType[*store.TamperError](err)
	if err != nil && !changed {
		return err
	}
	entry := store.Operator("audit.verify")
	if changed {
		entry.Result, entry.Reason = "fault", "tampered"
	}
	if recordErr := st.Record(ctx, entry); recordErr != nil {
		return errors.Join(err, recordErr)
	}
	if changed {
		return fmt.Errorf("%w\nCheck who can write to the database, and compare with the copy in the servers' output", err)
	}
	if asJSON {
		return printJSON(s.out, found)
	}
	fmt.Fprintf(s.out, "The audit log is as Fob wrote it: %d entries in %d seals, and %d not sealed yet.\n", found.Entries, found.Seals, found.Unsealed)
	if !found.ExpiredAt.IsZero() {
		fmt.Fprintf(s.out, "Entries sealed until %s have expired.\n", found.ExpiredAt.UTC().Format(time.RFC3339))
	}
	return nil
}

func printEntries(s streams, entries []store.Entry) error {
	w := tabwriter.NewWriter(s.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ENTRY\tTIME\tACTION\tRESULT\tWHO\tROLE\tADDRESS\tON\tVERSION")
	for _, e := range entries {
		if e.Changed {
			fmt.Fprintf(w, "%d\tCHANGED: run 'fob audit --verify'\n", e.ID)
			continue
		}
		result := e.Result
		if e.Reason != "" {
			result += " (" + e.Reason + ")"
		}
		on := e.Target
		if e.Project != "" {
			on = strings.TrimRight(e.Project+"/"+e.Secret+"/"+e.Environment, "/")
		}
		version := ""
		if e.Version != 0 {
			version = strconv.FormatInt(e.Version, 10)
		}
		who := e.Subject
		if who == "" {
			who = "unknown"
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s, by %s\t%s\t%s\t%s\t%s\n",
			e.ID, e.Time.UTC().Format(time.RFC3339), e.Action, result, who, e.Method, e.Role, e.Address, on, version)
	}
	return w.Flush()
}
