package main

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/store"
)

func rotateCommand() command {
	const name = "rotate"
	return command{
		name: name, args: "[<address>]", summary: "Replace a credential now, or look at how that goes.",
		about: `Replace the credential in SECRET/ENV, or in PROJECT/SECRET/ENV, without waiting
until it is due. The server config has to name a rotator for it. This only starts
a rotation: the servers go on with it, and both versions work until the grace
period is over.

  --status   show the last rotation
  --abort    go back to the old version, until the old credential is revoked

After a restore nothing is rotated, so that the copy cannot replace credentials
that the original store still uses. 'fob rotate --resume' ends that, once no
server runs on the original any more. It takes no address, and uses the database
and the root key directly. docs/rotation.md is the whole guide.`,
		env: clientEnv + projectEnv,
		setup: func(fs *flag.FlagSet) runner {
			path, project, asJSON := configFlag(fs), projectFlag(fs), jsonFlag(fs)
			status := fs.Bool("status", false, "show the last rotation, and start none")
			abort := fs.Bool("abort", false, "end the rotation in progress, and go back to the old version")
			resume := fs.Bool("resume", false, "let the servers rotate again after a restore")
			return func(ctx context.Context, args []string, s streams) int {
				switch {
				case *status && *abort || *resume && (*status || *abort || len(args) > 0):
					return usageError(s, name, "use one of --status and --abort with an address, or --resume on its own")
				case *resume:
					return resumeRotation(ctx, s, name, *path)
				case len(args) == 0:
					return usageError(s, name, "missing <address>")
				}
				a, field, err := parseAddress(args[0], *project)
				if err == nil && field != "" {
					err = fmt.Errorf("this works on a whole secret: use %s", a)
				}
				if err != nil {
					return usageError(s, name, err.Error())
				}
				return withClient(s, name, func(c *client.Client) error {
					do := c.StartRotation
					if *status {
						do = c.Rotation
					} else if *abort {
						do = c.AbortRotation
					}
					r, err := do(ctx, a)
					if err != nil {
						return fmt.Errorf("%s: %w", a, err)
					}
					if *asJSON {
						return printJSON(s.out, r)
					}
					fmt.Fprintf(s.out, "%s rotation %d is %s: %s\n", a, r.Number, r.State, describeRotation(r))
					if !*status && !*abort {
						fmt.Fprintf(s.out, "'fob rotate --status %s' shows how it goes\n", a)
					}
					return nil
				})
			}
		},
	}
}

func resumeRotation(ctx context.Context, s streams, name, path string) int {
	return withStore(ctx, s, name, path, func(_ config.Config, st *store.Store) error {
		var paused bool
		err := st.Do(ctx, store.Operator("rotation.resume"), func(st *store.Store) (err error) {
			paused, err = st.ResumeRotation(ctx)
			return err
		})
		if err != nil {
			return err
		}
		if paused {
			fmt.Fprintln(s.out, "Rotation is no longer paused.")
		} else {
			fmt.Fprintln(s.out, "Rotation was not paused. Nothing to do.")
		}
		return nil
	})
}

// describeRotation says what the state means for the two versions.
func describeRotation(r client.Rotation) string {
	var b strings.Builder
	switch store.RotationState(r.State) {
	case store.RotationPlanned:
		fmt.Fprintf(&b, "version %d is current, and a server makes the new credential within a minute or so", r.Old)
	case store.RotationCreated, store.RotationVerified:
		fmt.Fprintf(&b, "version %d is current until version %d is known to work", r.Old, r.New)
	case store.RotationPublished:
		fmt.Fprintf(&b, "version %d is current, and version %d works until a backup has the new one", r.New, r.Old)
	case store.RotationDraining:
		if r.Revoking {
			fmt.Fprintf(&b, "version %d is current, and version %d is being revoked", r.New, r.Old)
		} else {
			fmt.Fprintf(&b, "version %d is current, and version %d works until %s", r.New, r.Old, r.DrainUntil)
		}
	case store.RotationDone:
		fmt.Fprintf(&b, "version %d is current, and version %d was revoked at %s", r.New, r.Old, r.FinishedAt)
	case store.RotationFailed:
		if r.Reason == store.ReasonAborted {
			fmt.Fprintf(&b, "it was aborted, and version %d is current", r.Old)
		} else {
			fmt.Fprintf(&b, "it did not get past %q, and version %d is current", r.Reason, r.Old)
		}
		if r.FinishedAt == "" {
			b.WriteString(". A server still has to remove the new credential")
			if r.DrainUntil != "" {
				b.WriteString(", which works until " + r.DrainUntil)
			}
		}
	default:
		b.WriteString("this fob does not know that state, so get a newer one")
	}
	if r.Reason == store.ReasonInUse {
		b.WriteString(". It waits because something is still connected with the credential that it has to change or disable: restart whatever that is")
	}
	if r.Failures > 0 {
		fmt.Fprintf(&b, ". It failed %d times, and is tried again at %s", r.Failures, r.NextAt)
	}
	return b.String()
}
