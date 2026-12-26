package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"

	"github.com/autobutler-org/fob/internal/hostkey"
)

func hostKeyCreateCommand() command {
	const name = "host-key create"
	return command{
		name: name, args: "<file>",
		summary: "Create the key a Linux host logs in with.",
		about: `Create an Ed25519 key for the host this runs on, and print its public part for
the server config. The private part stays in the file, which only its owner can
read: whoever has it can log in as the host.

If the file exists already, its key is kept and the public part is printed again.

The host then runs 'fob login --role ROLE --issuer NAME --host-key-file FILE'.`,
		setup: func(*flag.FlagSet) runner {
			return func(_ context.Context, args []string, s streams) int {
				key, err := hostkey.Load(args[0])
				if errors.Is(err, fs.ErrNotExist) {
					if key, err = hostkey.Create(args[0]); err == nil {
						fmt.Fprintf(s.err, "Wrote a new host key to %s.\n", args[0])
					}
				}
				if err != nil {
					return fail(s, name, err)
				}
				fmt.Fprintln(s.out, key.Public())
				fmt.Fprintf(s.err, `Add it to the server config under a name for this host, give that name to a role
as its issuer, and restart the servers:

issuers:
  NAME:
    host_key: %s
    audience: https://fob.example.com  # the server's address
`, key.Public())
				return 0
			}
		},
	}
}
