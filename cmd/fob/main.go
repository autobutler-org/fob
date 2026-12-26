// Command fob is a small, self-hosted secret store. It parses arguments,
// dispatches to a subcommand from the command table (commands.go), which all
// usage text is generated from, and turns the result into an exit code: 0 on
// success, 2 for a usage error, 1 for a runtime failure. It holds no business
// logic; that lives in internal/ packages.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/term"
)

// Stamped at build time by the Makefile with -ldflags "-X main.version=...".
// They are vars only because -X cannot set a const; nothing assigns them at
// run time.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// run runs the command args name with no input, for tests.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return dispatch(ctx, args, streams{in: strings.NewReader(""), out: stdout, err: stderr})
}

func versionCommand() command {
	return command{
		name:    "version",
		summary: "Print the version stamped into this binary.",
		about: `Print the version, commit, and build date stamped into this binary.
An unstamped build reports dev.`,
		setup: func(*flag.FlagSet) runner {
			return func(_ context.Context, _ []string, s streams) int {
				fmt.Fprintf(s.out, "fob %s (commit %s, built %s)\n", version, commit, date)
				return 0
			}
		},
	}
}

// interruptible returns a context that SIGINT and SIGTERM end, unless this
// process was started to ignore them.
func interruptible(ctx context.Context) (context.Context, context.CancelFunc) {
	signals := notIgnored(os.Interrupt, syscall.SIGTERM)
	if len(signals) == 0 {
		return context.WithCancel(ctx) // no signals would mean all of them
	}
	return signal.NotifyContext(ctx, signals...)
}

func main() {
	ctx, stop := interruptible(context.Background())
	s := streams{in: os.Stdin, out: os.Stdout, err: os.Stderr}
	if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd())) {
		s.tty = os.Stdin
	}
	code := dispatch(ctx, os.Args[1:], s)
	stop()
	os.Exit(code)
}
