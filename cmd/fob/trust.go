package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/autobutler-org/fob/internal/delivery"
)

func trustCommand() command {
	const name = "trust"
	return command{
		name: name, summary: "Approve what fob.yaml asks for.",
		about: `Show the server, project, secrets, variables and files of the nearest fob.yaml,
and ask whether your login may be used for them. 'fob run', 'fob export' and
'fob shape apply' ask the same on a terminal. If any of it changes, they show
the difference and ask again. Without a terminal they stop.

An approval is for one directory and one server. A job or a pod that logs in
with 'fob login --role' needs none. No value is read.`,
		env: manifestEnv,
		setup: func(*flag.FlagSet) runner {
			return func(ctx context.Context, _ []string, s streams) int {
				found, err := loadManifest()
				if err != nil {
					return fail(s, name, err)
				}
				needsLogin := len(found.Secrets) > 0
				for _, v := range found.Env {
					needsLogin = needsLogin || v.Secret.Secret != ""
				}
				for _, f := range found.Files {
					needsLogin = needsLogin || f.Secret != ""
				}
				if _, err := approvedClient(ctx, s, name, found, needsLogin); err != nil {
					return fail(s, name, err)
				}
				fmt.Fprintf(s.out, "%s is approved\n", found.shown)
				return 0
			}
		},
	}
}

// approval is the file that records what a person approved in a directory.
type approval struct {
	Directory string   `json:"directory"`
	Facts     []string `json:"facts"`
}

func approvalPath(dir string) (string, error) {
	config, err := configDir()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(dir))
	return filepath.Join(config, "trusted", hex.EncodeToString(sum[:])+".json"), nil
}

// approve returns nil if a person has approved what the manifest asks of
// server, before or now. It makes no request.
func approve(ctx context.Context, s streams, name string, found foundManifest, server string) error {
	path, err := approvalPath(found.dir)
	if err != nil {
		return err
	}
	facts := delivery.Facts(found.Manifest, server)
	var old approval
	// A file that is missing or damaged approves nothing.
	if raw, err := os.ReadFile(path); err == nil && (json.Unmarshal(raw, &old) != nil || old.Directory != found.dir) {
		old = approval{}
	}
	if len(old.Facts) > 0 && len(delivery.Diff(old.Facts, facts)) == 0 {
		return nil
	}
	what, lines := "is new here. It asks for this:", facts
	if len(old.Facts) > 0 {
		what, lines = "has changed since you approved it:", delivery.Diff(old.Facts, facts)
	}
	fmt.Fprintf(s.err, "fob %s: %s %s\n  %s\n", name, found.shown, what, strings.Join(lines, "\n  "))
	if s.tty == nil {
		return errors.New("a person has to approve this, and there is no terminal to ask on: run `fob trust` on one. A job or a pod logs in with `fob login --role` and needs no approval")
	}
	if !s.confirm(ctx, "Use your login for this?") {
		return errors.New("nothing was used: run this again and type y to go ahead")
	}
	if err := savePrivate(path, approval{found.dir, facts}); err != nil {
		return fmt.Errorf("keep the approval (check the permissions of your config directory): %w", err)
	}
	return nil
}

// confirm asks a yes-or-no question on the terminal, which must be there.
// Anything but y, and an interrupt, is a no.
func (s streams) confirm(ctx context.Context, question string) bool {
	fmt.Fprintf(s.err, "%s [y/N] ", question)
	answer := make(chan string, 1)
	go func() {
		// One byte at a time: what follows the line is for the command that
		// 'fob run' starts.
		var line []byte
		for b := make([]byte, 1); ; line = append(line, b[0]) {
			if n, err := s.tty.Read(b); n == 0 || err != nil || b[0] == '\n' {
				break
			}
		}
		answer <- strings.TrimSpace(string(line))
	}()
	select {
	case <-ctx.Done():
		fmt.Fprintln(s.err)
		return false
	case text := <-answer:
		return strings.EqualFold(text, "y") || strings.EqualFold(text, "yes")
	}
}
