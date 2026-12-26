package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/autobutler-org/fob/internal/delivery"
	"github.com/autobutler-org/fob/internal/localfiles"
)

func syncCommand() command {
	const name = "sync"
	return command{
		name: name, summary: "Write the .env and other files fob.yaml declares.",
		about: `Write the entries of files in the nearest fob.yaml, and its variables to the
file that dotenv names, next to fob.yaml. Use it for tools that need a real
file: 'fob run' needs none. Only you can read what it writes.

A file whose entry is gone, or whose secret has no value any more, is deleted. A
file that you changed is reported and stays. If one of the files may not be
written, none is. In a git repo each has to be ignored by git.

A protected environment is refused. A variable of your shell changes nothing
here.`,
		env: deliveryEnv,
		setup: func(fs *flag.FlagSet) runner {
			env := envFlag(fs)
			dryRun := fs.Bool("dry-run", false, "say what would be done, and do nothing")
			adopt := fs.Bool("adopt", false, "replace files that fob did not write, or that were changed since")
			clean := fs.Bool("clean", false, "delete every file that fob wrote here; this needs no login")
			return func(ctx context.Context, _ []string, s streams) int {
				if *clean && (*adopt || *env != "") {
					return usageError(s, name, "--clean deletes and writes nothing: use it without --env and --adopt")
				}
				if err := syncFiles(ctx, s, name, *env, *clean, localfiles.Options{DryRun: *dryRun, Adopt: *adopt}); err != nil {
					return fail(s, name, err)
				}
				return 0
			}
		},
	}
}

func syncFiles(ctx context.Context, s streams, name, envFlag string, clean bool, o localfiles.Options) error {
	found, err := loadManifest()
	if err != nil {
		return err
	}
	path, err := approvalPath(found.dir)
	if err != nil {
		return err
	}
	path = filepath.Join(filepath.Dir(filepath.Dir(path)), "synced", filepath.Base(path))
	unlock, err := lock(path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	record, err := readSynced(path, found.dir)
	if err != nil {
		return err
	}
	var files []delivery.File
	if !clean {
		if files, err = filesFor(ctx, s, name, found, envFlag); err != nil {
			return err
		}
	}
	save := func(r localfiles.Record) error { return savePrivate(path, synced{found.dir, r}) }
	changes, err := localfiles.Sync(ctx, found.dir, record, save, files, o)
	if err != nil {
		return err
	}
	for _, c := range changes {
		shown := delivery.Shown(c.Path)
		switch {
		case c.Action == localfiles.Keep:
			fmt.Fprintf(s.err, "fob %s: warning: %s is not wanted any more, and it was changed since fob wrote it: delete it yourself, because it may have secrets in it\n", name, shown)
		case c.Action == localfiles.Unchanged:
			fmt.Fprintf(s.out, "%s is up to date\n", shown)
		case o.DryRun:
			fmt.Fprintf(s.out, "would %s %s\n", c.Action, shown)
		default:
			fmt.Fprintf(s.out, "%sd %s\n", c.Action, shown)
		}
	}
	if len(changes) == 0 {
		fmt.Fprintln(s.err, "Nothing to do. To have a file written, add dotenv or an entry of files to fob.yaml.")
	}
	return nil
}

// filesFor returns the files that found declares, with their content.
func filesFor(ctx context.Context, s streams, name string, found foundManifest, envFlag string) ([]delivery.File, error) {
	d, err := deliver(ctx, s, name, found, envFlag, toDisk)
	if err != nil || found.Dotenv == "" {
		return d.Files, err
	}
	dotenv, err := delivery.Dotenv(d, found.dir, found.Dotenv)
	return append(d.Files, dotenv), err
}

// synced is the file that records what was written in a directory. It is kept
// outside the repo, so that nobody else's repo can say what fob wrote.
type synced struct {
	Directory string            `json:"directory"`
	Files     localfiles.Record `json:"files"`
}

func readSynced(path, dir string) (localfiles.Record, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return localfiles.Record{}, nil
	}
	var old synced
	if err == nil && (json.Unmarshal(raw, &old) != nil || old.Directory != dir) {
		err = errors.New("it is damaged")
	}
	if err != nil {
		return nil, fmt.Errorf("read the record of written files: %w: delete %s, then pass --adopt", err, path)
	}
	return old.Files, nil
}

// lock keeps two syncs of one directory apart until unlock is called, or the
// process ends.
func lock(path string) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another `fob sync` is at work here: run this again when it is done")
	}
	return func() { f.Close() }, nil
}
