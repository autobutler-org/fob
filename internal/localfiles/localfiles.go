// Package localfiles writes files with secrets in them into a working copy, and
// deletes the ones that are not wanted any more. It stays inside one directory,
// writes nothing that git could commit, replaces each file in one step, and
// touches only files that its record says it wrote. The caller keeps the record.
// It prints nothing, and its errors never hold a value.
package localfiles

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/autobutler-org/fob/internal/delivery"
)

// staging is where a file is written before it is moved into place. It has a
// .gitignore of its own, so that git never sees what an interrupted sync left.
const staging = ".fob-sync"

// Record has the SHA-256 of what was written, by path. While a file is being
// replaced it has two.
type Record map[string][]string

// Options change what Sync does.
type Options struct {
	// DryRun only reports.
	DryRun bool
	// Adopt replaces files that Sync did not write, or that were changed since.
	Adopt bool
}

// Action is what is done with a file.
type Action string

// The actions.
const (
	Create    Action = "create"
	Update    Action = "update"
	Delete    Action = "delete"
	Unchanged Action = "unchanged"
	// Keep is for a file that is not wanted and was changed since it was
	// written. It stays in the record until someone deletes it.
	Keep Action = "keep"
)

// Change is what is done with one file.
type Change struct {
	Path   string
	Action Action
}

// Sync makes files the only ones in dir that record knows. If any of them may
// not be written, it says so about each and changes nothing. save keeps a record
// before and after the changes it is about. dir has no links in it.
func Sync(ctx context.Context, dir string, record Record, save func(Record) error, files []delivery.File, o Options) ([]Change, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	var changes []Change
	var problems []error
	during, after := Record{}, Record{}
	wanted := map[string]delivery.File{}
	for _, f := range files {
		wanted[f.Path] = f
	}
	for _, name := range slices.Sorted(maps.Keys(record)) {
		if _, ok := wanted[name]; ok {
			continue
		}
		action := Delete
		if at, err := look(root, name); err != nil || at.info != nil && !slices.Contains(record[name], at.hash) {
			action = Keep
			after[name] = record[name]
		} else if at.info == nil {
			continue // deleted by hand
		}
		during[name] = record[name]
		changes = append(changes, Change{name, action})
	}
	for _, name := range slices.Sorted(maps.Keys(wanted)) {
		f := wanted[name]
		at, err := look(root, name)
		if err == nil {
			var rest string
			if rest, err = filepath.Rel(at.parent, filepath.FromSlash(name)); err == nil {
				err = neverCommitted(ctx, filepath.Join(dir, at.parent), rest)
			}
		}
		hash := hashOf(f.Content.Reveal())
		action := Create
		if err == nil && at.info != nil {
			action = Update
			switch {
			case !slices.Contains(record[name], at.hash) && !o.Adopt:
				err = errors.New("fob did not write this file: move it away, or pass --adopt to replace it")
				if len(record[name]) > 0 {
					err = errors.New("it was changed since fob wrote it: move it away, or pass --adopt to replace it")
				}
			case at.hash == hash && at.info.Mode().Perm() == f.Mode.Perm():
				action = Unchanged
			}
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", delivery.Shown(name), err))
			continue
		}
		during[name] = append(slices.Clone(record[name]), hash)
		after[name] = []string{hash}
		changes = append(changes, Change{name, action})
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	if o.DryRun {
		return changes, nil
	}

	// If this is interrupted, the record knows both what was there and what
	// may be there now.
	if err := save(during); err != nil {
		return nil, fmt.Errorf("keep the record of written files (check the permissions of your config directory): %w", err)
	}
	if err := apply(root, changes, wanted); err != nil {
		return nil, err
	}
	if err := save(after); err != nil {
		return nil, fmt.Errorf("keep the record of written files (check the permissions of your config directory): %w", err)
	}
	return changes, nil
}

func hashOf(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// place is what is at a path.
type place struct {
	// info is nil if nothing is there.
	info fs.FileInfo
	hash string
	// parent is the nearest directory above it that is there.
	parent string
}

// look finds what is at name, and refuses a place where no secret may be
// written.
func look(root *os.Root, name string) (place, error) {
	parts := strings.Split(name, "/")
	at := place{parent: "."}
	if name != path.Clean(name) || !filepath.IsLocal(filepath.FromSlash(name)) {
		return at, errors.New("use a path inside this directory, without .. in it")
	}
	for _, part := range parts {
		// Some file systems do not tell cases apart.
		if strings.EqualFold(part, ".git") || strings.EqualFold(part, ".github") {
			return at, fmt.Errorf("no secret is written inside %s: use another directory", part)
		}
	}
	for i := range parts {
		here := filepath.Join(parts[:i+1]...)
		info, err := root.Lstat(here)
		if errors.Is(err, fs.ErrNotExist) {
			return at, nil
		}
		if err != nil {
			return at, err
		}
		last := i == len(parts)-1
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			return at, fmt.Errorf("%s is a symbolic link, which could lead anywhere: use a path without links", delivery.Shown(filepath.ToSlash(here)))
		case !last && !info.IsDir():
			return at, fmt.Errorf("%s is not a directory: move it away, or use another path", delivery.Shown(filepath.ToSlash(here)))
		case !last:
			at.parent = here
		case !info.Mode().IsRegular():
			return at, errors.New("something that is not a file is there: move it away, or use another path")
		default:
			content, err := root.ReadFile(here)
			if err != nil {
				return at, fmt.Errorf("check its permissions: %w", err)
			}
			at.info, at.hash = info, hashOf(content)
		}
	}
	return at, nil
}

// apply deletes first, because a path that is wanted may need the room.
func apply(root *os.Root, changes []Change, wanted map[string]delivery.File) (err error) {
	for _, c := range changes {
		if c.Action == Delete {
			if err := root.Remove(filepath.FromSlash(c.Path)); err != nil {
				return fmt.Errorf("delete %s (check the permissions of its directory): %w", delivery.Shown(c.Path), err)
			}
		}
	}
	if !slices.ContainsFunc(changes, func(c Change) bool { return c.Action == Create || c.Action == Update }) {
		return tidy(root)
	}
	if err := errors.Join(tidy(root), root.Mkdir(staging, 0o700)); err != nil {
		return fmt.Errorf("make %s (check that nothing of yours is in it): %w", staging, err)
	}
	defer func() { err = errors.Join(err, tidy(root)) }()
	if err := root.WriteFile(filepath.Join(staging, ".gitignore"), []byte("*\n"), 0o600); err != nil {
		return err
	}
	for _, c := range changes {
		if c.Action != Create && c.Action != Update {
			continue
		}
		if err := write(root, wanted[c.Path]); err != nil {
			return fmt.Errorf("write %s (check that no output is inside another, and that there is space): %w", delivery.Shown(c.Path), err)
		}
	}
	return nil
}

// tidy removes what an interrupted sync left, and nothing else.
func tidy(root *os.Root) error {
	if info, err := root.Lstat(staging); err != nil || !info.IsDir() {
		return nil // Mkdir says what is wrong, if it is needed
	}
	for _, name := range []string{filepath.Join(staging, "new"), filepath.Join(staging, ".gitignore"), staging} {
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove what a sync left behind (move away what you have in %s): %w", staging, err)
		}
	}
	return nil
}

func write(root *os.Root, f delivery.File) error {
	next, name := filepath.Join(staging, "new"), filepath.FromSlash(f.Path)
	file, err := root.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(f.Content.Reveal())
	if err = errors.Join(err, file.Chmod(f.Mode.Perm()), file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	return root.Rename(next, name)
}
