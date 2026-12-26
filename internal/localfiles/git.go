package localfiles

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// repoOf returns the directory of the git repo that dir is in, or "".
func repoOf(dir string) string {
	for at := dir; ; at = filepath.Dir(at) {
		if _, err := os.Lstat(filepath.Join(at, ".git")); err == nil {
			return at
		}
		if at == filepath.Dir(at) {
			return ""
		}
	}
}

// git runs git in dir, without variables that point it at another repo.
func git(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GIT_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	out, err := cmd.Output()
	return string(out), err
}

// pathspec names one file. Some file systems do not tell cases apart, so git
// must not either.
func pathspec(name string) string { return ":(icase,literal)" + name }

func explainGit(err error) error {
	if failed, ok := errors.AsType[*exec.ExitError](err); ok {
		return fmt.Errorf("git cannot say whether it is safe here (run `git status` to see why): %w: %s", err, strings.TrimSpace(string(failed.Stderr)))
	}
	return fmt.Errorf("git has to say whether this is safe: check that it is installed: %w", err)
}

// Exposed reports whether the file at path is or was in its git repo, on any
// branch that is here.
func Exposed(ctx context.Context, path string) (bool, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	dir, name := filepath.Split(path)
	if repoOf(filepath.Clean(dir)) == "" {
		return false, nil
	}
	tracked, err := git(ctx, dir, "ls-files", "--", pathspec(name))
	if err != nil {
		return false, explainGit(err)
	}
	past, err := git(ctx, dir, "log", "--all", "--max-count=1", "--format=%H", "--", pathspec(name))
	if err != nil {
		return false, explainGit(err)
	}
	return tracked+past != "", nil
}

// neverCommitted returns an error unless git ignores name in dir and does not
// track it. Outside a git repo there is nothing to check.
func neverCommitted(ctx context.Context, dir, name string) error {
	if repoOf(dir) == "" {
		return nil
	}
	tracked, err := git(ctx, dir, "ls-files", "--", pathspec(name))
	if err != nil {
		return explainGit(err)
	}
	if tracked != "" {
		return errors.New("git tracks it: run `git rm --cached` on it, add it to .gitignore and commit that. If it had real values in it, replace them, because the history keeps them")
	}
	_, err = git(ctx, dir, "check-ignore", "--quiet", "--", name)
	if failed, ok := errors.AsType[*exec.ExitError](err); ok && failed.ExitCode() == 1 {
		return errors.New("git does not ignore it, so it could be committed: add it to .gitignore")
	}
	if err != nil {
		return explainGit(err)
	}
	return nil
}
