package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/delivery"
	"github.com/autobutler-org/fob/internal/manifest"
	"github.com/autobutler-org/fob/internal/redact"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const deliveryEnv = `  FOB_ENV
      The environment to use without --env. It cannot be a protected one.
` + manifestEnv

func envFlag(fs *flag.FlagSet) *string {
	return fs.String("env", "", "the `environment`; without it, the one in FOB_ENV or default_env")
}

func runCommand() command {
	const name = "run"
	return command{
		name: name, args: "<command> [<argument>...]", summary: "Run a command with the secrets fob.yaml declares.",
		passthrough: true,
		about: `Run a command with the variables and files that the nearest fob.yaml declares.
Fob returns the command's exit code, or 128 and the signal's number if a signal
ended it. If a required secret is missing, nothing is started and all that is
missing is listed.

No value is written to disk, except for the entries of files. Those go into a
private temporary directory, which is removed when the command ends. The
variable that 'env' names there has the file's path.

A variable that is already set goes before a literal in fob.yaml, and never
before a secret. A protected environment has to be named with --env.`,
		env: deliveryEnv,
		setup: func(fs *flag.FlagSet) runner {
			env := envFlag(fs)
			return func(ctx context.Context, args []string, s streams) int {
				code, err := runWith(ctx, s, name, *env, args)
				if err != nil {
					return fail(s, name, err)
				}
				return code
			}
		},
	}
}

func exportCommand() command {
	const name = "export"
	return command{
		name: name, summary: "Print the declared variables for a shell to evaluate.",
		about: `Print the variables that the nearest fob.yaml declares, for sh, bash and zsh:

  eval "$(fob export)"

In an .envrc for direnv, use the same line. Without a terminal, run 'fob trust'
first. If a required secret is missing, nothing is printed on standard output.

A variable that is already set goes before a literal in fob.yaml, and never
before a secret. Files are not written: use 'fob run' for a command that needs
them. A protected environment has to be named with --env.`,
		env: deliveryEnv,
		setup: func(fs *flag.FlagSet) runner {
			env := envFlag(fs)
			return func(ctx context.Context, _ []string, s streams) int {
				if err := export(ctx, s, name, *env); err != nil {
					return fail(s, name, err)
				}
				return 0
			}
		},
	}
}

func export(ctx context.Context, s streams, name, envFlag string) error {
	found, err := loadManifest()
	if err != nil {
		return err
	}
	d, err := deliver(ctx, s, name, found, envFlag, toShell)
	if err != nil {
		return err
	}
	names := slices.Clone(d.Unset)
	for _, v := range d.Variables {
		names = append(names, v.Name)
	}
	if i := slices.IndexFunc(names, delivery.ShellSpecial); i >= 0 {
		return fmt.Errorf("%s means something to a shell itself, so it cannot be exported: use another name, or `fob run`", names[i])
	}
	var out strings.Builder
	for _, variable := range d.Unset {
		if _, ok := os.LookupEnv(variable); ok {
			fmt.Fprintf(&out, "unset %s\n", variable)
		}
	}
	for _, v := range d.Variables {
		fmt.Fprintf(&out, "export %s=%s\n", v.Name, delivery.Quote(string(v.Value.Reveal())))
	}
	_, err = fmt.Fprint(s.out, out.String())
	return err
}

// destination is where a delivery goes.
type destination int

const (
	toCommand destination = iota
	// toShell gets no files.
	toShell
	// toDisk gets nothing from a protected environment, and nothing from the
	// shell.
	toDisk
)

func errNotToDisk(env string) error {
	return fmt.Errorf("%s is a protected environment, so its secrets are never written into a repo: use `fob run --env %s`, or sync another environment", env, env)
}

// deliver works out what found declares for the chosen environment.
func deliver(ctx context.Context, s streams, name string, found foundManifest, envFlag string, to destination) (delivery.Delivery, error) {
	none := delivery.Delivery{}
	m := found.Manifest
	if env := cmp.Or(envFlag, os.Getenv("FOB_ENV"), m.DefaultEnv); to == toDisk && m.Environments[env].Protected {
		return none, errNotToDisk(env)
	}
	env, err := delivery.Environment(m, envFlag, os.Getenv("FOB_ENV"))
	if err != nil {
		return none, err
	}
	files, lookup := to != toShell, os.LookupEnv
	if to == toDisk {
		// The file is for every shell, not for how this one happens to be.
		lookup = func(string) (string, bool) { return "", false }
		usesTemplate := slices.ContainsFunc(slices.Collect(maps.Values(m.Files)), func(f manifest.File) bool { return f.Template != "" })
		if m.Dotenv == "" && !usesTemplate {
			m.Env = nil // nothing here uses the variables, so read none
		}
	}
	if !files {
		for path, f := range m.Files {
			if f.Env != "" {
				fmt.Fprintf(s.err, "fob %s: warning: %s is not set, because this writes no files: use `fob run` for what needs %q\n", name, f.Env, path)
			}
		}
		m.Files = nil
	}
	var values delivery.Values
	needs := delivery.Needs(m, env, files)
	c, err := approvedClient(ctx, s, name, found, len(needs) > 0)
	if err != nil {
		return none, err
	}
	if len(needs) > 0 {
		shapes, err := delivery.Shapes(ctx, c, needs)
		if err != nil {
			return none, err
		}
		if m.Environments[env].Protected || delivery.Protected(shapes, env) {
			if to == toDisk {
				return none, errNotToDisk(env)
			}
			if envFlag == "" {
				return none, delivery.ErrProtected(env)
			}
			if c.person && s.tty != nil && !s.confirm(ctx, env+" is protected. Use its secrets here?") {
				return none, errors.New("nothing was read: run this again and type y to go ahead")
			}
		}
		if values, err = delivery.Read(ctx, c, m, env, needs, shapes); err != nil {
			return none, err
		}
		for _, fields := range values {
			for _, value := range fields {
				maskInActions(s, value)
			}
		}
	}
	root, err := os.OpenRoot(found.dir)
	if err != nil {
		return none, err
	}
	defer root.Close()
	d, err := delivery.Build(m, env, values, root.FS(), lookup)
	if err != nil {
		return none, err
	}
	for _, f := range d.Files {
		if m.Files[f.Path].Decode != "" {
			maskInActions(s, f.Content)
		}
	}
	for _, variable := range d.Replaced {
		what := "has another value in your shell: using the secret"
		if slices.Contains(d.Unset, variable) {
			what = "is set in your shell, but its secret has no value in " + env + ": leaving it out"
		}
		fmt.Fprintf(s.err, "fob %s: warning: %s %s\n", name, variable, what)
	}
	return d, nil
}

// maskInActions tells GitHub Actions to hide value in the job's log. The runner
// reads these commands on standard error too, which 'fob export' and $(...)
// leave alone. It also hides each line of a value by itself.
func maskInActions(s streams, value redact.Value) {
	text := string(value.Reveal())
	if os.Getenv("GITHUB_ACTIONS") != "true" || strings.TrimSpace(text) == "" {
		return
	}
	fmt.Fprintf(s.err, "::add-mask::%s\n", strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(text))
}

func runWith(ctx context.Context, s streams, name, envFlag string, args []string) (code int, err error) {
	cmd := exec.Command(args[0], args[1:]...)
	if cmd.Err != nil {
		return 0, fmt.Errorf("find the command (check its name and PATH): %w", cmd.Err)
	}
	found, err := loadManifest()
	if err != nil {
		return 0, err
	}
	d, err := deliver(ctx, s, name, found, envFlag, toCommand)
	if err != nil {
		return 0, err
	}

	// From here on no signal may end this process before it has cleaned up.
	signals := make(chan os.Signal, 16)
	if caught := notIgnored(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2); len(caught) > 0 {
		signal.Notify(signals, caught...)
		defer signal.Stop(signals)
	}
	set := map[string]string{}
	for _, v := range d.Variables {
		set[v.Name] = string(v.Value.Reveal())
	}
	if len(d.Files) > 0 {
		dir, makeErr := os.MkdirTemp("", "fob-run-*") // made with mode 0700
		if makeErr != nil {
			return 0, fmt.Errorf("make a directory for the files (check TMPDIR): %w", makeErr)
		}
		defer func() {
			if removeErr := os.RemoveAll(dir); removeErr != nil {
				err = errors.Join(err, fmt.Errorf("remove %s yourself, because it has secrets in it: %w", dir, removeErr))
			}
		}()
		if err := writeFiles(dir, d.Files, set); err != nil {
			return 0, err
		}
	}
	for _, entry := range os.Environ() {
		variable, _, _ := strings.Cut(entry, "=")
		if _, replaced := set[variable]; !replaced && !slices.Contains(d.Unset, variable) {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	for variable, value := range set {
		cmd.Env = append(cmd.Env, variable+"="+value)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.in, s.out, s.err
	if ctx.Err() != nil {
		return 0, errors.New("interrupted before the command was started: run this again")
	}
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start the command (check that it can be run): %w", err)
	}
	return wait(cmd, signals)
}

// writeFiles writes files below dir, and puts their paths into set.
func writeFiles(dir string, files []delivery.File, set map[string]string) error {
	for _, f := range files {
		path := filepath.Join(dir, filepath.FromSlash(f.Path))
		err := os.MkdirAll(filepath.Dir(path), 0o700)
		if err == nil {
			// WriteFile takes the umask off the mode, so 0600 is the most it can be.
			err = os.WriteFile(path, f.Content.Reveal(), 0o600)
		}
		if err == nil {
			err = os.Chmod(path, f.Mode&fs.ModePerm)
		}
		if err != nil {
			return fmt.Errorf("write a file for the command (check that no entry of files is inside another, and that there is space): %w", err)
		}
		if f.Env != "" {
			set[f.Env] = path
		}
	}
	return nil
}

// wait passes signals on to the command until it ends, and returns its exit
// code.
func wait(cmd *exec.Cmd, signals <-chan os.Signal) (int, error) {
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	for {
		select {
		case sig := <-signals:
			// The terminal sends these to the command as well. A second one
			// makes many programs quit without cleaning up. Nothing tells a
			// signal of the terminal from one of kill, so use SIGTERM there.
			if (sig == syscall.SIGINT || sig == syscall.SIGQUIT) && inForeground() {
				continue
			}
			_ = cmd.Process.Signal(sig) // it may have just ended
		case err := <-ended:
			if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				return 128 + int(status.Signal()), nil
			}
			if _, exited := errors.AsType[*exec.ExitError](err); err != nil && !exited {
				return 0, fmt.Errorf("wait for the command (check its output): %w", err)
			}
			return cmd.ProcessState.ExitCode(), nil
		}
	}
}

// notIgnored leaves out the signals that whoever started this process had it
// ignore, as nohup does. Catching one would end that for the command too.
func notIgnored(signals ...os.Signal) []os.Signal {
	return slices.DeleteFunc(signals, signal.Ignored)
}

// inForeground reports whether the terminal's Ctrl-C reaches this process and
// the ones it starts.
func inForeground() bool {
	for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		if fd := int(f.Fd()); term.IsTerminal(fd) {
			group, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
			return err == nil && group == unix.Getpgrp()
		}
	}
	return false
}

// approvedClient returns a client for what found needs, once a person has
// approved it. A workload's own role limits it already. Without needsLogin
// there may be no login, and then there is no client. A person still has to
// approve what is put into their shell and their command.
func approvedClient(ctx context.Context, s streams, name string, found foundManifest, needsLogin bool) (session, error) {
	c, err := newClientFor(found.Server)
	if err != nil {
		if needsLogin {
			return c, err
		}
		c = session{origin: "none", person: true}
	}
	if !c.person {
		return c, nil
	}
	return c, approve(ctx, s, name, found, c.origin)
}

// session is a client with its login.
type session struct {
	*client.Client
	origin string
	// person is set unless the login is known to be a workload's.
	person bool
}
