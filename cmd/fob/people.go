package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/hostkey"
	"github.com/autobutler-org/fob/internal/password"
	"github.com/autobutler-org/fob/internal/redact"
	"golang.org/x/term"
)

// savedLogin is the login file. The token goes to Server and nowhere else.
type savedLogin struct {
	Server string `json:"server"`
	// Username is a role, for a workload.
	Username string    `json:"username"`
	Token    string    `json:"token"`
	Expires  time.Time `json:"expires"`
	// Workload is set for a job or a pod, whose role is the limit on what a
	// manifest can make it do. A person has to approve a manifest.
	Workload bool `json:"workload,omitempty"`
}

// configDir is where the login and the approvals of this user are.
func configDir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("find where to keep the login (set HOME): %w", err)
	}
	return filepath.Join(dir, "fob"), nil
}

func loginPath() (string, error) {
	dir, err := configDir()
	return filepath.Join(dir, "login.json"), err
}

// readLogin returns the kept login. If server is not empty, the login must be
// for that server.
func readLogin(server string) (savedLogin, error) {
	var login savedLogin
	path, err := loginPath()
	if err != nil {
		return login, err
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return login, errors.New("not logged in: run `fob login`, or set FOB_TOKEN")
	}
	if err != nil {
		return login, fmt.Errorf("read the login (run `fob login` to replace it): %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return login, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return login, fmt.Errorf("others on this machine can read %s, so its login may have been copied: run `fob logout`, then `fob login`", path)
	}
	if json.NewDecoder(f).Decode(&login) != nil || login.Server == "" || login.Token == "" {
		return login, fmt.Errorf("%s is damaged: run `fob login`", path)
	}
	if server != "" {
		origin, err := client.Origin(server)
		if err != nil {
			return login, err
		}
		if origin != login.Server {
			return login, fmt.Errorf("the login is for %s and not for %s: run `fob login`", login.Server, origin)
		}
	}
	return login, nil
}

func (l savedLogin) save() error {
	path, err := loginPath()
	if err != nil {
		return err
	}
	return savePrivate(path, l)
}

// savePrivate replaces the file at path with v as JSON, readable by its owner
// only from the start.
func savePrivate(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "new-*") // made with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(v)
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// asker asks for one line at a time: on a terminal with a prompt, and
// otherwise from standard input.
type asker struct {
	s     streams
	tty   *os.File // nil when there is no terminal
	lines *bufio.Reader
}

func newAsker(s streams) asker {
	a := asker{s: s, lines: bufio.NewReader(io.LimitReader(s.in, 64<<10))}
	if f, ok := s.in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		a.tty = f
	}
	return a
}

// secret asks for something that is not shown while it is typed.
func (a asker) secret(prompt string) (redact.Value, error) {
	if a.tty == nil {
		line, err := a.line(prompt)
		return redact.New([]byte(line)), err
	}
	fmt.Fprint(a.s.err, prompt)
	raw, err := term.ReadPassword(int(a.tty.Fd()))
	fmt.Fprintln(a.s.err)
	if err == nil && len(raw) == 0 {
		err = errors.New("nothing was typed: run this again")
	}
	return redact.New(raw), err
}

func (a asker) line(prompt string) (string, error) {
	if a.tty != nil {
		fmt.Fprint(a.s.err, prompt)
	}
	line, err := a.lines.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", fmt.Errorf("no answer to %q: run this on a terminal, or pass each answer on a line of standard input", strings.TrimSuffix(prompt, ": "))
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return line, err
}

// newPassword asks for a new password, twice on a terminal.
func (a asker) newPassword(username string) (redact.Value, error) {
	pw, err := a.secret("New password: ")
	if err != nil {
		return pw, err
	}
	if password.Check(username, pw) != nil {
		return pw, errors.New("use a password of 15 to 128 characters that does not contain the username")
	}
	if a.tty != nil {
		again, err := a.secret("The same again: ")
		if err != nil {
			return pw, err
		}
		if string(again.Reveal()) != string(pw.Reveal()) {
			return pw, errors.New("the two are not the same: run this again")
		}
	}
	return pw, nil
}

func loginCommand() command {
	const name = "login"
	return command{
		name: name, args: "[<username>]", summary: "Log in with a password, or as a job, pod or host.",
		secretInput: true,
		about: `Log in to the server in FOB_SERVER, or the one of the last login, and keep the
session for the commands that follow. It lasts 8 hours.

With --setup, use the one-time code an operator gave you to choose your
password. Without a terminal, each answer is read from a line of standard
input. A password is never an argument.

With --role, log in as a workload, for 15 minutes. A GitHub Actions job needs
the permission id-token: write and nothing more. A Kubernetes pod passes
--issuer, and --token-file with the path of its projected token. A Linux host
passes --issuer, and --host-key-file with the key 'fob host-key create' made.`,
		env: clientEnv + `
  ACTIONS_ID_TOKEN_REQUEST_URL, ACTIONS_ID_TOKEN_REQUEST_TOKEN
      Set by GitHub Actions in a job that may ask for a token.`,
		setup: func(fs *flag.FlagSet) runner {
			setup := fs.Bool("setup", false, "choose a password with a setup code")
			role := fs.String("role", "", "log in as a workload with this `role` of the server config")
			issuer := fs.String("issuer", "github", "with --role, the `name` in the server config of who signs the token")
			tokenFile := fs.String("token-file", "", "with --role, read the token from this `file` and do not ask GitHub")
			hostKeyFile := fs.String("host-key-file", "", "with --role, sign the token with the host key in this `file`")
			audience := fs.String("audience", "", "with --role, the `audience` the token is for, if it is not the server's address")
			return func(ctx context.Context, args []string, s streams) int {
				workload, issuerSet := false, false
				fs.Visit(func(f *flag.Flag) {
					workload = workload || f.Name != "setup"
					issuerSet = issuerSet || f.Name == "issuer"
				})
				if workload {
					switch {
					case *role == "":
						return usageError(s, name, "missing --role")
					case *setup || len(args) > 0:
						return usageError(s, name, "--role is for workloads: use it without a username or --setup")
					case *tokenFile != "" && *audience != "":
						return usageError(s, name, "use either --token-file or --audience: a token in a file has its audience already")
					case *tokenFile != "" && *hostKeyFile != "":
						return usageError(s, name, "use either --token-file or --host-key-file")
					case *hostKeyFile != "" && !issuerSet:
						return usageError(s, name, "missing --issuer: use this host's name in the server config")
					}
					if err := logInWorkload(ctx, s, *issuer, *role, *tokenFile, *hostKeyFile, *audience); err != nil {
						return fail(s, name, err)
					}
					return 0
				}
				if err := logIn(ctx, s, strings.Join(args, ""), *setup); err != nil {
					return fail(s, name, err)
				}
				return 0
			}
		},
	}
}

// loginClient returns a client with no session for the server in FOB_SERVER,
// or the one of the last login, and that server's address.
func loginClient() (*client.Client, string, error) {
	server := os.Getenv("FOB_SERVER")
	if server == "" {
		last, err := readLogin("")
		if err != nil {
			return nil, "", errors.New("no server: set FOB_SERVER to its address, such as https://fob.example.com")
		}
		server = last.Server
	}
	origin, err := client.Origin(server)
	if err != nil {
		return nil, "", err
	}
	c, err := client.New(origin, os.Getenv("FOB_CA_FILE"), redact.Value{})
	return c, origin, err
}

// keep saves a login for the commands that follow, and says so.
func keep(s streams, origin, who string, login client.Login, workload bool) error {
	if err := (savedLogin{origin, who, string(login.Token.Reveal()), login.Expires, workload}).save(); err != nil {
		return fmt.Errorf("keep the login (check the permissions of your config directory, or set XDG_CONFIG_HOME to one that can be written): %w", err)
	}
	fmt.Fprintf(s.out, "Logged in to %s as %s until %s.\n", origin, who, login.Expires.Local().Format("15:04"))
	return nil
}

// maxToken is more than any platform's token has.
const maxToken = 64 << 10

func logInWorkload(ctx context.Context, s streams, issuer, role, tokenFile, hostKeyFile, audience string) error {
	c, origin, err := loginClient()
	if err != nil {
		return err
	}
	if audience == "" {
		audience = origin
	}
	var token redact.Value
	switch {
	case hostKeyFile != "":
		key, err := hostkey.Load(hostKeyFile)
		if err != nil {
			return err
		}
		if token, err = key.Token(issuer, audience); err != nil {
			return err
		}
	case tokenFile != "":
		f, err := os.Open(tokenFile)
		if err != nil {
			return fmt.Errorf("read the token (check that the pod mounts a projected service account token there): %w", err)
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, maxToken))
		if err != nil {
			return fmt.Errorf("read the token (check --token-file): %w", err)
		}
		token = redact.New(bytes.TrimSpace(raw))
	default:
		if token, err = client.GitHubToken(ctx, os.Getenv("FOB_CA_FILE"), audience); err != nil {
			return err
		}
	}
	login, err := c.LogInWorkload(ctx, issuer, role, token)
	if err != nil {
		return err
	}
	return keep(s, origin, role, login, true)
}

func logIn(ctx context.Context, s streams, username string, setup bool) error {
	c, origin, err := loginClient()
	if err != nil {
		return err
	}
	ask := newAsker(s)
	if username == "" {
		if username, err = ask.line("Username: "); err != nil {
			return err
		}
	}
	var login client.Login
	if setup {
		code, err := ask.secret("Setup code: ")
		if err != nil {
			return err
		}
		pw, err := ask.newPassword(username)
		if err != nil {
			return err
		}
		code = redact.New([]byte(strings.ToLower(strings.TrimSpace(string(code.Reveal())))))
		if login, err = c.SetUp(ctx, username, code, pw); err != nil {
			return err
		}
	} else {
		pw, err := ask.secret("Password: ")
		if err != nil {
			return err
		}
		if login, err = c.LogIn(ctx, username, pw); err != nil {
			return err
		}
	}
	if err := keep(s, origin, username, login, false); err != nil {
		return err
	}
	if len(login.Roles) == 0 {
		fmt.Fprintln(s.out, "You have no role yet, so you can see nothing: ask an operator to add you to one in the server config.")
	}
	return nil
}

func logoutCommand() command {
	const name = "logout"
	return command{
		name: name, summary: "End the session and forget the login.",
		about: "End the session that 'fob login' started, on the server and on this machine.",
		env:   "  FOB_CA_FILE\n      A PEM file of certificate authorities to trust besides the system's.",
		setup: func(*flag.FlagSet) runner {
			return func(ctx context.Context, _ []string, s streams) int {
				if err := logOut(ctx); err != nil {
					return fail(s, name, err)
				}
				fmt.Fprintln(s.out, "Logged out.")
				return 0
			}
		},
	}
}

func logOut(ctx context.Context) error {
	path, err := loginPath()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Not readLogin: a login that others can read must be ended too.
	var login savedLogin
	if json.Unmarshal(raw, &login) == nil && login.Token != "" {
		c, err := client.New(login.Server, os.Getenv("FOB_CA_FILE"), redact.New([]byte(login.Token)))
		if err != nil {
			return err
		}
		if err := c.LogOut(ctx); err != nil && !client.IsStatus(err, http.StatusUnauthorized) {
			return fmt.Errorf("the session may still be open, so the login is kept: check the server and run this again: %w", err)
		}
	}
	return os.Remove(path)
}

func passwdCommand() command {
	const name = "passwd"
	return command{
		name: name, summary: "Change your password.",
		about: `Change the password of the person logged in and end all their other sessions. The
passwords are asked for, or read from two lines of standard input: the current
one, then the new one.`,
		secretInput: true,
		env:         clientEnv,
		setup: func(*flag.FlagSet) runner {
			return func(ctx context.Context, _ []string, s streams) int {
				return withClient(s, name, func(c *client.Client) error {
					self, err := c.Self(ctx)
					if err != nil {
						return err
					}
					if self.Method != "password" {
						return errors.New("this session was not started with a password: run `fob login` first")
					}
					ask := newAsker(s)
					current, err := ask.secret("Current password: ")
					if err != nil {
						return err
					}
					next, err := ask.newPassword(self.Identity)
					if err != nil {
						return err
					}
					if err := c.ChangePassword(ctx, current, next); err != nil {
						return err
					}
					fmt.Fprintln(s.out, "Changed. Your other sessions have ended.")
					return nil
				})
			}
		},
	}
}

// userCommand is a command on one account.
func userCommand(name, summary, about string, f func(context.Context, streams, *client.Client, string) error) command {
	return command{
		name: name, args: "<username>", summary: summary, about: about + "\n\nIt needs a role with accounts: true.", env: clientEnv,
		setup: func(*flag.FlagSet) runner {
			return func(ctx context.Context, args []string, s streams) int {
				return withClient(s, name, func(c *client.Client) error { return f(ctx, s, c, args[0]) })
			}
		},
	}
}

func printSetupCode(s streams, username string, code client.SetupCode) {
	fmt.Fprintln(s.out, code.Code)
	fmt.Fprintf(s.err, "Give this one-time code to %s, who runs 'fob login --setup %s' before %s.\n", username, username, code.Expires)
	if len(code.Roles) == 0 {
		fmt.Fprintf(s.err, "%s has no role yet: add them to the people of one in the server config.\n", username)
	} else {
		fmt.Fprintf(s.err, "Roles: %s\n", strings.Join(code.Roles, ", "))
	}
}

func userAddCommand() command {
	return userCommand("user add", "Create an account and print its setup code.",
		`Create an account and print a one-time code, good for 24 hours, that its owner
chooses a password with. What they may do is in the server config.`,
		func(ctx context.Context, s streams, c *client.Client, username string) error {
			code, err := c.AddUser(ctx, username)
			if err == nil {
				printSetupCode(s, username, code)
			}
			return err
		})
}

func userResetCommand() command {
	return userCommand("user reset", "Take away a password and print a new setup code.",
		`Take away an account's password, end its sessions, and print a one-time code,
good for 24 hours, to choose another with.`,
		func(ctx context.Context, s streams, c *client.Client, username string) error {
			code, err := c.ResetUser(ctx, username)
			if err == nil {
				printSetupCode(s, username, code)
			}
			return err
		})
}

func userDisableCommand() command {
	return userCommand("user disable", "End an account for good.",
		`End an account and its sessions. It cannot be undone, and the username cannot be
used again.`,
		func(ctx context.Context, s streams, c *client.Client, username string) error {
			err := c.DisableUser(ctx, username)
			if err == nil {
				fmt.Fprintf(s.out, "%s is disabled\n", username)
			}
			return err
		})
}

func userUnlockCommand() command {
	return userCommand("user unlock", "Let someone log in again after too many failures.",
		"Lift the limits that failed logins put on an account.",
		func(ctx context.Context, s streams, c *client.Client, username string) error {
			err := c.UnlockUser(ctx, username)
			if err == nil {
				fmt.Fprintf(s.out, "%s can log in again\n", username)
			}
			return err
		})
}

func userListCommand() command {
	const name = "user ls"
	return command{
		name: name, summary: "List the accounts.",
		about: "List every account, its state and its roles. It needs a role with accounts: true.",
		env:   clientEnv,
		setup: func(fs *flag.FlagSet) runner {
			asJSON := jsonFlag(fs)
			return func(ctx context.Context, _ []string, s streams) int {
				return withClient(s, name, func(c *client.Client) error {
					users, err := c.Users(ctx)
					if err != nil {
						return err
					}
					if *asJSON {
						return printJSON(s.out, users)
					}
					w := tabwriter.NewWriter(s.out, 0, 0, 2, ' ', 0)
					fmt.Fprintln(w, "USERNAME\tSTATE\tROLES")
					for _, u := range users {
						fmt.Fprintf(w, "%s\t%s\t%s\n", u.Username, u.State, strings.Join(u.Roles, ", "))
					}
					return w.Flush()
				})
			}
		},
	}
}

func sessionListCommand() command {
	const name = "session ls"
	return command{
		name: name, summary: "List the open sessions.",
		about: "List every session that has not ended. It needs a role with accounts: true.",
		env:   clientEnv,
		setup: func(fs *flag.FlagSet) runner {
			asJSON := jsonFlag(fs)
			return func(ctx context.Context, _ []string, s streams) int {
				return withClient(s, name, func(c *client.Client) error {
					sessions, err := c.Sessions(ctx)
					if err != nil {
						return err
					}
					if *asJSON {
						return printJSON(s.out, sessions)
					}
					w := tabwriter.NewWriter(s.out, 0, 0, 2, ' ', 0)
					fmt.Fprintln(w, "SESSION\tWHO\tMETHOD\tROLES\tENDS")
					for _, v := range sessions {
						fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", v.ID, v.Identity, v.Method, strings.Join(v.Roles, ", "), v.Expires)
					}
					return w.Flush()
				})
			}
		},
	}
}

func sessionRevokeCommand() command {
	const name = "session revoke"
	return command{
		name: name, args: "[<session>]", summary: "End a session, or all of a person's.",
		about: `End one session from 'fob session ls', or every session of one person with
--user. It needs a role with accounts: true.`,
		env: clientEnv,
		setup: func(fs *flag.FlagSet) runner {
			user := fs.String("user", "", "end every session of this `username`")
			return func(ctx context.Context, args []string, s streams) int {
				if (len(args) == 1) == (*user != "") {
					return usageError(s, name, "use either a session or --user")
				}
				return withClient(s, name, func(c *client.Client) error {
					n := int64(1)
					var err error
					if *user != "" {
						n, err = c.RevokeSessionsOf(ctx, *user)
					} else {
						err = c.RevokeSession(ctx, args[0])
					}
					if err == nil {
						fmt.Fprintf(s.out, "Ended %d\n", n)
					}
					return err
				})
			}
		},
	}
}
