package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"golang.org/x/term"
)

const clientEnv = `  FOB_SERVER
      The server's address, such as https://fob.example.com.
  FOB_TOKEN
      A session token to use in place of the login 'fob login' keeps.
  FOB_CA_FILE
      A PEM file of certificate authorities to trust besides the system's.`

const projectEnv = `
  FOB_PROJECT
      The project of an address that does not name one.`

const valueField = shape.ValueField

// expiresFlag defines --expires, a date or a time.
func expiresFlag(fs *flag.FlagSet) *time.Time {
	expires := new(time.Time)
	fs.Func("expires", "the `date` the value stops working, such as 2030-01-31", func(text string) error {
		for _, layout := range []string{time.DateOnly, time.RFC3339} {
			if t, err := time.Parse(layout, text); err == nil {
				*expires = t
				return nil
			}
		}
		return errors.New("use a date such as 2030-01-31, or a time such as 2030-01-31T12:00:00Z")
	})
	return expires
}

// fail reports a runtime failure.
func fail(s streams, name string, err error) int {
	fmt.Fprintf(s.err, "fob %s: %v\n", name, err)
	return 1
}

// newClient returns a client with the session in FOB_TOKEN, or else the one
// 'fob login' kept.
func newClient() (*client.Client, error) {
	c, err := newClientFor("")
	return c.Client, err
}

// newClientFor is newClient for the server that a manifest names, which counts
// only when FOB_SERVER is not set. It is compared with the kept login and can
// send that nowhere else. FOB_TOKEN is not tied to a server, so with it the
// manifest has no say.
func newClientFor(manifestServer string) (session, error) {
	server, token := os.Getenv("FOB_SERVER"), redact.New([]byte(os.Getenv("FOB_TOKEN")))
	person := true // FOB_TOKEN does not say whose it is
	if len(token.Reveal()) == 0 {
		if server == "" {
			server = manifestServer
		}
		login, err := readLogin(server)
		if err != nil {
			return session{}, err
		}
		server, token, person = login.Server, redact.New([]byte(login.Token)), !login.Workload
	}
	origin, err := client.Origin(server)
	if err != nil {
		return session{}, err
	}
	c, err := client.New(origin, os.Getenv("FOB_CA_FILE"), token)
	return session{c, origin, person}, err
}

// withClient runs f with a client for the server the environment names.
func withClient(s streams, name string, f func(*client.Client) error) int {
	c, err := newClient()
	if err == nil {
		err = f(c)
	}
	if err != nil {
		return fail(s, name, err)
	}
	return 0
}

func projectFlag(fs *flag.FlagSet) *string {
	return fs.String("project", "", "the `project`, when the address does not name one")
}

func jsonFlag(fs *flag.FlagSet) *bool { return fs.Bool("json", false, "print JSON") }

func projectOr(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("FOB_PROJECT")
}

// parseAddress reads [PROJECT/]SECRET/ENV[#FIELD].
func parseAddress(arg, project string) (a store.Address, field string, err error) {
	if strings.Contains(arg, "=") { // not quoted: what follows is probably a value
		return a, "", errors.New("an address has no = in it: use SECRET/ENV, PROJECT/SECRET/ENV, or either with #FIELD. A value is never an argument, because that stays in your shell history. If this one was a real secret, replace it")
	}
	path, field, hasField := strings.Cut(arg, "#")
	parts := strings.Split(path, "/")
	if len(parts) == 2 {
		if project = projectOr(project); project == "" {
			return a, "", fmt.Errorf("%s names no project: use PROJECT/%s, pass --project, or set FOB_PROJECT", path, path)
		}
		parts = append([]string{project}, parts...)
	}
	if len(parts) != 3 || slices.Contains(parts, "") || hasField && field == "" {
		return a, "", fmt.Errorf("%q is not an address: use SECRET/ENV, PROJECT/SECRET/ENV, or either with #FIELD", arg)
	}
	for _, part := range parts {
		if !store.ValidName(part) {
			return a, "", fmt.Errorf("%q is not a name: use 1 to 63 lowercase letters, digits, dots, dashes or underscores", part)
		}
	}
	return store.Address{Project: parts[0], Secret: parts[1], Environment: parts[2]}, field, nil
}

// secretCommand is a command that takes one secret's address. wantField says
// whether the address may name a field.
func secretCommand(c command, wantField bool, setup func(fs *flag.FlagSet) func(context.Context, streams, *client.Client, store.Address, string) error) command {
	c.env = clientEnv + projectEnv
	c.setup = func(fs *flag.FlagSet) runner {
		project := projectFlag(fs)
		f := setup(fs)
		return func(ctx context.Context, args []string, s streams) int {
			a, field, err := parseAddress(args[0], *project)
			if err == nil && field != "" && !wantField {
				err = fmt.Errorf("this works on a whole secret: use %s", a)
			}
			if err != nil {
				return usageError(s, c.name, err.Error())
			}
			return withClient(s, c.name, func(c *client.Client) error {
				if err := f(ctx, s, c, a, field); err != nil {
					if field != "" {
						return fmt.Errorf("%s#%s: %w", a, field, err)
					}
					return fmt.Errorf("%s: %w", a, err)
				}
				return nil
			})
		}
	}
	return c
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func getCommand() command {
	return secretCommand(command{
		name: "get", args: "<address>", summary: "Print a secret's value.",
		about: `Print the current value of SECRET/ENV, or of PROJECT/SECRET/ENV. Add #FIELD for
one field. A secret whose only field is "value" prints that; one with other
fields prints them as JSON.`,
	}, true, func(fs *flag.FlagSet) func(context.Context, streams, *client.Client, store.Address, string) error {
		number := fs.Int64("version", 0, "print version `n` and not the current one")
		asJSON := fs.Bool("json", false, "print every field as JSON")
		return func(ctx context.Context, s streams, c *client.Client, a store.Address, field string) error {
			secret, err := c.Get(ctx, a, *number)
			if err != nil {
				return err
			}
			_, single := secret.Fields[valueField]
			single = single && len(secret.Fields) == 1
			if field == "" && single {
				field = valueField
			}
			if field == "" || *asJSON {
				return printJSON(s.out, secret.Fields)
			}
			value, ok := secret.Fields[field]
			if !ok {
				return fmt.Errorf("it has no field %q: use one of %s", field, fieldNames(secret.Fields))
			}
			if !strings.HasSuffix(value, "\n") {
				value += "\n"
			}
			_, err = io.WriteString(s.out, value)
			return err
		}
	})
}

func fieldNames(fields map[string]string) string {
	return strings.Join(slices.Sorted(maps.Keys(fields)), ", ")
}

func setCommand() command {
	return secretCommand(command{
		name: "set", args: "<address>", summary: "Write a new version of a secret.",
		secretInput: true,
		about: `Write a value for SECRET/ENV, or for PROJECT/SECRET/ENV. Add #FIELD to change
one field and keep the others. fob.yaml must declare the secret and the field,
and the value must have the type it gives there: see 'fob shape apply'.

The value is asked for on a terminal and read from standard input otherwise. It
is never an argument, because that would stay in your shell history. One
newline at its end is dropped. With --json, the input is an object of every
field and its value, and nothing is dropped.`,
	}, true, func(fs *flag.FlagSet) func(context.Context, streams, *client.Client, store.Address, string) error {
		asJSON := fs.Bool("json", false, "read every field from a JSON object")
		expires := expiresFlag(fs)
		return func(ctx context.Context, s streams, c *client.Client, a store.Address, field string) error {
			if *asJSON && field != "" {
				return errors.New("--json sets every field: use the address without #FIELD")
			}
			// Before asking for a value, so that a mistake costs no typing.
			fields, latest, err := existing(ctx, c, a)
			if err != nil {
				return err
			}
			if !*asJSON && field == "" {
				if _, ok := fields[valueField]; !ok && len(fields) > 0 {
					return fmt.Errorf("it has the fields %s: use %s#FIELD to set one, or --json to replace them all", fieldNames(fields), a)
				}
				field = valueField
			}
			input, err := readSecret(s, "Value: ")
			if err != nil {
				return err
			}
			if !utf8.Valid(input) { // encoding/json would change it without an error
				return errors.New("the value is not UTF-8 text: encode binary data first, for example with base64")
			}
			if *asJSON {
				fields = nil
				if json.Unmarshal(input, &fields) != nil || len(fields) == 0 {
					return errors.New(`the input is not a JSON object of strings: use one such as {"username": "...", "password": "..."}`)
				}
			} else {
				fields[field] = string(trimNewline(input))
			}
			number, warnings, err := c.Put(ctx, a, fields, *expires, latest)
			if err != nil {
				return err
			}
			warn(s, "set", warnings)
			fmt.Fprintf(s.out, "%s version %d is current\n", a, number)
			return nil
		}
	})
}

func warn(s streams, name string, warnings []string) {
	for _, warning := range warnings {
		fmt.Fprintf(s.err, "fob %s: warning: %s\n", name, warning)
	}
}

// existing returns the current fields of a secret and its latest version, 0
// when there is none yet.
func existing(ctx context.Context, c *client.Client, a store.Address) (map[string]string, int64, error) {
	meta, err := c.Metadata(ctx, a)
	if client.IsStatus(err, http.StatusNotFound) {
		return map[string]string{}, 0, nil
	}
	if err != nil || meta.Current == 0 {
		return map[string]string{}, meta.Latest, err
	}
	secret, err := c.Get(ctx, a, meta.Current)
	return secret.Fields, meta.Latest, err
}

// readSecret asks for a secret without echoing it on a terminal, and reads
// standard input to its end otherwise.
func readSecret(s streams, prompt string) ([]byte, error) {
	if f, ok := s.in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(s.err, prompt)
		value, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(s.err)
		if err == nil && len(value) == 0 {
			err = errors.New("nothing was typed: run this again")
		}
		return value, err
	}
	value, err := io.ReadAll(io.LimitReader(s.in, store.MaxVersionSize*2))
	if err == nil && len(value) == 0 {
		err = errors.New("standard input is empty: pipe the value in, or run this on a terminal")
	}
	return value, err
}

func trimNewline(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte("\n"))
	return bytes.TrimSuffix(b, []byte("\r"))
}

func lsCommand() command {
	const name = "ls"
	return command{
		name: name, args: "[<project>]", summary: "List the secrets in a project.",
		about: `List each secret that has a value, by environment, as far as your role may see.
No value is shown.`,
		env: clientEnv + projectEnv,
		setup: func(fs *flag.FlagSet) runner {
			asJSON := jsonFlag(fs)
			return func(ctx context.Context, args []string, s streams) int {
				project := projectOr(strings.Join(args, ""))
				if !store.ValidName(project) {
					return usageError(s, name, "no project: use 'fob ls PROJECT', or set FOB_PROJECT")
				}
				return withClient(s, name, func(c *client.Client) error {
					keys, err := c.List(ctx, project)
					if err != nil {
						return err
					}
					if *asJSON {
						return printJSON(s.out, keys)
					}
					for _, key := range keys {
						fmt.Fprintln(s.out, key)
					}
					return nil
				})
			}
		},
	}
}

func historyCommand() command {
	return secretCommand(command{
		name: "history", args: "<address>", summary: "List a secret's versions, without values.",
		about: "List every version of SECRET/ENV, newest first. No value is shown.",
	}, false, func(fs *flag.FlagSet) func(context.Context, streams, *client.Client, store.Address, string) error {
		asJSON := jsonFlag(fs)
		return func(ctx context.Context, s streams, c *client.Client, a store.Address, _ string) error {
			meta, err := c.Metadata(ctx, a)
			if err != nil {
				return err
			}
			versions := newestFirst(meta)
			if *asJSON {
				return printJSON(s.out, versions)
			}
			w := tabwriter.NewWriter(s.out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "VERSION\tSTATE\tCREATED")
			for _, v := range versions {
				fmt.Fprintf(w, "%d\t%s\t%s\n", v.Number, v.State, v.Created)
			}
			return w.Flush()
		}
	})
}

func newestFirst(meta client.Metadata) []client.Version {
	return slices.SortedFunc(maps.Values(meta.Versions), func(a, b client.Version) int { return int(b.Number - a.Number) })
}

func rollbackCommand() command {
	return secretCommand(command{
		name: "rollback", args: "<address>", summary: "Make an older version current again.",
		about: `Write an older version of SECRET/ENV again as the newest one. Without --to, that
is the last one before the current version that was not revoked, or the last one
if the secret was deleted. Nothing changes at the service the secret is for.`,
	}, false, func(fs *flag.FlagSet) func(context.Context, streams, *client.Client, store.Address, string) error {
		to := fs.Int64("to", 0, "go back to version `n`")
		expires := expiresFlag(fs)
		return func(ctx context.Context, s streams, c *client.Client, a store.Address, _ string) error {
			meta, err := c.Metadata(ctx, a)
			if err != nil {
				return err
			}
			number := *to
			if number == 0 {
				for _, v := range newestFirst(meta) {
					// A rotation's version that never became current, or whose
					// credential no longer works, is nothing to go back to.
					usable := v.State != "destroyed" && v.State != "pending" && v.State != "revoked"
					if usable && (meta.Current == 0 || v.Number < meta.Current) {
						number = v.Number
						break
					}
				}
			}
			if number == 0 {
				return errors.New("there is no older version to go back to: check 'fob history'")
			}
			secret, err := c.Get(ctx, a, number)
			if err != nil {
				return err
			}
			written, warnings, err := c.Put(ctx, a, secret.Fields, *expires, meta.Latest)
			if err != nil {
				return err
			}
			warn(s, "rollback", warnings)
			fmt.Fprintf(s.out, "%s version %d is current, with the content of version %d\n", a, written, number)
			return nil
		}
	})
}

func metaCommand() command {
	const name = "meta"
	return command{
		name: name, args: "<address> [<key=value>...]", summary: "Show or change a secret's metadata.",
		about: `Show the metadata of SECRET/ENV, or change it with KEY=VALUE arguments. KEY= on
its own removes a key. Metadata is not for secret values: everyone who may see
that the secret exists can read it.`,
		env: clientEnv + projectEnv,
		setup: func(fs *flag.FlagSet) runner {
			project, asJSON := projectFlag(fs), jsonFlag(fs)
			return func(ctx context.Context, args []string, s streams) int {
				a, field, err := parseAddress(args[0], *project)
				if err == nil && field != "" {
					err = fmt.Errorf("metadata is for a whole secret: use %s", a)
				}
				for _, change := range args[1:] {
					if key, _, ok := strings.Cut(change, "="); err == nil && (!ok || key == "") {
						err = fmt.Errorf("%q is not a change: use KEY=VALUE, or KEY= to remove it", change)
					}
				}
				if err != nil {
					return usageError(s, name, err.Error())
				}
				return withClient(s, name, func(c *client.Client) error {
					meta, err := c.Metadata(ctx, a)
					if err != nil {
						return fmt.Errorf("%s: %w", a, err)
					}
					if len(args) > 1 {
						for _, change := range args[1:] {
							key, value, _ := strings.Cut(change, "=")
							if value == "" {
								delete(meta.Custom, key)
							} else {
								meta.Custom[key] = value
							}
						}
						if err := c.SetMetadata(ctx, a, meta.Custom, meta.Revision); err != nil {
							return fmt.Errorf("%s: %w", a, err)
						}
					}
					if *asJSON {
						return printJSON(s.out, meta.Custom)
					}
					for _, key := range slices.Sorted(maps.Keys(meta.Custom)) {
						fmt.Fprintf(s.out, "%s=%s\n", key, meta.Custom[key])
					}
					return nil
				})
			}
		},
	}
}

func rmCommand() command {
	return secretCommand(command{
		name: "rm", args: "<address>", summary: "Delete a secret's value.",
		about: `Delete the current value of SECRET/ENV. Its versions stay, and 'fob rollback'
brings the last one back. With --destroy every version and the metadata are
erased and cannot be recovered. Deleting a secret here does not revoke it at the
service it is for.`,
	}, false, func(fs *flag.FlagSet) func(context.Context, streams, *client.Client, store.Address, string) error {
		destroy := fs.Bool("destroy", false, "erase every version for good")
		yes := fs.Bool("yes", false, "do not ask before --destroy")
		return func(ctx context.Context, s streams, c *client.Client, a store.Address, _ string) error {
			if *destroy && !*yes {
				if err := confirmErasing(ctx, s, fmt.Sprintf("Erase every version of %s for good?", a), "--destroy cannot be undone"); err != nil {
					return err
				}
			}
			if err := c.Delete(ctx, a, *destroy); err != nil {
				return err
			}
			if *destroy {
				fmt.Fprintf(s.out, "%s is destroyed\n", a)
			} else {
				fmt.Fprintf(s.out, "%s is deleted; 'fob rollback %s' brings it back\n", a, a)
			}
			return nil
		}
	})
}

func whoamiCommand() command {
	const name = "whoami"
	return command{
		name: name, summary: "Show the login in use.",
		about: "Show who the server says you are, your role, and when the session ends.",
		env:   clientEnv,
		setup: func(fs *flag.FlagSet) runner {
			asJSON := jsonFlag(fs)
			return func(ctx context.Context, _ []string, s streams) int {
				return withClient(s, name, func(c *client.Client) error {
					self, err := c.Self(ctx)
					if err != nil {
						return err
					}
					if *asJSON {
						return printJSON(s.out, self)
					}
					fmt.Fprintf(s.out, "%s, by %s\nrole:    %s\nsession: %s\nends:    %s\n",
						self.Identity, self.Method, strings.Join(self.Roles, ", "), strconv.Quote(self.ID), self.Expires)
					return nil
				})
			}
		},
	}
}
