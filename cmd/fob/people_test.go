package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// at returns env for someone whose files are in home.
func at(home string, env []string) []string {
	return append([]string{"HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, "config")}, env...)
}

func loginFile(t *testing.T, home string) string {
	t.Helper()
	var found string
	err := filepath.WalkDir(home, func(path string, _ os.DirEntry, err error) error {
		if filepath.Base(path) == "login.json" {
			found = path
		}
		return err
	})
	if err != nil || found == "" {
		t.Fatalf("no login file under %s (%v)", home, err)
	}
	return found
}

func TestPeople(t *testing.T) {
	in := install(t)
	sam, dana, laptop := at(t.TempDir(), in.env), at(t.TempDir(), in.env), at(t.TempDir(), in.env)
	const samPassword, danaPassword, nextPassword = "correct horse battery", "a fine long passphrase", "an even longer passphrase"

	expect(t, 1, "accounts: true", "admin", "bootstrap", "--config", in.config, "dana")
	bootstrap := func() string {
		out, err := process(t, nil, "", "admin", "bootstrap", "--config", in.config, "sam").Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	first := bootstrap()
	code := bootstrap() // recovery: a new code, and the old one is dead
	fob(t, 1, sam, first+"\n"+samPassword+"\n", "login", "--setup", "sam")
	fob(t, 1, sam, code+"\ntoo short\n", "login", "--setup", "sam")
	fob(t, 0, sam, code+"\n"+samPassword+"\n", "login", "--setup", "sam")

	out, _ := fob(t, 0, sam, "", "user", "add", "dana")
	code = strings.TrimSpace(out)
	fob(t, 1, sam, "", "user", "add", "dana")
	setupOut, setupErr := fob(t, 0, dana, strings.ToUpper(code)+"\n"+danaPassword+"\n", "login", "--setup", "dana")
	if strings.Contains(setupOut+setupErr, danaPassword) {
		t.Error("the password was printed")
	}
	fob(t, 1, dana, code+"\n"+danaPassword+"\n", "login", "--setup", "dana")

	// The session is kept for the commands that follow.
	fob(t, 0, dana, "hello", "set", "demo/db/dev")
	if out, _ := fob(t, 0, dana, "", "get", "demo/db/dev"); out != "hello\n" {
		t.Errorf("get = %q", out)
	}
	fob(t, 1, dana, "", "get", "demo/db/prod")
	fob(t, 1, dana, "", "user", "ls")

	// A password is never an argument.
	if _, errOut := fob(t, 2, dana, "", "login", "dana", danaPassword); strings.Contains(errOut, danaPassword) {
		t.Errorf("the password was repeated: %s", errOut)
	}
	fob(t, 2, dana, "", "passwd", danaPassword)

	// The login file.
	path := loginFile(t, strings.TrimPrefix(dana[0], "HOME="))
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the login file has mode %v, %v", info.Mode(), err)
	}
	if _, errOut := fob(t, 1, append(dana[:len(dana):len(dana)], "FOB_SERVER=https://127.0.0.1:1"), "", "whoami"); !strings.Contains(errOut, "not for https://127.0.0.1:1") {
		t.Errorf("another server: %s", errOut)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, errOut := fob(t, 1, dana, "", "whoami"); !strings.Contains(errOut, "can read") {
		t.Errorf("a login file that others can read: %s", errOut)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}

	// A change of password ends the session on the other machine only.
	fob(t, 1, laptop, "not the password, no\n", "login", "dana")
	fob(t, 0, laptop, "dana\n"+danaPassword+"\n", "login")
	fob(t, 0, laptop, danaPassword+"\n"+nextPassword+"\n", "passwd")
	fob(t, 1, dana, "", "whoami")
	fob(t, 0, laptop, "", "whoami")

	if out, _ := fob(t, 0, sam, "", "user", "ls"); !strings.Contains(out, "dana      active  developers") {
		t.Errorf("user ls = %s", out)
	}
	if out, _ := fob(t, 0, sam, "", "session", "ls"); strings.Count(out, "password") != 2 {
		t.Errorf("session ls = %s", out)
	}
	fob(t, 2, sam, "", "session", "revoke")
	fob(t, 0, sam, "", "session", "revoke", "--user", "dana")
	fob(t, 1, laptop, "", "whoami")
	fob(t, 0, laptop, nextPassword+"\n", "login", "dana")
	fob(t, 0, laptop, "", "logout")
	fob(t, 1, laptop, "", "whoami")
	fob(t, 0, sam, "", "user", "unlock", "dana")
	fob(t, 0, sam, "", "user", "reset", "dana")
	fob(t, 1, laptop, nextPassword+"\n", "login", "dana")
	fob(t, 0, sam, "", "user", "disable", "dana")
	fob(t, 1, sam, "", "user", "add", "dana")
}
