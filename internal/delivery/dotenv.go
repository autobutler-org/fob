package delivery

import (
	"bytes"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/autobutler-org/fob/internal/dotenv"
	"github.com/autobutler-org/fob/internal/redact"
)

// Dotenv returns a .env file at path with d's variables, and with where each of
// its files is below dir. Its error names every variable that some reader would
// take for something else.
func Dotenv(d Delivery, dir, path string) (File, error) {
	variables := slices.Clone(d.Variables)
	for _, f := range d.Files {
		if f.Env != "" {
			variables = append(variables, Variable{f.Env, redact.New([]byte(filepath.Join(dir, filepath.FromSlash(f.Path))))})
		}
	}
	var out bytes.Buffer
	out.WriteString("# Written by fob sync. Change fob.yaml and run it again, because it replaces this file.\n")
	var special, unsafe []string
	for _, v := range variables {
		quoted, ok := dotenv.Quote(string(v.Value.Reveal()))
		switch {
		case ShellSpecial(v.Name):
			special = append(special, v.Name)
		case !ok:
			unsafe = append(unsafe, v.Name)
		default:
			fmt.Fprintf(&out, "%s=%s\n", v.Name, quoted)
		}
	}
	var problems []string
	if len(special) > 0 {
		problems = append(problems, strings.Join(special, ", ")+": this means something to a shell itself, so use another name")
	}
	if len(unsafe) > 0 {
		problems = append(problems, strings.Join(unsafe, ", ")+": bash, Node, python-dotenv and Docker Compose would not all read this value alike in a .env file: use an entry of files for it, or `fob run`")
	}
	if len(problems) > 0 {
		return File{}, fmt.Errorf("%s: %s", Shown(path), strings.Join(problems, "\n"))
	}
	return File{Path: path, Mode: 0o600, Content: redact.New(out.Bytes())}, nil
}
