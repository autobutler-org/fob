// Package dotenv reads and writes .env files. There is no one format: bash,
// Node, python-dotenv and Docker Compose each read some lines in their own way,
// without an error. This package uses only what all of them read alike, and
// refuses the rest by name. It opens no file, and its errors never hold a value.
package dotenv

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/autobutler-org/fob/internal/redact"
)

// braces is what python-dotenv fills in even between single quotes.
var braces = regexp.MustCompile(`\$\{[^}]*\}`)

// inSingle reports whether every reader takes text between single quotes as it
// is. python-dotenv turns \\ into \, and to some a \ before the closing quote
// escapes it. Node drops carriage returns, and nothing can hold a NUL.
func inSingle(text string) bool {
	return !strings.ContainsAny(text, "'\r\x00") && !strings.Contains(text, `\\`) && !strings.HasSuffix(text, `\`) && !braces.MatchString(text)
}

// inDouble is inSingle for double quotes.
func inDouble(text string) bool { return !strings.ContainsAny(text, "\"\\$`\r\x00") }

// Quote returns value as every reader takes it back, and false if there is no
// such form.
func Quote(value string) (string, bool) {
	switch {
	case !utf8.ValidString(value):
		return "", false
	case inSingle(value):
		return "'" + value + "'", true
	case inDouble(value):
		return `"` + value + `"`, true
	}
	return "", false
}

// Variable is one that a file sets.
type Variable struct {
	Name  string
	Value redact.Value
	Line  int
	// Ambiguous is set if readers disagree about the value. Value is empty then.
	Ambiguous bool
}

var assignment = regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*`)

// afterValue is what may follow a closing quote.
var afterValue = regexp.MustCompile(`^[ \t]*(?:#[^\n]*)?(?:\n|$)`)

// Parse returns the variables that a file sets, in order. The last one of a
// name is the one that counts, and the only one returned. The error has the
// line of each mistake, and nothing of what is on it.
func Parse(raw []byte) ([]Variable, error) {
	raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
	if !utf8.Valid(raw) {
		return nil, errors.New("this is not UTF-8 text: check that it is a .env file")
	}
	rest := strings.ReplaceAll(string(raw), "\r\n", "\n")
	var found []Variable
	var problems []string
	for line := 1; rest != ""; {
		text, next, _ := strings.Cut(rest, "\n")
		used := len(rest) - len(next)
		start := assignment.FindStringSubmatchIndex(text)
		switch trimmed := strings.TrimSpace(text); {
		case trimmed == "" || trimmed[0] == '#':
		case start == nil:
			problems = append(problems, fmt.Sprintf("line %d: this is not NAME=VALUE: fix it or take it out", line))
		default:
			v := Variable{Name: text[start[2]:start[3]], Line: line}
			value, length, ok := read(rest[start[1]:])
			if ok {
				used = start[1] + length
				v.Value = redact.New([]byte(value))
			}
			v.Ambiguous = !ok
			for i := range found {
				if found[i].Name == v.Name {
					found = append(found[:i], found[i+1:]...)
					break
				}
			}
			found = append(found, v)
		}
		line += strings.Count(rest[:used], "\n")
		rest = rest[used:]
	}
	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "\n"))
	}
	return found, nil
}

// read takes the value that text starts with, to the end of its last line. ok
// is false if readers disagree about it.
func read(text string) (value string, length int, ok bool) {
	if text != "" && (text[0] == '\'' || text[0] == '"') {
		return readQuoted(text)
	}
	value, _, more := strings.Cut(text, "\n")
	length = len(value)
	if more {
		length++
	}
	// After a space, # starts a comment. Without a value before it, or without
	// the space, readers disagree.
	if i := strings.IndexByte(value, '#'); i > 0 && (value[i-1] == ' ' || value[i-1] == '\t') {
		value = value[:i]
	}
	value = strings.Trim(value, " \t")
	if strings.ContainsAny(value, "#'\"`\\$\r\x00") || strings.HasPrefix(value, "~") || strings.TrimSpace(value) != value {
		return "", 0, false
	}
	return value, length, true
}

func readQuoted(text string) (value string, length int, ok bool) {
	quote := text[0]
	end := 1
	for ; end < len(text) && text[end] != quote; end++ {
		if quote == '"' && text[end] == '\\' {
			end++
		}
	}
	if end >= len(text) {
		return "", 0, false // it never ends
	}
	value = text[1:end]
	after := afterValue.FindString(text[end+1:])
	if after == "" && end+1 < len(text) {
		return "", 0, false
	}
	length = end + 1 + len(after)
	if quote == '\'' {
		return value, length, inSingle(value)
	}
	// Libraries turn \n into a line break, which is how keys are often written.
	// bash alone does not.
	lines := strings.Split(value, `\n`)
	for _, line := range lines {
		if !inDouble(line) {
			return "", 0, false
		}
	}
	return strings.Join(lines, "\n"), length, true
}
