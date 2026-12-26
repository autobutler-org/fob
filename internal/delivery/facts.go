package delivery

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/autobutler-org/fob/internal/manifest"
)

// Facts says what a manifest asks for, one thing on each line, for a person to
// approve before their login is used with it. Comments, descriptions and the
// policy on secrets are not in it. server is where the login goes.
func Facts(m manifest.Manifest, server string) []string {
	facts := []string{"server    " + server, "project   " + m.Project}
	add := func(format string, args ...any) { facts = append(facts, fmt.Sprintf(format, args...)) }
	if m.DefaultEnv != "" {
		add("default   %s", m.DefaultEnv)
	}
	for _, name := range slices.Sorted(maps.Keys(m.Secrets)) {
		add("secret    %s", name)
	}
	for _, name := range slices.Sorted(maps.Keys(m.Env)) {
		v := m.Env[name]
		if v.Secret.Secret != "" {
			add("variable  %s from %s/%s#%s", name, v.Secret.Project, v.Secret.Secret, v.Secret.Field)
			continue
		}
		if v.Values == nil {
			add("variable  %s = %q", name, v.Value)
		}
		for _, env := range slices.Sorted(maps.Keys(v.Values)) {
			add("variable  %s = %q in %s", name, v.Values[env], env)
		}
	}
	for _, path := range slices.Sorted(maps.Keys(m.Files)) {
		f := m.Files[path]
		source := "the template " + shown(f.Template)
		if ref := f.Reference; ref.Secret != "" {
			source = ref.Project + "/" + ref.Secret
			if ref.Field != "" {
				source += "#" + ref.Field
			}
		}
		line := "file      " + shown(path) + " from " + source
		if f.Env != "" {
			line += ", with its path in " + f.Env
		}
		facts = append(facts, line)
	}
	if m.Dotenv != "" {
		add("file      %s from the variables", shown(m.Dotenv))
	}
	return facts
}

// shown quotes a path that could draw on a terminal or be taken for more than
// one word.
func shown(path string) string {
	if quoted := strconv.Quote(path); quoted != `"`+path+`"` || strings.ContainsAny(path, " ,") {
		return quoted
	}
	return path
}

// Diff returns the lines that are only in old, after "- ", and those that are
// only in current, after "+ ".
func Diff(old, current []string) []string {
	var diff []string
	for _, line := range old {
		if !slices.Contains(current, line) {
			diff = append(diff, "- "+line)
		}
	}
	for _, line := range current {
		if !slices.Contains(old, line) {
			diff = append(diff, "+ "+line)
		}
	}
	return diff
}
