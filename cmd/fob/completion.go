package main

import (
	"context"
	"flag"
	"fmt"
	"maps"
	"slices"
	"strings"
)

func completionCommand() command {
	const name = "completion"
	return command{
		name: name, args: "<shell>", summary: "Print a completion script for bash or zsh.",
		about: `Print a script that completes fob's commands and flags. Add the line for your
shell to its startup file, after 'compinit' for zsh:

  eval "$(fob completion bash)"     # ~/.bashrc
  eval "$(fob completion zsh)"      # ~/.zshrc`,
		setup: func(*flag.FlagSet) runner {
			return func(_ context.Context, args []string, s streams) int {
				script, ok := map[string]string{"bash": bashCompletion, "zsh": zshCompletion}[args[0]]
				if !ok {
					return usageError(s, name, fmt.Sprintf("there is no completion for %q: use bash or zsh", args[0]))
				}
				fmt.Fprintf(s.out, script, completionCases(commands()))
				return 0
			}
		},
	}
}

// Both set next to the words that can follow the ones typed. bash 3, which
// macOS has, runs its script too.
const (
	bashCompletion = `_fob() {
  local next='' typed="${COMP_WORDS[*]:1:COMP_CWORD-1}"
%s  COMPREPLY=($(compgen -W "$next" -- "${COMP_WORDS[COMP_CWORD]}"))
}
complete -o default -F _fob fob
`
	zshCompletion = `_fob() {
  local next='' typed="${(j: :)words[2,CURRENT-1]}"
%s  compadd -- ${=next} || _default
}
compdef _fob fob
`
)

// completionCases is a shell's case statement over the words typed so far.
func completionCases(table []command) string {
	next := map[string][]string{"": {"help"}, "completion": {"bash", "zsh"}}
	var names []string
	for _, c := range table {
		words := strings.Fields(c.name)
		for i, word := range words {
			group := strings.Join(words[:i], " ")
			if !slices.Contains(next[group], word) {
				next[group] = append(next[group], word)
			}
		}
		fs, _ := c.flags()
		fs.VisitAll(func(f *flag.Flag) { next[c.name] = append(next[c.name], "--"+f.Name) })
		next[c.name] = append(next[c.name], "--help")
		names = append(names, c.name)
	}
	var b strings.Builder
	b.WriteString("  case \"$typed\" in\n")
	for _, c := range table {
		if c.passthrough { // after --, the words are another program's
			fmt.Fprintf(&b, "    '%[1]s --' | '%[1]s -- '* | '%[1]s '*' --' | '%[1]s '*' -- '*) ;;\n", c.name)
		}
	}
	for _, typed := range slices.Sorted(maps.Keys(next)) {
		pattern := "'" + typed + "'"
		if slices.Contains(names, typed) {
			pattern += " | '" + typed + " '*"
		}
		fmt.Fprintf(&b, "    %s) next='%s' ;;\n", pattern, strings.Join(next[typed], " "))
	}
	b.WriteString("  esac\n")
	return b.String()
}
