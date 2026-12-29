package scan

import (
	"fmt"
	"io"
	"strings"
)

// Print writes the report for a person.
func Print(w io.Writer, r Report, color bool) {
	paint := func(code, t string) string {
		if !color {
			return t
		}
		return "\x1b[" + code + "m" + t + "\x1b[0m"
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, paint("1", "KALLEMBI SCAN"), " what can the AI agents on this computer do?")
	fmt.Fprintln(w)
	if len(r.Agents) == 0 {
		fmt.Fprintln(w, "No AI agent was found for this user and this folder.")
		fmt.Fprintln(w, "We look for Claude Code, Claude Desktop, Cursor, Codex, VS Code Copilot, Gemini CLI and Windsurf.")
	}
	for i, a := range r.Agents {
		h := "Found:"
		if i > 0 {
			h = "      "
		}
		t := "no connected tools"
		if n := len(a.Tools); n > 0 {
			t = fmt.Sprintf("%d connected tool%s: %s", n, plural(n), list(a.Tools, 8))
		}
		fmt.Fprintf(w, "%s %s (%s)\n", h, a.Name, t)
	}
	fmt.Fprintln(w)
	marks := map[Level]string{Critical: "1;31", High: "31", Medium: "33", Low: "36"}
	count := map[Level]int{}
	helps := false
	show := func(f Finding) {
		fmt.Fprintf(w, "%s  %s\n", paint(marks[f.Level], fmt.Sprintf("%-8s", f.Level)), paint("1", f.Title))
		for i, x := range f.Where {
			if i == 6 && len(f.Where) > 7 {
				fmt.Fprintf(w, "          and %d more\n", len(f.Where)-i)
				break
			}
			fmt.Fprintf(w, "          %s\n", x)
		}
		fmt.Fprintf(w, "          %s %s\n\n", paint("32", "Fix:"), f.Fix)
	}
	covered := 0
	for _, f := range r.Findings {
		if f.Covered {
			covered++
			continue
		}
		count[f.Level]++
		helps = helps || f.helps
		show(f)
	}
	if covered > 0 {
		fmt.Fprintln(w, paint("1;32", "KALLEMBI CHECKS THESE ACTIONS HERE")+" (the setting is still open, but dangerous actions are stopped or ask you)")
		for _, f := range r.Findings {
			if f.Covered {
				fmt.Fprintf(w, "  %-8s  %s\n", f.Level, f.Title)
			}
		}
		fmt.Fprintln(w)
	}
	if len(r.Unread) > 0 {
		fmt.Fprintln(w, "Could not be read:", list(r.Unread, 6))
	}
	for _, n := range r.NotChecked {
		fmt.Fprintln(w, "Not checked:", n)
	}
	if len(r.Agents) > 0 {
		var parts []string
		for l := Critical; l >= Low; l-- {
			if count[l] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", count[l], strings.ToLower(l.String())))
			}
		}
		sum := strings.Join(parts, ", ")
		if sum == "" {
			sum = "nothing open in what we looked at. That is no guarantee"
		}
		fmt.Fprintln(w, paint("1", "Result:"), sum+".")
	}
	fmt.Fprintf(w, "%d files read (settings and instructions for agents). Nothing was changed, started or sent. Values of keys are never shown.\n", r.Files)
	switch {
	case r.Kallembi == "watching":
		fmt.Fprintln(w, "Kallembi is connected here, but it only watches. Switch blocking on in the Console.")
	case r.Kallembi == "" && helps:
		fmt.Fprintln(w, "Kallembi can stop dangerous actions of Claude Code and connected tools: https://kallembi.com")
	}
	fmt.Fprintln(w)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func list(l []string, most int) string {
	if len(l) > most {
		return strings.Join(l[:most], ", ") + fmt.Sprintf(" and %d more", len(l)-most)
	}
	return strings.Join(l, ", ")
}
