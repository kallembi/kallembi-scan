// Kallembi Scan shows what the AI agents on this computer can do without asking.
// It reads settings files. It has no network code and starts no other program.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"

	"github.com/kallembi/kallembi-scan/internal/scan"
)

var version = "dev" // set when a release is built

const usage = `kallembi-scan [--json] [--strict]
  --json     the result for other programs
  --strict   end with an error (1) when something high or critical is open
  --version  the version of this program`

func main() {
	asJSON, strict := false, false
	for _, a := range os.Args[1:] {
		switch a {
		case "--json":
			asJSON = true
		case "--strict":
			strict = true
		case "--version":
			fmt.Println(version)
			return
		case "--help", "-h":
			fmt.Println(usage)
			return
		default:
			fmt.Fprintln(os.Stderr, usage)
			os.Exit(2)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(2)
	}
	here, _ := os.Getwd()
	r := scan.Run(scan.Options{OS: runtime.GOOS, Home: home, Project: here, Env: os.Getenv, Root: os.Geteuid() == 0})
	if asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(r); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(2)
		}
	} else {
		if u := os.Getenv("SUDO_USER"); u != "" && u != "root" {
			fmt.Println("NOTE: with sudo, this looks at the user root. For your own agents run it without sudo.")
		}
		i, err := os.Stdout.Stat()
		color := err == nil && i.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == "" && runtime.GOOS != "windows"
		scan.Print(os.Stdout, r, color)
	}
	if strict {
		for _, f := range r.Findings {
			if f.Level >= scan.High {
				os.Exit(1)
			}
		}
	}
}
