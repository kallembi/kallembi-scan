package scan

import (
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	knownKey  = regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{20,}|sk_(live|test)_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{18,}|xox[abposr]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{30,}|figd_[A-Za-z0-9_-]{20,}|ntn_[A-Za-z0-9]{20,}|secret_[A-Za-z0-9]{30,}|lin_api_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`)
	inAddress = regexp.MustCompile(`://[^:/@\s]*:([^@/\s]+)@`)
	bearer    = regexp.MustCompile(`(?i)\b(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{16,})`)
	keyName   = regexp.MustCompile(`(?i)(api[_-]?key|token|secret|passw|private[_-]?key|access[_-]?key|authorization|credential|\bpat\b|_pat$)`)
	notReal   = regexp.MustCompile(`(?i)(your[_-]|xxxx|changeme|example|placeholder|<[^>]*>|\.\.\.|\*\*\*)`)
	reference = regexp.MustCompile(`^\s*(?:(?i:bearer|basic|token)\s+)?(?:\$\{[^}]*\}|\$\w+|%\w+%|\{\{?[^}]*\}\}?|op://\S*)\s*$`)
)

// secret says whether v is a real key. name is what it is called.
func secret(name, v string) bool {
	if len(v) < 8 || reference.MatchString(v) || notReal.MatchString(v) {
		return false
	}
	if knownKey.MatchString(v) {
		return true
	}
	if m := inAddress.FindStringSubmatch(v); m != nil {
		return !strings.HasPrefix(m[1], "$")
	}
	if bearer.MatchString(v) {
		return true
	}
	if !keyName.MatchString(name) || len(v) < 12 || strings.ContainsAny(v, " \t") || strings.Contains(v, "://") || strings.Contains(v, "$") {
		return false
	}
	return !strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "./") && !strings.HasPrefix(v, "~") && !(len(v) > 2 && v[1] == ':')
}

func (s *scanner) keysIn(where string, values map[string]string, shared bool) {
	for _, k := range keys(values) {
		if secret(k, values[k]) {
			s.openKey(where, clean(k), shared)
		}
	}
}

// ours: this tool goes through Kallembi on this computer. The key for that opens nothing from
// outside, and the real key of the tool is not in the agent's file.
func (s *scanner) ours(v server) bool {
	u, err := url.Parse(v.url)
	return err == nil && s.o.Port > 0 && u.Scheme == "http" && u.Host == "127.0.0.1:"+strconv.Itoa(s.o.Port) && strings.HasPrefix(u.Path, "/mcp/")
}

func (s *scanner) openKey(file, name string, shared bool) {
	l, note := Medium, ""
	switch {
	case shared:
		l, note = High, " (a project file, often in git)"
	case s.openToOthers(file):
		l, note = High, " (other users of this computer can read it)"
	}
	s.add(l, "Keys or passwords in plain text", file+": "+name+note, "Take the key out of the file and point to a variable, for example ${NAME}. If the file was shared or is in git, make a new key.", false)
}

// What a tool server is for, judged by its name and package.
var (
	fromOutside = regexp.MustCompile(`(?i)(^|[^a-z])(gmail|e?mail|imap|outlook|slack|discord|teams|telegram|whatsapp|fetch|browser|playwright|puppeteer|chrome|brave|tavily|exa|firecrawl|scrap\w*|crawl\w*|search|web|github|gitlab|jira|linear|notion|zendesk|intercom|hubspot|salesforce|crm|drive|rss|reddit|twitter|youtube|sentry)([^a-z]|$)`)
	canChange   = regexp.MustCompile(`(?i)(^|[^a-z])(postgres\w*|mysql|mariadb|mongo\w*|redis|sqlite|supabase|neon|database|db|sql|bigquery|snowflake|filesystem|desktop-commander|shell|terminal|ssh|docker|kubernetes|k8s|kubectl|terraform|aws|gcp|gcloud|azure|cloudflare|vercel|stripe|paypal|quickbooks|shopify|gmail|e?mail|slack|github|gitlab|salesforce|hubspot|crm|zapier|make|n8n|home-assistant)([^a-z]|$)`)
	loads       = regexp.MustCompile(`(?i)(curl|wget|iwr|invoke-webrequest)\b[^|;]*\|\s*(sudo\s+)?(ba|z)?sh\b|\biex\b`)
	starters    = regexp.MustCompile(`^(npx|bunx|bun|pnpm|yarn|npm|uvx|uv|pipx|docker|podman|node|deno|python[\d.]*|bash|sh|zsh|cmd|powershell|pwsh)(\.exe|\.cmd)?$`)
	version     = regexp.MustCompile(`^(?:@[^/@]+/)?[^@]+@v?\d+\.\d+`)
)

func (s *scanner) tools() {
	type kind struct{ outside, change []string }
	kinds := map[string]*kind{}
	var order []string
	for _, v := range s.servers {
		where := v.agent + ", " + v.file + ": " + v.name
		for i := range s.r.Agents {
			if a := &s.r.Agents[i]; a.Name == v.agent && !slices.Contains(a.Tools, v.name) {
				a.Tools = append(a.Tools, v.name)
			}
		}
		for _, k := range keys(v.values) {
			if secret(k, v.values[k]) && !s.ours(v) {
				s.openKey(v.file, clean(v.name+", "+k), v.shared)
			}
		}
		for i, a := range v.args {
			name, value, ok := strings.Cut(a, "=")
			if !ok {
				name, value = v.name+" (argument)", a
				if i > 0 && strings.HasPrefix(v.args[i-1], "-") {
					name = v.args[i-1]
				}
			}
			if secret(name, value) || ok && secret("", a) {
				if n := strings.TrimLeft(name, "-"); knownKey.MatchString(n) || inAddress.MatchString(n) {
					name = v.name + " (argument)" // the name itself holds the key
				}
				s.openKey(v.file, clean(name), v.shared)
			}
		}
		if v.url != "" {
			if u, err := url.Parse(v.url); err == nil {
				for k, x := range u.Query() {
					if secret(k, strings.Join(x, "")) {
						s.openKey(v.file, clean("address of "+v.name), v.shared)
					}
				}
				if _, set := u.User.Password(); set {
					s.openKey(v.file, clean("address of "+v.name), v.shared)
				}
				h := u.Hostname()
				ip, _ := netip.ParseAddr(h)
				if u.Scheme == "http" && h != "localhost" && !strings.HasSuffix(h, ".localhost") && !ip.Unmap().IsLoopback() {
					s.add(High, "Tool connected without encryption", where+" (http://)", "Use an https:// address. Others in the network can read and change what goes through.", false)
				}
			}
		}
		if loads.MatchString(v.command + " " + strings.Join(v.args, " ")) {
			s.add(High, "Loads a program from the internet at every start and runs it", where, "Install a fixed version of the tool.", false)
		}
		if p := unpinned(v.command, v.args); p != "" {
			s.add(Medium, "Tools without a fixed version", where+" ("+clean(p)+")", "Write the version, for example package@1.2.3. Without it, a stolen or changed package starts by itself next time.", false)
		}
		if strings.Contains(strings.ToLower(v.name+" "+strings.Join(v.args, " ")), "filesystem") {
			for _, a := range v.args {
				if c := filepath.Clean(a); a == "/" || a == "~" || a == "$HOME" || a == "${HOME}" || c == filepath.Clean(s.o.Home) && filepath.IsAbs(c) || regexp.MustCompile(`(?i)^[a-z]:[\\/]?$`).MatchString(a) {
					s.add(High, "A tool may use the whole disk or your whole home folder", where, "Give it only the project folder.", false)
				}
			}
		}
		if v.trust {
			s.add(High, "All actions of a tool run without asking", where+": trust", "Remove \"trust\": true.", false)
		}
		k := kinds[v.agent]
		if k == nil {
			k = &kind{}
			if v.agent != desktop {
				k.outside = []string{"web pages"}
			}
			kinds[v.agent] = k
			order = append(order, v.agent)
		}
		is := v.name
		if b := strings.ToLower(filepath.Base(v.command)); !starters.MatchString(b) {
			is += " " + b
		}
		for _, a := range v.args {
			if !strings.HasPrefix(a, "-") && !secret("", a) {
				is += " " + a
			}
		}
		if fromOutside.MatchString(is) {
			k.outside = append(k.outside, v.name)
		}
		if canChange.MatchString(is) {
			k.change = append(k.change, v.name)
		}
	}
	for _, a := range order {
		k := kinds[a]
		if len(k.outside) == 0 || len(k.change) == 0 {
			continue
		}
		l := Medium
		if s.free[a] {
			l = High
		}
		slices.Sort(k.outside)
		slices.Sort(k.change)
		s.add(l, "Reads content of strangers AND can change important systems", a+": reads "+strings.Join(slices.Compact(k.outside), ", ")+"; can change "+strings.Join(slices.Compact(k.change), ", "),
			"A hidden instruction in a page or message can misuse this. Let a person approve payments, deletions, changes and sending.", true)
	}
}

// unpinned gives the package that is loaded in whatever version is the newest.
func unpinned(command string, args []string) string {
	c := strings.TrimSuffix(strings.ToLower(filepath.Base(strings.ReplaceAll(command, `\`, "/"))), ".exe")
	c = strings.TrimSuffix(c, ".cmd")
	if c == "cmd" && len(args) > 1 && strings.EqualFold(args[0], "/c") {
		return unpinned(args[1], args[2:])
	}
	switch c {
	case "npx", "bunx", "uvx":
	case "pnpm", "yarn", "bun", "npm", "pipx", "uv":
		i := slices.IndexFunc(args, func(a string) bool { return a == "dlx" || a == "x" || a == "exec" || a == "run" || a == "tool" })
		if i < 0 || (c == "uv" || c == "npm" || c == "bun" || c == "yarn") && args[i] == "run" {
			return "" // a script of the project
		}
		args = args[i+1:]
		if c == "uv" && len(args) > 0 && args[0] == "run" {
			args = args[1:]
		}
	case "docker", "podman":
		return image(args)
	default:
		return ""
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--from" || a == "--package" || a == "-p" || a == "--spec":
			if i+1 < len(args) {
				return loose(args[i+1])
			}
		case strings.HasPrefix(a, "--package=") || strings.HasPrefix(a, "--from="):
			return loose(a[strings.IndexByte(a, '=')+1:])
		case a == "--python" || a == "--with" || a == "--index-url" || a == "--registry":
			i++
		case !strings.HasPrefix(a, "-"):
			return loose(a)
		}
	}
	return ""
}

func loose(p string) string {
	if version.MatchString(p) || strings.Contains(p, "==") || strings.HasPrefix(p, ".") || strings.HasPrefix(p, "/") || regexp.MustCompile(`[@#][0-9a-f]{40}$`).MatchString(p) {
		return ""
	}
	return p
}

// image finds the picture in "docker run ... image ...": options with a value of their own are skipped.
func image(args []string) string {
	i := slices.Index(args, "run")
	if i < 0 {
		return ""
	}
	alone := regexp.MustCompile(`^(-[itdP]+|--rm|--init|--interactive|--tty|--detach|--privileged|--read-only|--publish-all)$`)
	for i++; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			tag := a[strings.LastIndexByte(a, '/')+1:]
			if strings.Contains(a, "@sha256:") || strings.Contains(tag, ":") && !strings.HasSuffix(tag, ":latest") {
				return ""
			}
			return a
		}
		if !alone.MatchString(a) && !strings.Contains(a, "=") {
			i++
		}
	}
	return ""
}
