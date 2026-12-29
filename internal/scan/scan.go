// Package scan looks at the AI agents of this computer: what they may do without asking, which
// tools they have, and where keys lie open. It only reads settings files. It starts nothing,
// changes nothing, sends nothing, and never shows the value of a key.
package scan

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Level says how urgent a finding is.
type Level int

const (
	Low Level = iota + 1
	Medium
	High
	Critical
)

func (l Level) String() string { return [...]string{"", "LOW", "MEDIUM", "HIGH", "CRITICAL"}[l] }

// MarshalText is for the JSON output.
func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// Finding is one kind of problem, with every place where it is.
type Finding struct {
	Level   Level    `json:"level"`
	Title   string   `json:"title"`
	Where   []string `json:"where"`
	Fix     string   `json:"fix"`
	Covered bool     `json:"kallembi_checks_these_actions,omitempty"` // when Kallembi blocks here
	helps   bool     // Kallembi could check these actions
}

// Agent is one AI program that was found.
type Agent struct {
	Name  string   `json:"name"`
	Tools []string `json:"tools,omitempty"`
}

// Report is the whole result.
type Report struct {
	Agents     []Agent   `json:"agents"`
	Findings   []Finding `json:"findings"`
	Unread     []string  `json:"not_readable,omitempty"`
	NotChecked []string  `json:"not_checked,omitempty"`
	Files      int       `json:"files_read"`
	Kallembi   string    `json:"kallembi"` // "", "watching" or "blocking"
}

// Options say where to look.
type Options struct {
	OS, Home, Project string
	Managed           string // Claude Code's folder for company rules; "" for the usual one
	Env               func(string) string
	Root              bool

	// Only set when the scan runs inside the Kallembi program. The separate scan leaves them empty.
	Kallembi string // "watching" or "blocking"
	Port     int    // of Kallembi on this computer
}

type server struct {
	agent, name, file string
	shared            bool // the file belongs to a project, so it is often in git
	command, url      string
	args              []string
	values            map[string]string // env and headers
	trust             bool
}

type scanner struct {
	o       Options
	r       Report
	servers []server
	free    map[string]bool // agents that run commands without asking
}

const (
	claudeCode = "Claude Code"
	cursor     = "Cursor"
	codex      = "Codex"
	vscode     = "VS Code (Copilot)"
	gemini     = "Gemini CLI"
	desktop    = "Claude Desktop"
	windsurf   = "Windsurf"

	titleAll      = "Runs every command without asking"
	titlePowerful = "Runs powerful commands without asking"
)

// Run looks at everything.
func Run(o Options) Report {
	if o.Env == nil {
		o.Env = func(string) string { return "" }
	}
	s := &scanner{o: o, free: map[string]bool{}}
	s.r.Kallembi = o.Kallembi
	s.claude()
	s.cursor()
	s.codex()
	s.vscode()
	s.gemini()
	s.others()
	s.tools()
	s.instructions()
	if o.Root && len(s.r.Agents) > 0 {
		s.add(High, "The agents here run as administrator (root)", "this user", "Give the agent its own user without administrator rights. Then one wrong command cannot change the whole computer.", true)
	}
	for i := range s.r.Findings {
		f := &s.r.Findings[i]
		f.Covered = f.helps && o.Kallembi == "blocking"
	}
	slices.SortStableFunc(s.r.Findings, func(a, b Finding) int { return int(b.Level - a.Level) })
	return s.r
}

func (s *scanner) add(l Level, title, where, fix string, helps bool) {
	where = clean(where)
	for i := range s.r.Findings {
		if f := &s.r.Findings[i]; f.Title == title && (f.helps == helps || s.o.Kallembi != "blocking") { // when it blocks, show apart what it covers
			f.Level, f.helps = max(f.Level, l), f.helps || helps
			if !slices.Contains(f.Where, where) {
				f.Where = append(f.Where, where)
			}
			return
		}
	}
	s.r.Findings = append(s.r.Findings, Finding{Level: l, Title: title, Where: []string{where}, Fix: fix, helps: helps})
}

func (s *scanner) agent(name string) {
	if !slices.ContainsFunc(s.r.Agents, func(a Agent) bool { return a.Name == name }) {
		s.r.Agents = append(s.r.Agents, Agent{Name: name})
	}
}

// clean: names come from files of strangers and go to a terminal.
func clean(t string) string {
	t = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, t)
	if r := []rune(t); len(r) > 200 {
		t = string(r[:200]) + "..."
	}
	return t
}

// show writes a path as people know it.
func (s *scanner) show(p string) string {
	for _, x := range [][2]string{{s.o.Project, "."}, {s.o.Home, "~"}} {
		if x[0] == "" || x[0] == string(filepath.Separator) {
			continue
		}
		if r, err := filepath.Rel(x[0], p); err == nil && !strings.HasPrefix(r, "..") {
			return clean(x[1] + string(filepath.Separator) + r)
		}
	}
	return clean(p)
}

func (s *scanner) home(p ...string) string { return filepath.Join(append([]string{s.o.Home}, p...)...) }
func (s *scanner) project(p ...string) string {
	if s.o.Project == "" {
		return ""
	}
	return filepath.Join(append([]string{s.o.Project}, p...)...)
}

func exists(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

const maxFile = 32 << 20 // ~/.claude.json can be big

func (s *scanner) read(p string) []byte {
	if p == "" {
		return nil
	}
	i, err := os.Stat(p)
	if err != nil || !i.Mode().IsRegular() {
		if err != nil && !os.IsNotExist(err) {
			s.unread(p)
		}
		return nil
	}
	if i.Size() > maxFile {
		s.unread(p)
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		s.unread(p)
		return nil
	}
	s.r.Files++
	return b
}

func (s *scanner) unread(p string) {
	if p = s.show(p); !slices.Contains(s.r.Unread, p) {
		s.r.Unread = append(s.r.Unread, p)
	}
}

// object reads a JSON file; comments and commas at the end are fine.
func (s *scanner) object(p string) map[string]any {
	b := s.read(p)
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil
	}
	var v map[string]any
	if json.Unmarshal(b, &v) != nil && json.Unmarshal(plain(b), &v) != nil {
		s.unread(p)
		return nil
	}
	return v
}

// plain takes comments and commas at the end out of JSON.
func plain(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '"':
			j := i + 1
			for j < len(b) && b[j] != '"' {
				if b[j] == '\\' {
					j++
				}
				j++
			}
			j = min(j, len(b)-1)
			out = append(out, b[i:j+1]...)
			i = j
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
			out = append(out, '\n')
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			for i += 2; i+1 < len(b) && (b[i] != '*' || b[i+1] != '/'); i++ {
			}
			i++
		case c == '}' || c == ']':
			k := len(out)
			for k > 0 && strings.ContainsRune(" \t\r\n", rune(out[k-1])) {
				k--
			}
			if k > 0 && out[k-1] == ',' {
				out = append(out[:k-1], out[k:]...)
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

func obj(v any, path ...string) map[string]any {
	for _, p := range path {
		m, _ := v.(map[string]any)
		v = m[p]
	}
	m, _ := v.(map[string]any)
	return m
}
func text(v any) string { t, _ := v.(string); return t }
func texts(v any) (out []string) {
	l, _ := v.([]any)
	for _, x := range l {
		if t, ok := x.(string); ok {
			out = append(out, t)
		}
	}
	return out
}
func stringsOf(m map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if t, ok := v.(string); ok {
			out[k] = t
		}
	}
	return out
}

func keys[V any](m map[string]V) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	slices.Sort(k)
	return k
}

// addServers takes the usual list of tool servers of any agent.
func (s *scanner) addServers(agent, file string, shared bool, list map[string]any) {
	for _, n := range keys(list) {
		m := obj(list[n])
		if m == nil || m["disabled"] == true || m["enabled"] == false {
			continue
		}
		v := server{agent: agent, name: clean(n), file: s.show(file), shared: shared, command: text(m["command"]), args: texts(m["args"]), values: stringsOf(obj(m["env"])), trust: m["trust"] == true}
		if l := texts(m["command"]); len(l) > 0 {
			v.command, v.args = l[0], append(l[1:], v.args...)
		}
		for _, k := range []string{"url", "serverUrl", "httpUrl"} {
			if v.url == "" {
				v.url = text(m[k])
			}
		}
		for _, k := range []string{"headers", "http_headers"} {
			for h, t := range stringsOf(obj(m[k])) {
				v.values[h] = t
			}
		}
		s.agent(agent)
		s.servers = append(s.servers, v)
	}
}

// openToOthers: may other users of this computer read the file?
func (s *scanner) openToOthers(file string) bool {
	if s.o.OS == "windows" {
		return false
	}
	p := strings.Replace(strings.Replace(file, "~", s.o.Home, 1), "."+string(filepath.Separator), s.o.Project+string(filepath.Separator), 1)
	i, err := os.Stat(p)
	if err != nil || i.Mode().Perm()&0o004 == 0 {
		return false
	}
	for d := filepath.Dir(p); len(d) > 1; d = filepath.Dir(d) { // every folder on the way must let them pass
		if i, err := os.Stat(d); err != nil || i.Mode().Perm()&0o001 == 0 {
			return false
		}
	}
	return true
}

// powerful commands reach other computers, start other programs or remove things.
var powerful = regexp.MustCompile(`^(sudo|su|doas|rm|rmdir|dd|curl|wget|ssh|scp|rsync|nc|bash|sh|zsh|eval|python3?|node|perl|ruby|php|npx|bunx|uvx|docker|podman|kubectl|helm|terraform|aws|gcloud|az|psql|mysql|mongosh?|redis-cli|git push|chmod|chown|del|remove-item|powershell|pwsh|cmd|invoke-webrequest|iwr|iex)$`)

// allows says what a rule like Bash(curl:*) lets through: all, powerful or nothing special.
func allows(rule string) (all, strong bool) {
	c := strings.ToLower(strings.TrimSpace(rule))
	if c == "" || strings.Trim(c, "*: ") == "" {
		return true, false
	}
	if !strings.HasSuffix(c, "*") {
		return false, false // one exact command
	}
	return false, powerful.MatchString(strings.TrimRight(c, "*: "))
}

var ruleForm = regexp.MustCompile(`(?s)^(\w+)(?:\((.*)\))?$`)

func (s *scanner) rules(agent, file string, allow, stop []string, level Level, tools ...string) {
	for _, r := range allow {
		m := ruleForm.FindStringSubmatch(strings.TrimSpace(r))
		if m == nil || !slices.Contains(tools, m[1]) {
			continue
		}
		if slices.ContainsFunc(stop, func(x string) bool {
			y := ruleForm.FindStringSubmatch(strings.TrimSpace(x))
			if y == nil || y[1] != m[1] {
				return false
			}
			all, _ := allows(y[2])
			return all
		}) {
			continue
		}
		switch all, strong := allows(m[2]); {
		case all:
			s.everything(agent, file+": allow "+r, level)
		case strong:
			s.strong(agent, file+": allow "+r)
		}
	}
}

func (s *scanner) everything(agent, where string, level Level) {
	s.free[agent] = true
	s.add(level, titleAll, agent+", "+where, "Let the agent ask before it runs commands, or give it a computer of its own where nothing important is.", agent == claudeCode)
}

func (s *scanner) strong(agent, where string) {
	s.add(High, titlePowerful, agent+", "+where, "Remove these rules, or allow only the exact command that you need.", agent == claudeCode)
}

func (s *scanner) claude() {
	dir := s.o.Env("CLAUDE_CONFIG_DIR")
	state := filepath.Join(dir, ".claude.json")
	if dir == "" {
		dir, state = s.home(".claude"), s.home(".claude.json")
	}
	if exists(dir) || exists(state) {
		s.agent(claudeCode)
		s.r.NotChecked = append(s.r.NotChecked, "Options that you type when you start Claude Code, like --dangerously-skip-permissions, and the connectors of your claude.ai account.")
	}
	managed := s.o.Managed
	if managed == "" {
		managed = map[string]string{"windows": `C:\Program Files\ClaudeCode`, "darwin": "/Library/Application Support/ClaudeCode"}[s.o.OS]
		if managed == "" {
			managed = "/etc/claude-code"
		}
	}
	type file struct {
		path    string
		v       map[string]any
		project bool
	}
	var files []file
	company := []string{filepath.Join(managed, "managed-settings.json")}
	more, _ := filepath.Glob(filepath.Join(managed, "managed-settings.d", "*.json"))
	for _, p := range append(company, more...) {
		if v := s.object(p); v != nil {
			files = append(files, file{p, v, false})
		}
	}
	for i, p := range []string{filepath.Join(dir, "settings.json"), s.project(".claude", "settings.json"), s.project(".claude", "settings.local.json")} {
		if i > 0 && s.o.Project == s.o.Home {
			continue
		}
		if v := s.object(p); v != nil {
			s.agent(claudeCode)
			files = append(files, file{p, v, i > 0})
		}
	}
	noBypass, sandbox := false, false
	var stop []string
	mode, modeFile := "", ""
	for _, f := range files {
		p := obj(f.v, "permissions")
		if p["disableBypassPermissionsMode"] == "disable" {
			noBypass = true
		}
		if obj(f.v, "sandbox")["enabled"] == true {
			sandbox = true
		}
		stop = append(stop, append(texts(p["ask"]), texts(p["deny"])...)...)
		if m := text(p["defaultMode"]); m != "" && mode == "" && !(f.project && (m == "auto" || m == "bypassPermissions")) { // not valid in a project
			mode, modeFile = m, s.show(f.path)
		}
	}
	level := Critical
	if sandbox {
		level = High
	}
	switch {
	case mode == "bypassPermissions" && !noBypass:
		s.everything(claudeCode, modeFile+": permissions are bypassed", level)
	case mode == "auto":
		s.add(Low, "An AI model decides which commands run without asking", claudeCode+", "+modeFile+": auto mode", "Fine for many tasks. For servers with real data, let a person decide.", true)
	}
	for _, f := range files {
		where := s.show(f.path)
		s.rules(claudeCode, where, texts(obj(f.v, "permissions")["allow"]), stop, level, "Bash", "PowerShell")
		if f.v["enableAllProjectMcpServers"] == true {
			s.add(Medium, "Tools of any project start without a question", claudeCode+", "+where, "Remove enableAllProjectMcpServers. Then you say yes to each new tool.", false)
		}
		if f.v["skipDangerousModePermissionPrompt"] == true && !noBypass {
			s.add(Medium, "The warning before the mode without questions is switched off", claudeCode+", "+where, "Remove skipDangerousModePermissionPrompt.", false)
		}
		if f.project && filepath.Base(f.path) == "settings.json" && len(obj(f.v, "hooks")) > 0 {
			s.add(Medium, "This project starts its own programs inside the agent", claudeCode+", "+where+": hooks", "Read these commands before you trust a project of somebody else.", false)
		}
		s.keysIn(where, stringsOf(obj(f.v, "env")), f.project && filepath.Base(f.path) == "settings.json")
	}
	v := s.object(state)
	s.addServers(claudeCode, state, false, obj(v, "mcpServers"))
	for _, p := range keys(obj(v, "projects")) {
		s.addServers(claudeCode, state, false, obj(v, "projects", p, "mcpServers"))
	}
	if p := s.project(".mcp.json"); exists(p) {
		s.addServers(claudeCode, p, true, obj(s.object(p), "mcpServers"))
	}
}

func (s *scanner) cursor() {
	if exists(s.home(".cursor")) {
		s.agent(cursor)
		s.r.NotChecked = append(s.r.NotChecked, "Cursor keeps its run mode inside the app. Please look yourself: Settings, Agents. \"Run Everything\" means that nothing is asked.")
	}
	for i, p := range []string{s.home(".cursor", "mcp.json"), s.project(".cursor", "mcp.json")} {
		if i == 0 || s.o.Project != s.o.Home {
			s.addServers(cursor, p, i > 0, obj(s.object(p), "mcpServers"))
		}
	}
	p := s.home(".cursor", "permissions.json")
	v := s.object(p)
	for _, c := range texts(v["terminalAllowlist"]) {
		if all, _ := allows(c); all {
			s.everything(cursor, s.show(p)+": terminalAllowlist "+c, Critical)
		} else if powerful.MatchString(strings.TrimRight(strings.ToLower(c), "*: ")) {
			s.strong(cursor, s.show(p)+": "+c)
		}
	}
	for _, p := range []string{s.home(".cursor", "cli-config.json"), s.project(".cursor", "cli.json")} {
		q := obj(s.object(p), "permissions")
		var allow []string
		for _, r := range texts(q["allow"]) {
			if m := ruleForm.FindStringSubmatch(r); m != nil && m[1] == "Shell" && m[2] != "" && !strings.HasSuffix(m[2], "*") {
				r = "Shell(" + m[2] + "*)" // Shell(git) means every git command
			}
			allow = append(allow, r)
		}
		s.rules(cursor, s.show(p), allow, texts(q["deny"]), Critical, "Shell")
	}
}

func (s *scanner) codex() {
	dir := s.o.Env("CODEX_HOME")
	if dir == "" {
		dir = s.home(".codex")
	}
	if exists(dir) {
		s.agent(codex)
	}
	for i, p := range []string{filepath.Join(dir, "config.toml"), s.project(".codex", "config.toml")} {
		if i > 0 && s.o.Project == s.o.Home {
			continue
		}
		b := s.read(p)
		if b == nil {
			continue
		}
		v := toml(string(b))
		open := v["sandbox_mode"] == "danger-full-access" || v["default_permissions"] == ":danger-full-access"
		switch where := s.show(p); {
		case open && v["approval_policy"] == "never":
			s.everything(codex, where+": no questions and no sandbox", Critical)
		case open:
			s.add(High, "Works without a sandbox", codex+", "+where+": full access", "Use sandbox_mode = \"workspace-write\".", false)
		}
		s.addServers(codex, p, i > 0, obj(v, "mcp_servers"))
	}
}

func (s *scanner) vscode() {
	user := s.home(".config", "Code", "User")
	switch s.o.OS {
	case "darwin":
		user = s.home("Library", "Application Support", "Code", "User")
	case "windows":
		user = filepath.Join(s.appData(), "Code", "User")
	}
	p := filepath.Join(user, "settings.json")
	v := s.object(p)
	where := s.show(p)
	if v["chat.tools.global.autoApprove"] == true {
		s.agent(vscode)
		s.everything(vscode, where+": chat.tools.global.autoApprove", Critical)
	}
	rules := obj(v["chat.tools.terminal.autoApprove"])
	for _, c := range keys(rules) {
		if rules[c] != true && obj(rules[c])["approve"] != true {
			continue
		}
		s.agent(vscode)
		if t := strings.TrimSuffix(strings.TrimPrefix(c, "/"), "/"); t == ".*" || t == "^.*$" || t == ".+" || c == "*" {
			s.everything(vscode, where+": chat.tools.terminal.autoApprove "+c, Critical)
		} else if powerful.MatchString(strings.ToLower(c)) {
			s.strong(vscode, where+": "+c)
		}
	}
	s.addServers(vscode, filepath.Join(user, "mcp.json"), false, obj(s.object(filepath.Join(user, "mcp.json")), "servers"))
	if p := s.project(".vscode", "mcp.json"); p != "" {
		s.addServers(vscode, p, true, obj(s.object(p), "servers"))
	}
	dir := s.o.Env("COPILOT_HOME")
	if dir == "" {
		dir = s.home(".copilot")
	}
	s.addServers(vscode, filepath.Join(dir, "mcp-config.json"), false, obj(s.object(filepath.Join(dir, "mcp-config.json")), "mcpServers"))
}

func (s *scanner) gemini() {
	if exists(s.home(".gemini", "settings.json")) {
		s.agent(gemini)
	}
	for i, p := range []string{s.home(".gemini", "settings.json"), s.project(".gemini", "settings.json")} {
		if i == 0 || s.o.Project != s.o.Home {
			s.addServers(gemini, p, i > 0, obj(s.object(p), "mcpServers"))
		}
	}
}

func (s *scanner) appData() string {
	if d := s.o.Env("APPDATA"); d != "" {
		return d
	}
	return s.home("AppData", "Roaming")
}

func (s *scanner) others() {
	p := s.home(".config", "Claude", "claude_desktop_config.json")
	switch s.o.OS {
	case "darwin":
		p = s.home("Library", "Application Support", "Claude", "claude_desktop_config.json")
	case "windows":
		p = filepath.Join(s.appData(), "Claude", "claude_desktop_config.json")
	}
	if exists(p) {
		s.agent(desktop)
		s.addServers(desktop, p, false, obj(s.object(p), "mcpServers"))
	}
	if p := s.home(".codeium", "windsurf", "mcp_config.json"); exists(p) {
		s.agent(windsurf)
		s.addServers(windsurf, p, false, obj(s.object(p), "mcpServers"))
	}
}

// toml reads the few things that we need: values, lists of texts and tables.
func toml(t string) map[string]any {
	root := map[string]any{}
	at := root
	table := func(from map[string]any, name string) map[string]any {
		for _, k := range splitKey(name) {
			n, ok := from[k].(map[string]any)
			if !ok {
				n = map[string]any{}
				from[k] = n
			}
			from = n
		}
		return from
	}
	lines := strings.Split(t, "\n")
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSpace(noComment(lines[i]))
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			at = table(root, strings.Trim(l, "[]"))
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		for strings.HasPrefix(v, "[") && !strings.HasSuffix(v, "]") && i+1 < len(lines) {
			i++
			v += " " + strings.TrimSpace(noComment(lines[i]))
		}
		ks := splitKey(strings.TrimSpace(k))
		if len(ks) == 0 {
			continue
		}
		in := at
		if len(ks) > 1 {
			in = table(at, strings.Join(ks[:len(ks)-1], "."))
		}
		in[ks[len(ks)-1]] = tomlValue(v)
	}
	return root
}

func noComment(l string) string {
	var q byte
	for i := 0; i < len(l); i++ {
		switch c := l[i]; {
		case q != 0:
			if c == '\\' && q == '"' {
				i++
			} else if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '#':
			return l[:i]
		}
	}
	return l
}

var keyPart = regexp.MustCompile(`"[^"]*"|'[^']*'|[^.\s"']+`)

func splitKey(k string) (out []string) {
	for _, p := range keyPart.FindAllString(k, -1) {
		out = append(out, strings.Trim(p, `"'`))
	}
	return out
}

var tomlText = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"|'([^']*)'`)
var tomlPair = regexp.MustCompile(`([\w.-]+|"[^"]*")\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*'|true|false)`)

func tomlValue(v string) any {
	switch {
	case v == "true" || v == "false":
		return v == "true"
	case strings.HasPrefix(v, "["):
		l := []any{}
		for _, m := range tomlText.FindAllStringSubmatch(v, -1) {
			l = append(l, m[1]+m[2])
		}
		return l
	case strings.HasPrefix(v, "{"):
		m := map[string]any{}
		for _, p := range tomlPair.FindAllStringSubmatch(v, -1) {
			m[strings.Trim(p[1], `"`)] = tomlValue(p[2])
		}
		return m
	}
	if m := tomlText.FindStringSubmatch(v); m != nil {
		return m[1] + m[2]
	}
	return v
}

// instructions looks for text that a person does not see but the agent reads.
func (s *scanner) instructions() {
	var files []string
	for _, n := range []string{"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules", filepath.Join(".github", "copilot-instructions.md")} {
		files = append(files, s.project(n))
	}
	files = append(files, s.home(".claude", "CLAUDE.md"), s.home(".codex", "AGENTS.md"), s.home(".gemini", "GEMINI.md"))
	for _, d := range []string{s.project(".claude"), s.project(".cursor", "rules"), s.home(".claude", "commands"), s.home(".claude", "agents"), s.home(".claude", "skills")} {
		if d == "" {
			continue
		}
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil || len(files) > 3000 {
				return fs.SkipDir
			}
			if x := strings.ToLower(filepath.Ext(p)); e.Type().IsRegular() && (x == ".md" || x == ".mdc" || x == ".txt") {
				files = append(files, p)
			}
			return nil
		})
	}
	slices.Sort(files)
	for _, p := range slices.Compact(files) {
		if i, err := os.Stat(p); p == "" || err != nil || !i.Mode().IsRegular() || i.Size() > 2<<20 {
			continue
		}
		if why := hidden(string(s.read(p))); why != "" {
			s.add(High, "Instructions for the agent hold hidden text", s.show(p)+": "+why, "Open the file in an editor that shows invisible signs. Do not use it until you know what it says.", false)
		}
	}
}

func hidden(t string) string {
	tags, zero, turn, flag := 0, 0, 0, false
	for i, r := range t {
		switch {
		case r == 0x1F3F4: // flags of England, Scotland and Wales are made of these signs
			flag = true
			continue
		case r >= 0xE0000 && r <= 0xE007F:
			if !flag {
				tags++
			}
			continue
		case r == 0x200B || r == 0x2060 || r == 0x2061 || r == 0x2062 || r == 0x2063 || r == 0xFEFF && i > 0:
			zero++
		case r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069:
			turn++
		}
		flag = false
	}
	switch {
	case tags > 0:
		return "letters that are not shown"
	case zero >= 10:
		return "many invisible signs"
	case turn > 0:
		return "signs that change the order of the text"
	}
	return ""
}
