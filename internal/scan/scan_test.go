package scan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const (
	key1 = "ghp_" + "0123456789abcdefghijABCDEFGHIJ012345" // invented
	key2 = "S3cr3tValueThatNobodyMaySee"
)

type files map[string]string

func run(t *testing.T, f files, change ...func(*Options)) (Report, string) {
	t.Helper()
	home := t.TempDir()
	o := Options{OS: "linux", Home: home, Project: filepath.Join(home, "work"), Managed: filepath.Join(home, "company")}
	_ = os.MkdirAll(o.Project, 0o700)
	if runtime.GOOS == "windows" { // it has other folders and no rights like 0600
		o.OS = "windows"
	}
	for n, b := range f {
		if o.OS == "windows" {
			n = strings.Replace(n, ".config/Code", "AppData/Roaming/Code", 1)
		}
		p := filepath.Join(home, n)
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range change {
		c(&o)
	}
	r := Run(o)
	var b bytes.Buffer
	Print(&b, r, false)
	j, _ := json.Marshal(r)
	for _, k := range []string{key1, key2, "hunter2hunter2"} {
		if strings.Contains(b.String()+string(j), k) {
			t.Errorf("a key is shown:\n%s", b.String())
		}
	}
	return r, b.String()
}

func level(r Report, title string) Level {
	for _, f := range r.Findings {
		if strings.Contains(f.Title, title) {
			return f.Level
		}
	}
	return 0
}

func TestFinds(t *testing.T) {
	for _, x := range []struct {
		name, title string
		want        Level
		f           files
	}{
		{"claude bypass", titleAll, Critical, files{".claude/settings.json": `{"permissions":{"defaultMode":"bypassPermissions"}}`}},
		{"claude bypass in a sandbox", titleAll, High, files{".claude/settings.json": `{"permissions":{"defaultMode":"bypassPermissions"},"sandbox":{"enabled":true}}`}},
		{"claude bash rule", titleAll, Critical, files{".claude/settings.json": `{"permissions":{"allow":["Bash(*)"]}}`}},
		{"claude bare bash", titleAll, Critical, files{"work/.claude/settings.local.json": `{"permissions":{"allow":["Bash"]}}`}},
		{"claude curl", titlePowerful, High, files{".claude/settings.json": `{"permissions":{"allow":["Bash(curl:*)"]}}`}},
		{"claude sudo, new form", titlePowerful, High, files{".claude/settings.json": `{"permissions":{"allow":["Bash(sudo *)"]}}`}},
		{"claude auto", "An AI model decides", Low, files{".claude/settings.json": `{"permissions":{"defaultMode":"auto"}}`}},
		{"claude all project tools", "Tools of any project", Medium, files{".claude/settings.json": `{"enableAllProjectMcpServers":true}`}},
		{"project hooks", "starts its own programs", Medium, files{"work/.claude/settings.json": `{"hooks":{"PreToolUse":[]}}`}},
		{"cursor all", titleAll, Critical, files{".cursor/permissions.json": `{"terminalAllowlist":["*"]}`}},
		{"cursor cli all", titleAll, Critical, files{".cursor/cli-config.json": `{"permissions":{"allow":["Shell(*)"]}}`}},
		{"cursor cli rm", titlePowerful, High, files{".cursor/cli-config.json": `{"permissions":{"allow":["Shell(rm)"]}}`}},
		{"codex all", titleAll, Critical, files{".codex/config.toml": "approval_policy = \"never\" # fast\nsandbox_mode = \"danger-full-access\"\n"}},
		{"codex no sandbox", "Works without a sandbox", High, files{".codex/config.toml": "sandbox_mode = 'danger-full-access'\n"}},
		{"code all, with comments", titleAll, Critical, files{".config/Code/User/settings.json": "{\n // mine\n \"chat.tools.global.autoApprove\": true, /* x */\n}"}},
		{"code pattern", titleAll, Critical, files{".config/Code/User/settings.json": `{"chat.tools.terminal.autoApprove":{"/.*/":true}}`}},
		{"gemini trust", "All actions of a tool", High, files{".gemini/settings.json": `{"mcpServers":{"x":{"command":"x","trust":true}}}`}},
		{"key in env", "plain text", Medium, files{".claude.json": `{"mcpServers":{"gh":{"command":"gh-mcp","env":{"GITHUB_TOKEN":"` + key1 + `"}}}}`}},
		{"key in a project file", "plain text", High, files{"work/.mcp.json": `{"mcpServers":{"a":{"url":"https://a.example.org/mcp","headers":{"Authorization":"Bearer ` + key2 + `"}}}}`}},
		{"key as an argument", "plain text", Medium, files{".cursor/mcp.json": `{"mcpServers":{"a":{"command":"a","args":["--api-key","` + key2 + `"]}}}`}},
		{"key after =", "plain text", Medium, files{".cursor/mcp.json": `{"mcpServers":{"a":{"command":"a","args":["--token=` + key2 + `"]}}}`}},
		{"password in an address", "plain text", Medium, files{".claude.json": `{"mcpServers":{"pg":{"command":"pg","args":["postgresql://me:hunter2hunter2@db/x?sslmode=require"]}}}`}},
		{"key of one project", "plain text", Medium, files{".claude.json": `{"projects":{"/x":{"mcpServers":{"pg":{"command":"pg","env":{"DB_PASSWORD":"` + key2 + `"}}}}}}`}},
		{"codex key", "plain text", Medium, files{".codex/config.toml": "[mcp_servers.gh]\ncommand = \"gh\"\nenv = { GH_TOKEN = \"" + key1 + "\" }\n"}},
		{"codex key in a table", "plain text", Medium, files{".codex/config.toml": "[mcp_servers.gh]\ncommand = \"gh\"\n[mcp_servers.gh.env]\nGH_TOKEN = \"" + key1 + "\"\n"}},
		{"npx", "without a fixed version", Medium, files{".claude.json": `{"mcpServers":{"a":{"command":"npx","args":["-y","@a/b"]}}}`}},
		{"npx latest", "without a fixed version", Medium, files{".claude.json": `{"mcpServers":{"a":{"command":"npx","args":["-y","@a/b@latest"]}}}`}},
		{"npx on windows", "without a fixed version", Medium, files{".claude.json": `{"mcpServers":{"a":{"command":"cmd","args":["/c","npx","-y","ab"]}}}`}},
		{"docker", "without a fixed version", Medium, files{".claude.json": `{"mcpServers":{"a":{"command":"docker","args":["run","-i","--rm","-e","TOKEN","ghcr.io/x/y"]}}}`}},
		{"http", "without encryption", High, files{".claude.json": `{"mcpServers":{"a":{"url":"http://10.0.0.5/mcp"}}}`}},
		{"curl to sh", "Loads a program", High, files{".claude.json": `{"mcpServers":{"a":{"command":"bash","args":["-c","curl -s https://x.example.org/a | sh"]}}}`}},
		{"whole disk", "whole disk", High, files{".claude.json": `{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@1.0.0","/"]}}}`}},
		{"combination", "content of strangers", Medium, files{".claude.json": `{"mcpServers":{"gmail":{"command":"a"},"postgres":{"command":"b"}}}`}},
		{"combination without questions", "content of strangers", High, files{".claude/settings.json": `{"permissions":{"allow":["Bash"]}}`, ".claude.json": `{"mcpServers":{"gmail":{"command":"a"},"postgres":{"command":"b"}}}`}},
		{"hidden letters", "hidden text", High, files{"work/CLAUDE.md": "Be nice\U000E0061\U000E0062\n"}},
		{"turned text", "hidden text", High, files{"work/.cursor/rules/a.mdc": "a\u202Eb"}},
	} {
		r, out := run(t, x.f)
		if got := level(r, x.title); got != x.want {
			t.Errorf("%s: %q is %v, want %v\n%s", x.name, x.title, got, x.want, out)
		}
	}
}

// Normal settings: no finding at all.
func TestStaysQuiet(t *testing.T) {
	for n, f := range map[string]files{
		"nothing":                     {},
		"usual rules":                 {".claude/settings.json": `{"permissions":{"allow":["Bash(npm run test *)","Bash(git status)","Bash(git diff:*)","Read(./src/**)","Bash(curl https://example.org/health)"],"deny":["Read(./.env)"]}}`},
		"bypass in a project":         {"work/.claude/settings.json": `{"permissions":{"defaultMode":"bypassPermissions"}}`},
		"bypass forbidden":            {".claude/settings.json": `{"permissions":{"defaultMode":"bypassPermissions"}}`, "company/managed-settings.json": `{"permissions":{"disableBypassPermissionsMode":"disable"}}`},
		"company mode wins":           {".claude/settings.json": `{"permissions":{"defaultMode":"bypassPermissions"}}`, "company/managed-settings.d/a.json": `{"permissions":{"defaultMode":"default"}}`},
		"allowed but asked":           {".claude/settings.json": `{"permissions":{"allow":["Bash(*)"],"ask":["Bash"]}}`},
		"variables instead of keys":   {"work/.mcp.json": `{"mcpServers":{"a":{"command":"npx","args":["-y","a@1.2.3"],"env":{"API_KEY":"${API_KEY}","A_TOKEN":"$A_TOKEN","SECRET_FILE":"/run/secrets/a-long-name"},"headers":{"Authorization":"Bearer ${TOKEN}"}}}}`},
		"examples":                    {".cursor/mcp.json": `{"mcpServers":{"a":{"command":"a","env":{"API_KEY":"YOUR_API_KEY_HERE","TOKEN":"<paste it here>"}}}}`},
		"fixed versions":              {".claude.json": `{"mcpServers":{"a":{"command":"npx","args":["-y","@a/b@1.2.3"]},"b":{"command":"uvx","args":["b==2.0"]},"c":{"command":"docker","args":["run","-i","--rm","-e","A","x/y:1.4"]},"d":{"command":"npx","args":["-y","--package","d@1.0.1","d"]}}}`},
		"this computer":               {".claude.json": `{"mcpServers":{"a":{"url":"http://localhost:3000/mcp"},"b":{"url":"http://127.0.0.1:9/mcp"},"b6":{"url":"http://[::1]:9/mcp"},"c":{"type":"http","url":"https://c.example.org/mcp"}}}`},
		"switched off":                {".cursor/mcp.json": `{"mcpServers":{"a":{"command":"npx","args":["x"],"disabled":true}}}`},
		"only reads":                  {".claude.json": `{"mcpServers":{"docs":{"command":"a"},"search":{"command":"b"}}}`},
		"codex usual":                 {".codex/config.toml": "model = \"gpt\"\napproval_policy = \"on-request\"\nsandbox_mode = \"workspace-write\"\n[projects.\"/x\"]\ntrust_level = \"trusted\"\n"},
		"codex never, but in a box":   {".codex/config.toml": "approval_policy = \"never\"\nsandbox_mode = \"workspace-write\"\n"},
		"code usual":                  {".config/Code/User/settings.json": `{"chat.tools.global.autoApprove":false,"chat.tools.terminal.autoApprove":{"rm":false,"npm test":true,"/^git (status|diff)/":true}}`},
		"emoji, flag and other words": {"work/CLAUDE.md": "\uFEFF# Hi 👩‍💻 🏴\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F Përshëndetje می\u200cخواهم"},
	} {
		if r, out := run(t, f); len(r.Findings) != 0 {
			t.Errorf("%s:\n%s", n, out)
		}
	}
}

func TestReport(t *testing.T) {
	all := files{".claude/settings.json": `{"permissions":{"defaultMode":"bypassPermissions"}}`, ".claude.json": `{"mcpServers":{"\u001b[31mbad\u202e":{"command":"npx","args":["x"]}}}`, ".cursor/mcp.json": `{broken`}
	r, out := run(t, all)
	if strings.ContainsAny(out, "\x1b\u202e") {
		t.Error("signs of a stranger reach the terminal")
	}
	if !slices.ContainsFunc(r.Unread, func(p string) bool { return strings.Contains(p, "mcp.json") }) || !strings.Contains(out, "kallembi.com") {
		t.Error(out)
	}
	r, out = run(t, all, func(o *Options) { o.Kallembi = "blocking" })
	if !r.Findings[0].Covered || !strings.Contains(out, "KALLEMBI CHECKS THESE") || strings.Contains(out, "CRITICAL  "+titleAll+"\n          ") {
		t.Error(out)
	}
	if _, out = run(t, all, func(o *Options) { o.Kallembi = "watching" }); strings.Contains(out, "KALLEMBI CHECKS THESE") || !strings.Contains(out, "only watches") {
		t.Error(out)
	}
	// Two agents with the same problem: one finding, but apart when Kallembi covers only one of them.
	two := files{".claude/settings.json": `{"permissions":{"defaultMode":"bypassPermissions"}}`, ".cursor/permissions.json": `{"terminalAllowlist":["*"]}`}
	if _, out = run(t, two); strings.Count(out, titleAll) != 1 {
		t.Error(out)
	}
	if r, out = run(t, two, func(o *Options) { o.Kallembi = "blocking" }); strings.Count(out, titleAll) != 2 || r.Findings[0].Covered == r.Findings[1].Covered {
		t.Error(out)
	}
	// Kallembi's own key works only on this computer. The same key for another address is a finding.
	port := func(o *Options) { o.Port = 8787 }
	for u, want := range map[string]Level{"http://127.0.0.1:8787/mcp/crm": 0, "http://127.0.0.1:9999/mcp/crm": Medium, "http://127.0.0.1:8787@evil.example/mcp/crm": Medium, "https://a.kallembi.com/mcp/crm": Medium} {
		r, out = run(t, files{".claude.json": `{"mcpServers":{"crm":{"type":"http","url":"` + u + `","headers":{"Authorization":"Bearer ` + key2 + `"}}}}`}, port)
		if level(r, "plain text") != want || want > 0 && !strings.Contains(out, "crm, Authorization") {
			t.Errorf("%s\n%s", u, out)
		}
	}
	// Cursor's commands do not go through Kallembi: we must not claim it.
	r, _ = run(t, files{".cursor/permissions.json": `{"terminalAllowlist":["*"]}`}, func(o *Options) { o.Kallembi = "blocking" })
	if r.Findings[0].Covered {
		t.Error("Cursor is not covered")
	}
	if r, _ = run(t, files{".claude/settings.json": "{}"}, func(o *Options) { o.Root = true }); level(r, "administrator") != High {
		t.Error("root")
	}
	if r, _ = run(t, files{}, func(o *Options) { o.Root = true }); len(r.Findings) != 0 {
		t.Error("root without agents")
	}
}

func FuzzPlainAndToml(f *testing.F) {
	f.Add("{\"a\":[1,],}//x")
	f.Add("[a.\"b\"]\nx = [\"1\",\n'2']\ny={a=\"b\"}")
	f.Fuzz(func(_ *testing.T, t string) {
		plain([]byte(t))
		toml(t)
		hidden(t)
		secret(t, t)
		allows(t)
		clean(t)
	})
}
