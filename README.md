# Kallembi Scan

**What can the AI agents on your computer do without asking you?**

One small program for Mac, Windows and Linux. It reads the settings of your AI agents and shows open permissions, keys in plain text and risky tools, with a fix for each one. No account.

It looks for Claude Code, Claude Desktop, Cursor, Codex, VS Code Copilot, Gemini CLI and Windsurf.

## Run it

With Go:

```
go run github.com/kallembi/kallembi-scan@latest
```

Or take the program for your system from the [releases](https://github.com/kallembi/kallembi-scan/releases). Run it as the user who starts the agent, inside your project folder.

## Example

Real output from our own test computer. We put these problems there on purpose, and the keys are invented.

```
KALLEMBI SCAN  what can the AI agents on this computer do?

Found: Claude Code (2 connected tools: gmail, postgres)
       Cursor (1 connected tool: github)

CRITICAL  Runs every command without asking
          Claude Code, ~/.claude/settings.json: permissions are bypassed
          Fix: Let the agent ask before it runs commands, or give it a computer of its own where nothing important is.

HIGH      Runs powerful commands without asking
          Claude Code, ~/.claude/settings.json: allow Bash(sudo:*)
          Fix: Remove these rules, or allow only the exact command that you need.

HIGH      Reads content of strangers AND can change important systems
          Claude Code: reads gmail, web pages; can change gmail, postgres
          Cursor: reads github, web pages; can change github
          Fix: A hidden instruction in a page or message can misuse this. Let a person approve payments, deletions, changes and sending.

MEDIUM    Tools without a fixed version
          Claude Code, ~/.claude.json: gmail (gmail-mcp)
          Fix: Write the version, for example package@1.2.3. Without it, a stolen or changed package starts by itself next time.

MEDIUM    Keys or passwords in plain text
          ~/.claude.json: postgres (argument)
          ~/.cursor/mcp.json: github, GITHUB_TOKEN
          Fix: Take the key out of the file and point to a variable, for example ${NAME}. If the file was shared or is in git, make a new key.

Not checked: Options that you type when you start Claude Code, like --dangerously-skip-permissions, and the connectors of your claude.ai account.
Not checked: Cursor keeps its run mode inside the app. Please look yourself: Settings, Agents. "Run Everything" means that nothing is asked.
Result: 1 critical, 2 high, 2 medium.
3 files read (settings and instructions for agents). Nothing was changed, started or sent. Values of keys are never shown.
Kallembi can stop dangerous actions of Claude Code and connected tools: https://kallembi.com
```

## Don't trust us, check it

The program looks for keys, so you should know what it does with them.

- **It has no network code.** Go's `net`, `net/http` and `os/exec` packages are not in the program. `bash no-network.sh` checks this for all three systems, and so does every test run here.
- **It changes nothing.** It opens settings files only to read them.
- **It never shows a key.** You see the name of the key and the file, not the value.
- **Releases are built here in public** by [release.yml](.github/workflows/release.yml). To check that a file was really built from this code: `gh attestation verify FILE --repo kallembi/kallembi-scan`

## What it checks

| Question | Where |
|---|---|
| What runs without asking you? | Settings of Claude Code, Cursor, Codex, VS Code Copilot and Gemini CLI |
| Are keys or passwords open? | Settings of the agents and their connected tools (MCP) |
| Are the connected tools risky? | No fixed version, no encryption, access to the whole disk, programs loaded from the internet at every start |
| Can a stranger's text cause damage? | Agents that read mail or web pages and can also change important systems |
| Do instructions hide something? | `CLAUDE.md`, `AGENTS.md` and similar files, for text that people cannot see |

## What it does not do

- It reads settings, not behavior. It does not watch what an agent really does.
- It does not know options that you type when you start an agent.
- It judges connected tools by their names and packages. It can miss some and be wrong about others.
- **An empty result does not mean that you are safe.**

## For build servers

`--json` gives the result for other programs. `--strict` ends with exit code 1 when something high or critical is open.

## Found a mistake?

A false alarm, a missed problem or an agent that we don't know yet: please open an issue. **Never paste real keys.** For a security problem in this program see [SECURITY.md](SECURITY.md).

## Who makes this

[Kallembi](https://kallembi.com), a brand of Comdatus LLC. This scan shows open doors. Our paid product checks what Claude Code and connected tools want to do before it happens, and it is not part of this repository.

License: [Apache 2.0](LICENSE). The names of the AI agents belong to their owners. We are not connected with them.
