# Cross-IDE Integration Matrix

`conv-mesh` is model-agnostic and IDE-agnostic. One local SQLite WAL (or opt-in
NATS JetStream) coordination plane works simultaneously across mixed IDE
sessions on the same workstation.

## Supported IDE Targets (`conv-mesh-hook init --ide <target>`)

| `--ide` Target | Hook Config Path | MCP Config Path | `--with-skills` Target | Wire Schema |
| :--- | :--- | :--- | :--- | :--- |
| `antigravity` | `.agents/hooks.json` (named `conv-mesh` entry) | `.agents/plugins/conv-mesh/mcp_config.json` (+ `plugin.json`) | `.agents/skills/*/SKILL.md` (6 skills) | Antigravity protojson |
| `claude-code` | `.claude/settings.local.json` | `.mcp.json` | `.claude/skills/*/SKILL.md` (6 skills) | `hookSpecificOutput` |
| `gemini-cli` | `.gemini/settings.json` | `.gemini/settings.json` | `.gemini/skills/*/SKILL.md` (6 skills) | `BeforeTool` / `AfterTool` |
| `cursor` | `.cursor/hooks.json` (`preToolUse`, `afterShellExecution`, `afterFileEdit`) | `.cursor/mcp.json` | `.cursor/rules/conv-mesh.mdc` | `preToolUse` / `permission` |
| `codex` | N/A (MCP + rules) | `.codex/config.toml` (+ `.mcp.json`) | `.agents/skills/*/SKILL.md` (6 skills) | `codex_session_id` |
| `goose` | N/A (MCP + rules) | Global `~/.config/goose/config.yaml` (documented snippet) | `.goosehints` (delimited block) | `goose_session_id` |
| `vscode` | N/A (MCP + rules) | `.vscode/mcp.json` | `.github/copilot-instructions.md` (delimited block) | `vscode_session_id` |
| `generic` | N/A (MCP + rules) | `.mcp.json` | `AGENTS.md` (delimited block) + `.agents/skills/*/SKILL.md` | `generic` fallback |

All JSON and TOML mergers preserve existing user hooks and MCP servers. Text rule
blocks use `<!-- conv-mesh:start -->` and `<!-- conv-mesh:end -->` markers so
re-runs update cleanly without overwriting user instructions.

## Universal Bundled Skills (Installed via `--with-skills`)

1. `conv-mesh`: Core coordination protocol, worktree vs. main rules, zero-thrash guard reactions.
2. `conv-mesh-worktree-flow`: Parallel linked worktree creation, lockfile deferral, serialized merges.
3. `conv-mesh-workspace-audit`: Running `conv-mesh-hook audit .` and resolving the 8 readiness checks.
4. `conv-mesh-perf-triage`: Reading the 6 optimization metric families and tuning `.conv_mesh.toml`.
5. `conv-mesh-context-hygiene`: KV-cache preservation, compact test flags, and bounded reads.
6. `conv-mesh-safe-handoff`: Structured cross-session and cross-IDE task handoffs.

## MCP + Opt-In Local A2A Interoperability

- **MCP (Default)**: `conv-mesh-mcp` serves 11 stdio tools plus the 4-panel MCP
  App side pane (`Slots & Health`, `Worktrees & Merge Queue`, `Peer Mailbox`,
  `Metrics`).
- **Local A2A Bridge (Opt-In)**: Set `CONV_MESH_ENABLE_A2A_BRIDGE=1` to expose
  `a2a://conv-mesh/agent-card.json` as an MCP resource, emit live Agent Cards
  via `conv-mesh-hook a2a-card .`, and translate peer mailbox entries to/from
  A2A Task envelopes without opening network sockets or leaking local paths.
