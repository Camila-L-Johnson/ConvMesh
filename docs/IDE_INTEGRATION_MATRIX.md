# Cross-IDE Integration Matrix

`conv-mesh` is model-agnostic and IDE-agnostic. One local SQLite WAL (or opt-in
NATS JetStream) coordination plane works simultaneously across mixed IDE
sessions on the same workstation.

## Supported IDE Targets (`conv-mesh-hook init --ide <target>`)

| `--ide` Target | Hook Config Path | MCP Config Path | `--with-skills` Target | Wire Schema |
| :--- | :--- | :--- | :--- | :--- |
| `antigravity` | `.agents/hooks.json` (named `conv-mesh` entry) | `.agents/plugins/conv-mesh/mcp_config.json` (+ `plugin.json`) | `.agents/skills/*/SKILL.md` (6 skills) | Antigravity protojson |
| `claude-code` | `.claude/settings.local.json` (or `.claude/settings.json` with `--claude-shared`) | `.mcp.json` | `.claude/skills/*/SKILL.md` (6 skills) | `hookSpecificOutput` |
| `gemini-cli` | `.gemini/settings.json` | `.gemini/settings.json` | `.gemini/skills/*/SKILL.md` (6 skills) | `BeforeTool` / `AfterTool` |
| `cursor` | `.cursor/hooks.json` (`preToolUse`, `afterShellExecution`, `afterFileEdit`) | `.cursor/mcp.json` | `.cursor/rules/conv-mesh.mdc` | `preToolUse` / `permission` |
| `codex` | N/A (MCP + rules) | `.codex/config.toml` (+ `.mcp.json`) | `.agents/skills/*/SKILL.md` (6 skills) | `codex_session_id` |
| `goose` | N/A (MCP + rules) | Global `~/.config/goose/config.yaml` (documented snippet) | `.goosehints` (delimited block) | `goose_session_id` |
| `vscode` | N/A (MCP + rules) | `.vscode/mcp.json` | `.github/copilot-instructions.md` (delimited block) | `vscode_session_id` |
| `generic` | N/A (MCP + rules) | `.mcp.json` | `AGENTS.md` (delimited block) + `.agents/skills/*/SKILL.md` | `generic` fallback |

All JSON and TOML mergers preserve existing user hooks and MCP servers. Text rule
blocks use `<!-- conv-mesh:start -->` and `<!-- conv-mesh:end -->` markers so
re-runs update cleanly without overwriting user instructions.

## Init Flags & Audit Semantics

- **`--resolve-paths`**: Resolves `conv-mesh-hook` / `conv-mesh-mcp` via `PATH`
  (falling back to `"<python>" -I -S -O -m conv_mesh...`) for desktop GUI hosts
  that do not inherit shell `PATH`. Override individually via `--hook-entrypoint`
  and `--mcp-entrypoint`.
- **`--claude-shared`**: Writes committed `.claude/settings.json` instead of
  gitignored `.claude/settings.local.json` for team/CI readiness checks.
- **MCP-Only IDEs**: When a repository only uses MCP-only hosts (`vscode`,
  `codex`, `goose`) with MCP wired, `conv-mesh-hook audit` marks lifecycle hook
  checks as N/A (`10/10` cooperative MCP) rather than penalizing missing hooks.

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

## Distribution Profiles & Startup Latency

`conv-mesh` ships three distribution flavors from the same pure-stdlib codebase:

- **Universal Marketplace Bundle (`conv-mesh-plugin-marketplace.zip`):**
  Single cross-OS plugin archive (Windows, macOS, Linux; also stageable for a
  self-contained `marketplace` Git branch via `build_plugin_zips.py --stage-marketplace-dir`)
  requiring Node.js 18+ and Python 3.11+ on `PATH`, using zero-dependency Node
  ESM `./scripts/launch.mjs` and vendored Python under `scripts/_vendor/`:
  - Hooks (`hooks.json`): tightly matched `PreToolUse` / `PostToolUse` plus flat
    `PreInvocation` (`conv-mesh-wakeup`) and `Stop` (`conv-mesh-cleanup`) via
    `node ./scripts/launch.mjs <mode>`. Idle `PreInvocation` (no `.mailbox_open`
    sidecar), `Stop` (no `mesh.db`), and safe `PostToolUse` idle paths return `{}`
    in Node without spawning Python.
  - MCP server (`mcp_config.json`): `node "${PLUGIN_ROOT}/scripts/launch.mjs" mcp`
    (with `title` and `annotations` metadata across all 11 tools).
  - Discovers Python `>= 3.11` automatically (`CONV_MESH_PYTHON`, `py -3`,
    `python`, `python3`, skipping Windows Store stubs) and caches the resolved
    direct `sys.executable` path in `${PLUGIN_DATA}/python_bin.json`
    (eliminating the Windows `py.exe` launcher hop on subsequent invocations).
- **Profile A (OS-Targeted Direct-Python Plugin Bundles, `-I -S -O -X utf8`, `< 75 ms` target):**
  `conv-mesh-plugin-win.zip` and `conv-mesh-plugin-unix.zip` invoke Python directly
  with `-I -S -O -X utf8` (and `-u` for MCP) using `vendor/conv_mesh/`:
  - Windows hooks (`hooks.json`): `py -3 -I -S -O -X utf8 "./scripts/run_hook.py" <mode>`
  - Unix/macOS hooks (`hooks.json`): `python3 -I -S -O -X utf8 "./scripts/run_hook.py" <mode>`
  - MCP server (`mcp_config.json`): `py -3 -I -S -O -X utf8 -u "${PLUGIN_ROOT}/scripts/run_server.py"`
    (Windows) or `python3 -I -S -O -X utf8 -u "${PLUGIN_ROOT}/scripts/run_server.py"` (Unix).
  Hooks use relative `./scripts/run_hook.py` (or `./scripts/launch.mjs`) because
  plugin hosts execute hook commands from the plugin root without interpolating
  `${PLUGIN_ROOT}` inside shell strings, while `mcp_config.json` expands
  `${PLUGIN_ROOT}` in `args`. Skipping `site.py` (`-S`) and assertions (`-O`)
  avoids `console_scripts` wrapper hops, measuring `63.870 ms` RO P50 (`68.025 ms`
  P95 / `70.150 ms` P99; `8.75%` faster than `69.993 ms` default Python) on
  Windows AMD64. On Windows without `py -3`, replace `py -3` with `python`.
- **Profile B (Standard Python Package via `pip` / `pipx` / `uv tool`):**
  Exposes `conv-mesh-mcp`, `conv-mesh-hook`, and `conv-mesh-triage`.
  1. **Windows `console_scripts` latency:** `.exe` wrappers initialize `site.py`
     and add a launcher hop (`~78-80 ms` P50 under `cmd /c`, slower than Profile A).
  2. **GUI `PATH` isolation:** Desktop hosts launched outside a login shell often
     omit `~/.local/bin` or virtualenv `Scripts/`. Pass `--resolve-paths` to
     `conv-mesh-hook init` to bake absolute entrypoints (or `-I -S -O`
     `sys.executable` module fallbacks), or use Marketplace / Profile A plugin ZIPs.
