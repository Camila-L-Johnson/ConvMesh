# Conv Mesh Plugin

Zero-dependency local concurrency control for parallel AI coding conversations
sharing a Git repository and workstation resources.

## Local-Surface Scope

- Targets **local surfaces only** (desktop App, CLI, IDE, and local IDE
  extensions -- not hosted Remote Agents), because it coordinates local Git
  worktrees, lockfiles, and workstation resources via local SQLite WAL.
- Coordinates concurrent tabs and sessions with compute slot leases,
  hard-exclusive SHA-256 lockfile optimistic concurrency control, serialized Git
  worktree merges, and an unread-once peer mailbox.

## First-Edit Storage Behavior

- On the first tracked file edit or lockfile/slot claim in a Git repository,
  Conv Mesh creates `.git/conv-mesh/mesh.db` and appends `conv-mesh/` to
  `.git/info/exclude` (never modifying tracked repository files; `git status`
  stays clean).
- If `.git/` is read-only or outside a Git repository, it falls back cleanly to
  `${PLUGIN_DATA}/workspaces/<hash>/mesh.db`.

## Prerequisites

- **Node.js 18+ on `PATH`**: Required by `scripts/launch.mjs` for cross-OS
  Python discovery, cached direct executable resolution, and fast zero-spawn
  idle hook paths.
- **Python 3.11+ on `PATH`**: Zero third-party packages required (pure Python
  standard library). Set `CONV_MESH_PYTHON` to override the interpreter path.
- **Git 2.38+**: Required for `git merge-tree --write-tree` worktree merges.

## What Is Included

- **11 MCP Tools + 4-Panel MCP App (`mesh_open_panel`)**: Interactive side pane
  for `Slots & Health`, `Worktrees & Merge Queue`, `Peer Mailbox`, and `Metrics`.
- **4 Lifecycle Hooks (`hooks.json`)**:
  - `PreToolUse` / `PostToolUse` scoped tightly to command and file-edit tools.
  - `PreInvocation` unread-once mailbox wakeup (zero Python spawn when idle).
  - `Stop` session cleanup (zero Python spawn when no mesh DB exists).
- **6 Bundled Skills (`skills/conv-mesh*`)**: Core coordination, worktree flow,
  workspace readiness audit, performance triage, context hygiene, and safe handoff.
- **Compact Coordination Rules (`rules/AGENTS.md`)**: Minimal always-loaded rule
  summary (`< 1 KB`) to keep prompt prefix caches intact.

## Zero-Telemetry & Passive Trust Boundary

- Zero outbound network calls and zero telemetry collection.
- Repository `.conv_mesh.toml` files are treated as passive metadata by default.
  Executable verification hooks, custom storage paths, and optional NATS settings
  are ignored until you explicitly pin the repository digest via `trust add`.

## Quick Start (MCP Tools)

1. Open the 4-panel dashboard from chat with `mesh_open_panel` or inspect live
   slots, health, and optimization metrics with `mesh_status`.
2. Claim compute slots before heavy builds or tests (`mesh_claim_slot` /
   `mesh_wait_slot`) or claim shared lockfiles (`mesh_claim_manifest`).
3. Coordinate isolated parallel feature branches with `mesh_worktree`
   (`create`, `enqueue_merge`, `cleanup`).
4. Exchange async updates across sessions with `mesh_poll_inbox`,
   `mesh_ask_peer`, and `mesh_answer_peer`.

## Optional CLI Tools (`pipx install conv-mesh`)

If you also want standalone terminal diagnostics, install the optional CLI
package (`pipx install conv-mesh`) and run from inside your repository:

```sh
conv-mesh-hook audit . --markdown
conv-mesh-hook doctor .
conv-mesh-hook metrics . --format markdown
conv-mesh-hook trust add .
```
