---
name: conv-mesh
description: >-
  Coordinate concurrent agent tabs and sessions using compute slot leases,
  lockfile SHA-256 OCC, isolated Git worktrees with serialized merges, and an
  async zero-gossip peer mailbox.
---

# Conv Mesh Core Coordination Runbook

Use `conv-mesh` MCP tools and lifecycle hooks to coordinate parallel coding
agents sharing a repository or local compute resources without collisions or
prompt-cache invalidation.

## 1. Main Checkout vs. Linked Worktree Decision

- **Single-file or read-only inspection**: stay on the current checkout; normal
  edits use non-blocking advisory leases (`[CONV_MESH_COLLISION]` warns if a
  peer edits the same file).
- **Multi-file feature, refactor, or dependency update**: isolate in a linked
  Git worktree (`mesh_worktree(action="create")`) before editing, then integrate
  via `mesh_worktree(action="enqueue_merge")`.
- **Shared lockfiles** (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`,
  `yarn.lock`, `uv.lock`, `poetry.lock`, `go.sum`, `Gemfile.lock`,
  `composer.lock`, `flake.lock`): protected by hard-exclusive SHA-256 OCC
  (`mesh_claim_manifest`). Claim before modifying; never overwrite blindly.

## 2. Zero-Thrash Reaction Rules

Do not retry-loop in place when a coordination guard denies a tool call:

| Guard Signal | Immediate Action |
| :--- | :--- |
| `SLOT_BUSY` / `SLOT_EXCLUSIVE` | Call `mesh_wait_slot` or pivot to non-conflicting work until released. |
| `PARENT_DRAIN_IN_PROGRESS` | Wait for the parent drain slot (for example `docker`) to finish cleanly. |
| `TAINTED_RECOVERY` | Stop launching GPU/compute jobs on that slot; verify hardware health before calling `clear_taint`. |
| `MANIFEST_LOCKED` / `SHA256_MISMATCH` | Re-read the lockfile after the peer finishes, or move edits into an isolated worktree. |
| `[CONV_MESH_SYMBOL_OVERLAP]` | Coordinate via `mesh_ask_peer` before editing the same function or class. |
| `[CONV_MESH_SYMBOL_DISJOINT]` | Peers edit different symbols in the same file; proceed carefully and keep diffs tight. |

## 3. MCP Tool Reference

1. **`mesh_claim_slot` / `mesh_wait_slot`**: Claim, refresh, release, or clear
   taint on `<node>:<slot>` resources (`EXCLUSIVE`, `SHARED_PARENT`,
   `EXCLUSIVE_DRAIN`).
2. **`mesh_claim_manifest`**: Acquire or release SHA-256 OCC lockfile leases.
3. **`mesh_worktree`**: `list`, `create`, `enqueue_merge`, `cleanup`
   (`force=false` default), and `status`.
4. **`mesh_ask_peer` / `mesh_answer_peer` / `mesh_poll_inbox`**: Async peer Q&A
   via read-only SQLite snapshots (`?mode=ro`) and unread-once wakeup notices.
5. **`mesh_status` / `mesh_open_panel`**: Inspect live slots, node health,
   worktrees, mailbox, and optimization metrics in the 4-panel MCP App UI.

## 4. Optional CLI Setup & Trust (`pipx install conv-mesh`)

Use `mesh_status` and `mesh_open_panel` directly inside the host for live
coordination and metrics. If you also want standalone terminal commands,
install the optional CLI package (`pipx install conv-mesh`):

```sh
conv-mesh-hook audit . --markdown
conv-mesh-hook init . --preset multi-agent --ide auto --with-skills
conv-mesh-hook doctor .
conv-mesh-hook trust add .
```
