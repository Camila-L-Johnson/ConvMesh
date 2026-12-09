# Multi-Agent Workspace Optimization Guide

Practical engineering guide for turning any Git repository into a fast,
collision-safe, KV-cache-friendly workspace for parallel coding agents across
any IDE and model provider.

## 1. Measure Before Changing Anything

Run the strictly read-only workspace readiness auditor from your repository
root (add `--explain` for plain-English check summaries, Host Tier rules, and
a beginner glossary):

```sh
conv-mesh-hook audit . --markdown --explain
```

The auditor scores 8 dimensions (0 to 100), classifies your Host Tier,
auto-detects your language stacks and installed IDEs, and prints a tailored
copy-paste setup command. To generate an exact Pre-Test vs. Post-Test diff on
your own repository, save the baseline first with `--out` and compare after
running `init`:

```sh
conv-mesh-hook audit . --json --out before.json
conv-mesh-hook init . --preset auto --ide auto --with-skills --resolve-paths
conv-mesh-hook audit . --compare before.json --markdown
```

## 2. Bootstrap Hooks, MCP, and Universal Skills

Preview changes first, then apply non-destructively (preserving all existing
hooks, MCP servers, and user instruction text):

```sh
conv-mesh-hook init . --preset multi-agent --ide auto --with-skills --dry-run
conv-mesh-hook init . --preset multi-agent --ide auto --with-skills --resolve-paths
conv-mesh-hook doctor .
```

Pass `--resolve-paths` for desktop GUI IDEs lacking shell `PATH`, and add
`--claude-shared` to write committed `.claude/settings.json` for CI. Repos using
only MCP-only IDEs (`vscode`, `codex`, `goose`) pass audit hook checks once
their MCP server config and skills are wired.

Available stack presets (`--preset`): `default`, `python-gpu`, `rust-cargo`,
`node-monorepo`, `docker-compose`, `go-service`, `polyglot-ml`, `multi-agent`.

## 3. Five High-Impact Workspace Optimizations

### A. Protect Your Prompt Prefix KV-Cache
- Keep always-loaded root instruction files (`AGENTS.md`, `CLAUDE.md`,
  `GEMINI.md`, `.cursor/rules/*.mdc`) compact (`<= 4 KB` ideal, `< 8 KB`
  ceiling). Large root prompts increase per-turn token cost and risk IDE prompt
  truncation above `24 KB`.
- Move multi-step runbooks into on-demand progressive-disclosure `SKILL.md`
  files (shipped via `--with-skills`).
- Never inject dynamic timestamps or live peer tables into `PreToolUse` stdout
  on every turn; `conv-mesh` emits zero gossip on idle turns and delivers peer
  mailbox wakeups once via `.mailbox_open`.

### B. Isolate Multi-File Parallel Work in Linked Git Worktrees
- Keep single-file reads and quick fixes on `main`.
- For concurrent features or refactors, spin up linked worktrees with
  `mesh_worktree(action="create")` (or `conv-mesh-hook worktree create . --branch ...`)
  and merge sequentially via `mesh_worktree(action="enqueue_merge")`, which
  serializes `git merge-tree --write-tree` (`Git >= 2.38`) and runs trusted
  verification checks before advancing the base branch.
- Configure `[worktree]` `.env` and `port_offset` bootstrap in `.conv_mesh.toml`
  so each parallel worktree gets isolated dev server ports and environment
  templates without colliding on localhost sockets.

### C. Guard Lockfiles and Generated Schemas With SHA-256 OCC
- Ten standard dependency lockfiles (`Cargo.lock`, `package-lock.json`,
  `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `go.sum`,
  `Gemfile.lock`, `composer.lock`, `flake.lock`) are protected automatically.
- Add repository-specific generated manifests (such as `prisma/schema.prisma`,
  `alembic.ini`, or OpenAPI specs) under `[manifests] extra_paths` in
  `.conv_mesh.toml`.

### D. Keep Hook Startup Under 75 ms (`-I -S -O`)
- Prefer Profile A plugin bundles invoking Python directly with `-I -S -O`
  (`58.751 ms` RO P50 / `66.543 ms` P95 / `71.017 ms` P99 on Windows AMD64,
  `n=200` interleaved vs. `64.706 ms` default Python; `0.705 ms` in-proc) over
  shell wrappers or `npx`/`console_scripts` launchers (`~80+ ms` P50).
- Keep `[metrics] profile = "minimal"` (default) and
  `CONV_MESH_ENABLE_SYMBOL_ADVISORY=0` unless you actively want per-turn
  latency histograms or AST symbol overlap diagnostics.

### E. Contain GPU and RAM Crashes Before They Cascade
- On workstations with NVIDIA or AMD GPUs, add your GPU slots to
  `[slots.health_gated]` and set `CONV_MESH_GPU_PROBE=auto`.
- If a training run leaks VRAM or crashes, the slot transitions to
  `TAINTED_RECOVERY` and blocks subsequent peer launches until hardware health
  recovers cleanly.

## 4. Understanding Your Pre/Post Audit Score (Beginner + Expert Reference)

| Check (Plain Name / ID) | Max | What It Protects | How to Earn Full Points |
| :--- | ---: | :--- | :--- |
| **Git Worktrees** (`git_worktree_readiness`) | 15 | Isolated branches & safe serialized merges | Use Git `>= 2.38` inside a Git repo. |
| **Config & Rules** (`config_and_preset_alignment`) | 15 | Command locks matching your languages/tools | Run `conv-mesh-hook init . --preset auto`. |
| **Lockfile Guard** (`lockfile_occ_coverage`) | 15 | Stops two tabs overwriting lockfiles at once | Wire IDE hooks or MCP + cover custom manifests. |
| **Prompt Size Budget** (`instruction_prompt_budget`) | 15 | Fast chats without instruction truncation | Keep root rule files `<= 8 KB`; use `SKILL.md`. |
| **Hook Speed Profile** (`hook_startup_profile`) | 10 | Fast PreTool/PostTool hook startup | Tier 1: Profile B CLI gives `7/10`; Profile A `-I -S -O` ZIP gives `10/10` (optional `+3`). Tier 2 MCP-only: `10/10` once MCP is wired. |
| **GPU Memory Safety** (`hardware_gpu_guard`) | 10 | Blocks cascading OOMs after VRAM leaks | CPU-only: `10/10`. GPU hosts: `[slots.health_gated]` gives `6/10`; `CONV_MESH_GPU_PROBE=auto` adds `+4` (optional). |
| **Trust & Slot Health** (`trust_boundary_posture`) | 10 | Clean trust settings & zero stuck slots | Review Tier-B keys (`trust add .`) and clear any tainted slots. |
| **IDE & Agent Skills** (`ide_and_skill_readiness`) | 10 | IDE wiring plus on-demand workflow skills | Run `conv-mesh-hook init . --ide auto --with-skills`. |

### Host Tier Scoring Reference

| Host Tier | Targets | Score Behavior |
| :--- | :--- | :--- |
| **Tier 1: Hook + MCP IDE/CLI** | `antigravity`, `claude-code`, `gemini-cli`, `cursor` | Automatic PreToolUse/PostToolUse guards + MCP. Check 5 scores `7/10` (Profile B CLI) or `10/10` (Profile A `-I -S -O` ZIP). |
| **Tier 2: MCP-Only IDE/CLI** | `vscode`, `codex`, `goose`, `generic` | Cooperative MCP + skills/rules. Check 5 scores `10/10` (N/A) once repo MCP is wired. Goose configures MCP globally in `~/.config/goose/config.yaml` (not read by repo-only audit). |
| **Tier 3: Terminal CLI / Unwired** | Standalone shell (`conv-mesh-hook`) | Shares `.git/conv-mesh/mesh.db` for manual `status`/`clear-taint`/`worktree` control; automatic interception activates once Tier 1 hooks or Tier 2 MCP is wired. |

## 5. PowerShell Quick Reference (Windows PowerShell 5.1+ / `pwsh`)

```powershell
# 1. Full guided sandbox demo + SVG verify (never touches your workspace)
python scripts/run_demo.py --verify
# 2. Copy-paste Markdown Pre/Post table
python scripts/run_demo.py --verify --markdown
# 3. Short 5-line CI summary (or raw JSON with --json)
python scripts/run_demo.py --verify --compact
# 4. Score your own repo safely (read-only + beginner glossary)
conv-mesh-hook audit . --markdown --explain
# 5. One-line Pre/Post diff on your own repo (PowerShell 5.1 safe ';')
conv-mesh-hook audit . --json --out before.json; conv-mesh-hook init . --preset auto --ide auto --with-skills --resolve-paths; conv-mesh-hook audit . --compare before.json --markdown
# 6. Enable optional live GPU leak check in this PowerShell session
$env:CONV_MESH_GPU_PROBE = "auto"; conv-mesh-hook audit . --markdown
```
