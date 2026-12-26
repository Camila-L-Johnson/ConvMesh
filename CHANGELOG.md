# Changelog

All notable changes to `conv-mesh` are documented in this file.

## [1.2.3]

### Added
- **Universal Cross-OS Marketplace Plugin Bundle (`conv-mesh-plugin-marketplace.zip`)**: Added `plugin_bundle/scripts/launch.mjs` (zero-dependency Node ESM launcher with direct `sys.executable` caching in `${PLUGIN_DATA}/python_bin.json`, Windows Store stub skipping, and zero-spawn idle fast paths for `PreInvocation`, `Stop`, and safe `PostToolUse` calls), universal `plugin_bundle/hooks.json`, `plugin_bundle/mcp_config.json`, `plugin_bundle/README.md`, and Marketplace schema/license/keywords/natural-language `suggestedPrompts` + ~10% padded `assets/logo.svg` in `plugin_bundle/`.
- **Self-Contained `marketplace` Branch Staging & MCP Tool Annotations**: Added `--stage-marketplace-dir` to `scripts/build_plugin_zips.py` for clean `marketplace` branch distribution, plus MCP tool `title` and `annotations` metadata across all 11 tools in `conv_mesh/mcp/server.py`.
- **Expanded Lifecycle Hooks (`PreInvocation` & `Stop`)**: Tightened `PreToolUse`/`PostToolUse` hook matchers to command and file-edit tools across universal and OS-targeted plugin bundles, and wired flat `PreInvocation` (`conv-mesh-wakeup`) and `Stop` (`conv-mesh-cleanup`) handlers alongside `-X utf8` / `-u` UTF-8 stdio flags.

### Changed
- **Kebab-Case Bundled Skills, MCP-First Docs & Standard `scripts/` Layout**: Renamed all 6 bundled skill folders in `plugin_bundle/skills/` and `src/conv_mesh/community/skills/` to kebab-case (`conv-mesh*`) to match frontmatter names (with underscore lookup compatibility preserved in `resolve_skill_dir_name()`), updated plugin README/rules/skills to put MCP tools first with optional `pipx install conv-mesh` CLI instructions, and moved plugin entrypoints to `plugin_bundle/scripts/run_hook.py` and `plugin_bundle/scripts/run_server.py` (with UTF-8 stdio reconfiguration and `scripts/_vendor` resolution).

## 1.2.2

### Added
- **Exact-Decimal TTL Quantization & Bounded Clock-Skew Mutual Exclusion**: Quantized TTL, `min_ttl_sec`, `max_clock_skew_sec`, heartbeat period, and RPC latency margins to exact integer nanoseconds via stdlib `Decimal` (`ROUND_FLOOR` for lease TTLs, `ROUND_CEILING` for safety margins including `min_ttl_sec`), wired `[slots].{max_clock_skew_sec,min_ttl_sec}` and `CONV_MESH_{MAX_CLOCK_SKEW_SEC,MIN_TTL_SEC}` into `load_config()`, and added `safe_stop_ns`, `remaining_safe_ns()`, `is_within_safe_window()`, `max_clock_skew_sec`, and `strict_skew_heartbeat` to `SlotLeaseGuard` plus own-manifest `safe_stop_ns` tracking.
- **4-Subsystem Coupled Worktree Merge-Queue Barrier**: Hardened `worktree_queue.enqueue_and_merge()` across merge-queue lease headroom, `2 * max_clock_skew_sec` manifest OCC uncertainty windows, coupled slot-forest taint (`TAINTED_RECOVERY`), active/queued `EXCLUSIVE_DRAIN` waiters, and cluster-wide NATS `pending_taint.>` write-ahead markers at both entry and atomic pre-commit barriers.
- **Standalone Hardening Regression Suite, Live NATS CI & Formal Parity**: Added `tests/test_fencing_skew_coupling_hardening.py` covering strict fencing-token guards, canonical privacy parity, zero-config hook disk-SHA persistence, exact-Decimal TTL/skew quantization, `SlotLeaseGuard` invalidation, coupled worktree barriers, and live JetStream write-ahead taint recovery, wired into `.github/workflows/ci.yml` (`nats-integration`, normal and `-O`); added `n=20` stale-PID reap, live NATS Axis 2e, and compiled Lean 4 `trace_monitor` verification capture aligned with `ConvMeshFormal` v1.3.0 (`40` primary / `135` source theorems across `8` domain modules, `7,516` / `7,694` LOC, `29/29` Z3 `5.1.0` audits / `87` queries).

### Fixed
- **NATS Write-Ahead Pending-Taint & Parent-Clear Child Barrier**: Enforced per-child 4-segment `pending_taint.<parent>.<child>` write-ahead staging prior to gated holder deletion, fenced supersession checks against renewed/reclaimed children, parent CAS revision bumps during reconciliation, SQLite tainted-child `EXCLUSIVE_DRAIN` drain guard, and strict `TAINTED_CHILDREN_PRESENT` denial on direct `clear_tainted_slot(parent)` across both SQLite and NATS backends.
- **Entry-Hoisted Fencing Tokens, Privacy Parity, Triage Replay & Hook Fast Paths**: Hoisted strict integer-only fencing-token validation (`> 0`, rejecting `bool`, `float`, `NaN`, `inf`) ahead of missing-lease lookups across manifest, slot, and delegation mutators; unified `triage.py` privacy constants directly with `diag.py` and added `triage.py` tainted-child replay validation; normalized `_DefaultHookConfig` via `_ensure_full_config` in `hooks/pretool.py` with hook fast-path TTL/skew validation and bounded streaming disk-SHA on both file edits and commands; and locked `SlotLeaseGuard` with atomic invalidation on heartbeat loss and context exit.

## 1.2.1

### Added
- **Reproducible Split-Pane 4-Beat Live Proof Demo (Animated GIF & Dark-Mode SVG)**: Added pure-stdlib `scripts/run_demo.py` (with `--out-svg` and `--verify` deterministic byte-for-byte parity), split-pane `docs/demo_3beat.svg`, and animated `docs/demo_3beat.gif` matching the `app.html` plugin UI palette -- proving live `audit` before/after (`47/100 Grade D -> 93/100 Grade A`), concurrent `cargo add` SHA-256 lockfile OCC blocking/unblocking, and `TAINTED_RECOVERY` GPU fault containment with zero gossip bytes.
- **Outcome-First README Funnel & Native IDE Worktrees Comparison**: Reordered `README.md` to put Profile B (`pipx`/`uv`/`pip`) + read-only `conv-mesh-hook audit .` above the fold, upgraded the comparison matrix against Native IDE Worktrees (`Claude Code`, `Cursor`, `Codex`), added an honest KV-cache/parallelism framing and 3-command zero-trust self-audit, and moved detailed Profile A/B startup latency notes into `docs/IDE_INTEGRATION_MATRIX.md`.
- **Actionable Day-1 CLI Recovery Hints & Metrics Summary**: Appended concise 1-line CLI recovery hints (`conv-mesh-hook status .` / `clear-taint <slot> .`) to hard `PreToolUse` slot, taint, and manifest denials (preserving exact machine-readable prefix codes and leaving core backends unchanged), and added a 1-line executive takeaway header to `conv-mesh-hook metrics --format markdown`.

### Fixed
- **Workspace Audit Setup Command & Deduplication**: Added `--resolve-paths` to `audit_workspace()` `recommended_command` and consolidated redundant `conv-mesh-hook init` next-step bullets into one deduplicated setup step.
- **Top-Level CLI Help/Version & Live-NATS Smoke Probe**: Handled `conv-mesh-hook --help` / `-h` / `help` / `--version` cleanly with exit code `0`, and aligned the `test_nats_live_smoke.py` health probe signature (`now_ns`, `acquired_ns`, `checked_ns`) with `NatsJetStreamBackend`.

## 1.2.0

### Added
- **Shell-to-Lockfile OCC Interlocking & Monorepo Lockfiles**: `PreToolUse` now infers targeted lockfiles from package-manager shell commands (`cargo add/remove`, `npm`/`pnpm`/`yarn`, `uv`/`poetry`, `go`, `bundle`, `composer`) and acquires/rolls back hard-exclusive SHA-256 leases atomically across nested monorepo paths and case-insensitive macOS filesystems.
- **Terminal Operator CLI (6 Commands)**: Added `conv-mesh-hook status`, `slots`, `clear-taint`, `release`, `worktree`, and `mailbox` subcommands alongside `--resolve-paths`, `--hook-entrypoint`, `--mcp-entrypoint`, and `--claude-shared` in `conv-mesh-hook init`.
- **Worktree Bootstrap & Port Offsets**: Added declarative Tier-A `[worktree]` bootstrap copying (`.worktreeinclude` / `copy_files`, path-jailed inside the repository) plus deterministic `CONV_MESH_PORT_OFFSET` injection for parallel linked worktrees.
- **Cross-OS GPU Probes & Safe Idle Recovery**: Added Linux DRM sysfs VRAM probing, graceful macOS unified-memory sampling, `CONV_MESH_PHYSICAL_HOST_NODE_ID` / Win+WSL shared-host warnings, and safe `clear-taint` recovery when idle VRAM is within the `<= 256 MB` / `<= 5%` ceiling (while keeping release paths strictly conservative).
- **Release Checksums & Publication-Grade Benchmarks**: Added `--write-checksums` / `SHA256SUMS.txt` verification in `build_plugin_zips.py` and release asset attachment in CI, plus replicated multi-process spawn benchmarks with median, IQR, bootstrap 95% CI, RO/RW hooks, and executed baseline controls.

### Fixed
- **MCP-to-Hook Session Identity Alignment**: Unified `SESSION_ENV_VARS` across hooks and MCP, replaced shared-PPID collisions with per-session fallback IDs (`mcp_<pid>_<nonce>` + `identity_hint`, legacy opt-in via `CONV_MESH_LEGACY_PPID_CID=1`), and forwarded `worktree_id` + `fencing_token` from the MCP side pane to `release_manifest`.
- **Tier-B Health Provider & Hook Packaging Parity**: Wired trusted `config.health_provider` into `create_default_health_provider()` and `PostToolUse`, wired `enable_gpu_probe=True` into IDE installers, corrected regex hook matchers (`""`) in `hooks.{win,unix}.json`, fixed `wsl --shutdown` lifecycle matching, and resolved ancestor `.git` walks from subdirectories.
- **Hardened Concurrency, NATS & Mailbox Guarantees**: Closed batch-eviction parent taint retention, multi-child taint-set clearing, drain-waiter admission fairness (`mesh_waiters.mode`), NATS pending-taint CAS reconciliation & strict partition handling, in-transaction OCC & fenced manifest releases, atomic single-transaction mailbox delivery claims, lock-order deadlock prevention in `worktree_queue.py`, and positional non-interference in `conv-mesh-diag/v1`.
- **Workspace Auditor Accuracy**: Enforced active hook/MCP gating on lockfile OCC checks, added bounded depth-2 monorepo container scanning, aligned GPU readiness checks with `doctor`, and converged MCP-only IDE scores.

## 1.1.1

### Added
- **Zero-Code Scrubbed Diagnostic Protocol (`conv-mesh-diag/v1`)**:
  - Added bounded local `mesh_diag_ring` capture (`64` slow-path/error rows by
    default with zero fast-path writes on clean allows; `256` full repro rows
    under opt-in `CONV_MESH_DIAG_CAPTURE=1`).
  - Added `conv-mesh-hook support-bundle [--redact strict|paths-only|none]
    [--out <path>]` emitting deterministic plain UTF-8 JSON (`<= 128 KiB`) with
    ephemeral salted anonymization, IDE wire key/type skeletons, structural AST
    span topology, normalized protocol events, `conv_mesh`-only exception
    frames, deterministic `bug_fingerprint`, automated pre-send `privacy_audit`,
    and a 15-line Markdown triage header.
- **Offline Maintainer Triage & `ConvMeshSpec` Trace Replay (`conv-mesh-triage`)**:
  - Added pure-stdlib offline CLI `conv-mesh-triage <bundle.json> [--markdown]`
    validating `conv-mesh-diag/v1`, classifying into 5 actionable remediation
    buckets, and replaying `protocol_events` against `ConvMeshSpec` runtime
    safety properties (`thm1..thm10`), paired with static/Z3-verified
    properties (`thm11a_two_tier_trust_pin_execution_safety`,
    `thm11b_zero_code_ast_scrub_noninterference`).
- **Generic IDE Target (`--ide generic`) & Cursor `preToolUse`**:
  - Added `--ide generic` emitting bare `.mcp.json` plus an idempotent
    delimited `AGENTS.md` block for Windsurf, Zed, Cline, Roo Code, JetBrains,
    Neovim, and Aider.
  - Added synchronous `preToolUse` hook binding alongside
    `beforeShellExecution` and `afterFileEdit` for Cursor.
- **Profile A Bundle Completeness & Standalone Packaging**:
  - Switched `plugin_bundle/hooks.{win,unix}.json` to relative
    `./hooks/run_hook.py` for verbatim `cmd /c` and `sh -c` execution, added
    `-I -S` isolation flags to `plugin_bundle/mcp_config.{win,unix}.json`,
    added `plugin_bundle/assets/logo.svg` and marketplace metadata in
    `plugin.json`, bundled `SECURITY.md`, `CHANGELOG.md`, and `SUPPORT.md` in
    Profile A plugin ZIPs, and added `scripts/build_plugin_zips.py`.
- **Community Support Charter & Static Zero-Egress CI Guard**:
  - Added `SUPPORT.md`, `PATRONS.md`, `.zenodo.json`, `MANIFEST.in`,
    `.gitattributes`, and `.github/ISSUE_TEMPLATE/diagnostic_ast_log.yml`
    alongside static AST verification (`tests/test_standalone_ci.py`).

## 1.1.0

### Added
- **Cross-IDE Wire Adapters & Installers**: Expanded hook protocol support to
  7 hosts (`antigravity`, `claude-code`, `gemini-cli`, `cursor`, `codex`,
  `goose`, `vscode`) plus non-destructive `conv-mesh-hook init --ide <auto|all|...>`
  and `--dry-run`.
- **6-Skill Universal Multi-Agent Pack (`--with-skills`)**: Bundled 6
  progressive-disclosure skills (`conv-mesh`, `conv-mesh-worktree-flow`,
  `conv-mesh-workspace-audit`, `conv-mesh-perf-triage`,
  `conv-mesh-context-hygiene`, `conv-mesh-safe-handoff`) plus non-destructive
  delimited rule blocks for Cursor, VS Code, and Goose, shipped identically in
  both Profile A plugin ZIPs and Profile B wheels.
- **Read-Only Workspace Readiness Auditor (`conv-mesh-hook audit`)**: Scores
  any repository from 0 to 100 across 8 checks, auto-detects stacks and IDEs,
  prints tailored setup commands, and supports CI gating via `--min-score N`.
- **6-Family Local Optimization Telemetry (`conv-mesh-hook metrics`)**: Adds
  zero-fast-path-overhead slow-path counters, hot-file contention leaderboard,
  opt-in bounded latency ring (`[metrics] profile = "full"`), pure-stdlib
  `json`, `markdown`, `prometheus`, and `otel` exporters, and an upgraded
  4th `Metrics` panel in the MCP App UI.
- **2 New Stack Presets**: Added `go-service` and `polyglot-ml` presets
  (8 presets total).
- **Opt-In Local A2A Bridge (`CONV_MESH_ENABLE_A2A_BRIDGE=1`)**: Local Agent
  Card generation (`conv-mesh-hook a2a-card`), gated MCP resource
  `a2a://conv-mesh/agent-card.json`, and lossless mailbox <-> A2A Task
  translators.
- **Opt-In Lazy AST Symbol Advisories (`[hooks] symbol_advisory = true`)**:
  Pure-stdlib Python AST and Rust/TS/JS/Go/C++ regex overlap vs. disjoint
  symbol collision diagnostics with zero import overhead when disabled.
- **Reproducible 4-Axis Benchmark Harness & Community Docs**: Added
  `benchmarks/run_benchmarks.py`, `CITATION.cff`, 3 `docs/` guides, CI workflow
  template, and OSS governance files (`CONTRIBUTING.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`).

### Changed
- Relicensed standalone package to Apache License, Version 2.0 (`Apache-2.0`).

## 1.0.0

- Initial pure-stdlib release: SQLite WAL and opt-in NATS JetStream backend,
  depth-1 hierarchical compute slots (`EXCLUSIVE_DRAIN`, `TAINTED_RECOVERY`),
  lockfile SHA-256 OCC, serialized `git merge-tree --write-tree` worktree merge
  queue, read-only `?mode=ro` peer mailbox, 11-tool bidirectional MCP server,
  and 4-panel MCP App UI.
