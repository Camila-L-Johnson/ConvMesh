# Changelog

All notable changes to `conv-mesh` are documented in this file.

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
