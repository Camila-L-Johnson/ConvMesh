# conv-mesh

[![conv-mesh CI](https://github.com/Camila-L-Johnson/ConvMesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Camila-L-Johnson/ConvMesh/actions/workflows/ci.yml)
-- [License: Apache-2.0](LICENSE) | [Python 3.11+](pyproject.toml) | [Formal Verification & Paper](https://github.com/Camila-L-Johnson/ConvMeshFormal) | [Proof Blueprint](https://camila-l-johnson.github.io/ConvMeshFormal/) | [Ecosystem](ECOSYSTEM.md)

Pure-stdlib Python 3.11+ local concurrency plane, cross-IDE lifecycle hook
harness, and bidirectional MCP server for running parallel AI coding agents
safely on the same machine -- regardless of IDE or model provider.

- **Repository:** [Camila-L-Johnson/ConvMesh](https://github.com/Camila-L-Johnson/ConvMesh)
- **Formal Proofs & Paper (`ConvMeshSpec`):** [Camila-L-Johnson/ConvMeshFormal](https://github.com/Camila-L-Johnson/ConvMeshFormal) | [Interactive Proof Blueprint](https://camila-l-johnson.github.io/ConvMeshFormal/)
- **Questions, Bug Reports & Security:** [GitHub Discussions](https://github.com/Camila-L-Johnson/ConvMesh/discussions) | [GitHub Issues](https://github.com/Camila-L-Johnson/ConvMesh/issues) | [Private Vulnerability Reporting](https://github.com/Camila-L-Johnson/ConvMesh/security/advisories/new)

## Why This Exists

Running 2 to 8 parallel coding sessions in the same repository breaks in four
predictable ways without a local concurrency plane:

```text
[Tab A] runs `cargo add serde`    --> rewrites Cargo.lock (clobbers Tab B's lockfile edit)
[Tab B] starts GPU test suite     --> collides with Tab A's training job (OOM + leaked VRAM)
[Tab C] merges branch onto main   --> races with Tab A's dirty index (corrupted ref state)
[Hooks] inject live peer status   --> mutates prompt prefix every turn (0% KV-cache reuse)
```

`conv-mesh` sits underneath IDE harnesses, MCP servers, and Agent2Agent (A2A)
workflows to enforce local mutual exclusion, optimistic concurrency control
(OCC), serialized Git worktree merges, hardware health gating, and zero-gossip
peer messaging in a single zero-dependency Python package.

## Installation

Choose either Profile A (zero-install plugin bundle with `-I -S -O` hook speed)
or Profile B (standard Python package install):

### Profile A: Standalone Plugin ZIP (Fastest Hook Startup)

Download `conv-mesh-plugin-win.zip` (Windows) or `conv-mesh-plugin-unix.zip`
(macOS/Linux) and `SHA256SUMS.txt` from
[GitHub Releases](https://github.com/Camila-L-Johnson/ConvMesh/releases), or
build locally from source:

```sh
python scripts/build_plugin_zips.py --out-dir dist_plugins --verify
```

Each Profile A ZIP vendors `conv_mesh`, `assets/logo.svg`, `SECURITY.md`,
`CHANGELOG.md`, `SUPPORT.md`, and OS-specific `hooks.json` / `mcp_config.json`.

### Profile B: Standard Python Package (`pip` / `pipx` / `uv`)

```sh
python -m pip install --no-deps conv-mesh
# or isolated CLI install:
pipx install conv-mesh
uv tool install conv-mesh
```

Install from source (zero third-party runtime dependencies):

```sh
git clone https://github.com/Camila-L-Johnson/ConvMesh.git
cd ConvMesh
python -m pip install --no-deps .
```

## Architecture

```text
 +-------------------------------------------------------------------------+
 |  IDE & CLI Hosts (Model-Agnostic)                                       |
 |  Claude Code | Gemini CLI | Cursor | Codex | Goose | VS Code | Others   |
 +------------------------------------+------------------------------------+
                                      |
             +------------------------+------------------------+
             v                                                 v
 +-----------------------+                         +-----------------------+
 | Lifecycle Hook Wire   |                         | Bidirectional MCP     |
 | Adapter (-I -S -O)    |                         | Server (11 Tools + UI)|
 | PreTool / PostTool    |                         | + Opt-In A2A Bridge   |
 +-----------+-----------+                         +-----------+-----------+
             |                                                 |
             +------------------------+------------------------+
                                      v
 +-------------------------------------------------------------------------+
 |  conv-mesh Coordination Core (SQLite WAL ?mode=ro or Opt-In NATS KV)    |
 |  - Compute Slots & Depth-1 Drain Hierarchies (monotonic fencing tokens) |
 |  - Lockfile SHA-256 OCC + Advisory File Leases (+ opt-in AST symbols)   |
 |  - Serialized `git merge-tree --write-tree` Worktree Merge Queue        |
 |  - Unread-Once Peer Mailbox (zero per-turn gossip context injection)    |
 |  - Health-Gated Recovery (`TAINTED_RECOVERY` blocks cascading crashes)  |
 +-------------------------------------------------------------------------+
```

## Comparison With Existing Approaches

| Capability | Raw Git Worktrees | Advisory Prompt Hooks | `conv-mesh` v1.1 |
| :--- | :--- | :--- | :--- |
| Worktree isolation & serialized `merge-tree` queue | Manual only | None | Built-in CAS queue |
| Lockfile SHA-256 OCC (`Cargo.lock`, `package-lock.json`, ...) | None | Soft warnings | Hard-exclusive OCC |
| GPU / compute slot leases + depth-1 `EXCLUSIVE_DRAIN` | None | None | Built-in + FIFO wait |
| Post-crash VRAM leak containment (`TAINTED_RECOVERY`) | None | None | Health-gated blocks |
| Dead-process stale-PID automatic fencing recovery | None | None | Monotonic token reap |
| Prompt KV-cache preservation (zero dynamic gossip) | N/A | Breaks prefix cache | Unread-once wakeup |
| Two-tier SHA-256 trust-pinned repository config | N/A | Often auto-executes | Explicit trust pin |
| Opt-in local A2A Agent Card & AST symbol advisories | None | Partial / heavy deps | Pure Python stdlib |
| Runtime dependencies | Git | Often Node/SDK/Docker | Zero (Python 3.11+) |

## Verified 4-Axis Benchmarks

Measured with `python benchmarks/run_benchmarks.py --markdown` (`n=50`
interleaved trials, `5` warmup trials discarded) on Windows AMD64 (12 CPUs,
Python 3.13.13, pure-stdlib SQLite WAL, isolated temporary Git repositories):

| Benchmark Axis | Metric | `conv-mesh` (Measured) | Baseline / Unguarded |
| :--- | :--- | :--- | :--- |
| 1. Hook Cold Start | PreToolUse P50 / P95 / P99 (`-I -S -O`, `n=50`) | 48.687 ms / 53.648 ms / 55.541 ms (in-proc 1.424 ms) | 54.643 ms P50 default Python (10.9% startup reduction) |
| 2a. Lockfile OCC (`N=2..32`) | Split-brain / lost writes | 0 across `N=2..32` (1,031.665 ms wall @ `N=32`) | 57 lost updates across unguarded waves |
| 2b. Drain & Worktrees (`wait+merge`) | Drain violations / Parallel merges | 0 violations; 4/4 merges (1,927.452 ms avg / 3,060.979 ms total); stale PID reaped in 17.001 ms | Uncoordinated shared tree / stale lockfile |
| 3. KV-Cache Hygiene | Prefix-preserved turns (20 turns) | 95.0% preserved (32.0 est. tokens; 1 unread-once ask) | 0.0% preserved (1,465.0 est. tokens; 97.82% reduction) |
| 4. Fault Containment | Cascading jobs blocked on VRAM leak | 8/8 blocked (100.0%; premature clear rejected; recovered after clean check) | 0/8 blocked (0.0% containment) |

Reproduce all four axes locally (creates and cleans up isolated temp dirs):

```sh
python benchmarks/run_benchmarks.py --markdown
python benchmarks/run_benchmarks.py --quick --out-json bench_report.json
```

## 3-Command Cross-IDE Quick Start

Run the read-only workspace readiness auditor first (`0-100` score + tailored
recommendation), bootstrap `.conv_mesh.toml` with non-destructive IDE configs
and universal skills, and verify diagnostics:

```sh
conv-mesh-hook audit . --markdown
conv-mesh-hook init . --preset multi-agent --ide auto --with-skills
conv-mesh-hook doctor .
```

Inspect supported presets, IDE targets, or local optimization metrics:

```sh
conv-mesh-hook init --list-presets
conv-mesh-hook init --list-ides
conv-mesh-hook init . --ide all --with-skills --dry-run
conv-mesh-hook metrics . --format markdown
```

- **8 Stack Presets (`--preset`)**: `default`, `python-gpu`, `rust-cargo`,
  `node-monorepo`, `docker-compose`, `go-service`, `polyglot-ml`, `multi-agent`.
- **8 IDE Targets (`--ide`)**: `antigravity`, `claude-code`, `gemini-cli`,
  `cursor`, `codex`, `goose`, `vscode`, `generic` (Windsurf, Zed, Cline,
  Roo Code, JetBrains, Neovim, Aider), plus `auto` and `all`.
- **6 Universal Skills (`--with-skills`)**: `conv-mesh`,
  `conv-mesh-worktree-flow`, `conv-mesh-workspace-audit`,
  `conv-mesh-perf-triage`, `conv-mesh-context-hygiene`, and
  `conv-mesh-safe-handoff` (progressive-disclosure `SKILL.md` files for open
  skill hosts plus compact `<= 1,000`-char delimited rule blocks for Cursor,
  VS Code, and Goose).
- **CI Readiness Gate**: Enforce workspace health in CI with
  `conv-mesh-hook audit . --min-score 75` (sample workflow in
  `docs/ci_workspace_audit.yml`).
- **Local Optimization Metrics (`--metrics`)**: Choose
  `off | minimal | finops | hardware | full` (`minimal` default keeps zero
  extra writes on steady-state reads) and export locally in `json`, `markdown`,
  `prometheus`, or `otel` format (`conv-mesh-hook metrics --format prometheus`).
- **Explicit Trust Pinning**: Authorize executable `verify_commands`, custom
  providers, or storage/NATS overrides via `conv-mesh-hook trust add .`.

## Core Capabilities

- **Compute Slots & Depth-1 Hierarchies**: Node-prefixed resource locks
  (`<node>:<slot>`) with `EXCLUSIVE`, `SHARED_PARENT`, and `EXCLUSIVE_DRAIN`
  modes, FIFO waiter queues, monotonic fencing tokens, and live-PID external
  release protection.
- **Worktree-Scoped File Leases & Lockfile OCC**: Non-blocking collision
  notices for normal source files paired with hard-exclusive SHA-256 OCC
  protection for lockfiles (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`,
  `yarn.lock`, `uv.lock`, `poetry.lock`, `go.sum`, `Gemfile.lock`,
  `composer.lock`, `flake.lock`).
- **Git Worktree Merge Queue**: Linked worktree creation, serialized
  `git merge-tree --write-tree` (`Git >= 2.38`) conflict detection and
  verification, and atomic compare-and-swap ref advancement.
- **Zero-Gossip Peer Mailbox**: Direct and broadcast Q&A messages across active
  agent sessions using read-only SQLite snapshots (`?mode=ro`) or opt-in
  pure-stdlib NATS JetStream, paired with an unread-once `.mailbox_open` wakeup
  sidecar so prompt prefix caches stay intact on idle turns.
- **Opt-In GPU Health Checks**: Enable pure-stdlib VRAM baseline tracking with
  `CONV_MESH_GPU_PROBE=auto|nvidia|amd|rocm` (or
  `conv_mesh.health:AutoGpuHealthProvider`). Leaked VRAM transitions the slot
  to `TAINTED_RECOVERY` and blocks subsequent peers until a clean health check
  clears the fault.
- **Two-Tier Trust-Bounded Config**: Passive repository `.conv_mesh.toml`
  settings work safely out of the box on untrusted clones, while executable
  `verify_commands`, custom providers, and storage/transport overrides require
  an explicit user SHA-256 pin in `$PLUGIN_DATA/trusted_repos.toml`
  (`conv-mesh-hook trust add .`).

## Opt-In v1.1 Extensions (Off by Default, Zero Cold-Start Impact)

### Local Agent2Agent (A2A) Bridge

Set `CONV_MESH_ENABLE_A2A_BRIDGE=1` to enable local A2A interoperability
without opening network sockets or leaking local filesystem paths:

```sh
CONV_MESH_ENABLE_A2A_BRIDGE=1 conv-mesh-hook a2a-card .
```

- Exposes a read-only MCP resource `a2a://conv-mesh/agent-card.json` reflecting
  live mesh slots, active peers, and `stdio://conv-mesh-mcp` transport metadata.
- Provides lossless `mailbox_message_to_a2a_task()` and
  `a2a_task_to_mailbox_ask()` translators in `conv_mesh.a2a_bridge`.

### Lazy Pure-Stdlib AST Symbol-Overlap Advisories

Enable symbol-level collision diagnostics via `CONV_MESH_ENABLE_SYMBOL_ADVISORY=1`
or in `.conv_mesh.toml`:

```toml
[hooks]
symbol_advisory = true
```

When disabled (default), neither `symbol_advisory.py` nor Python's `ast` module
is imported on the hook fast path. When enabled, parallel edits to the same
file report whether peers touch overlapping functions/classes
(`[CONV_MESH_SYMBOL_OVERLAP]`) or disjoint symbols
(`[CONV_MESH_SYMBOL_DISJOINT]`) across Python, Rust, TypeScript/JavaScript, Go,
and C/C++.

## Requirements

- Python 3.11 or newer (pure standard library, zero runtime dependencies)
- Git 2.38 or newer (required for `git merge-tree --write-tree` worktree merges)

## Distribution Profiles & Startup Latency

`conv-mesh` ships in two distribution profiles from the same codebase:

### Profile A: OS-Targeted Vendored Plugin Bundles (`-I -S -O`, `< 75 ms` Target)

The OS-targeted plugin archives (`conv-mesh-plugin-win.zip` and
`conv-mesh-plugin-unix.zip`) invoke Python directly with `-I -S -O`:

- Windows hooks (`hooks.json`): `py -3 -I -S -O "./hooks/run_hook.py" pretool`
- Unix/macOS hooks (`hooks.json`): `python3 -I -S -O "./hooks/run_hook.py" pretool`
- MCP server (`mcp_config.json`): `py -3 -I -S -O "${PLUGIN_ROOT}/mcp/run_server.py"` (Windows) / `python3 -I -S -O "${PLUGIN_ROOT}/mcp/run_server.py"` (Unix)

Hooks use relative `"./hooks/run_hook.py"` because plugin hosts execute hook
commands with working directory set to the plugin root without interpolating
`${PLUGIN_ROOT}` inside shell strings, whereas `mcp_config.json` expands
`${PLUGIN_ROOT}` in `args`. Skipping `site.py` (`-S`) and assertions (`-O`)
avoids `console_scripts` wrapper hops and virtual-environment overhead, keeping
cold hook startup at `48.687 ms` P50 (`53.648 ms` P95 / `55.541 ms` P99; `10.9%`
faster than `54.643 ms` default Python) on Windows AMD64.

### Profile B: Standard Python Package (`pip` / `pipx` / `uv tool`)

Installing the package exposes three CLI entrypoints:

- `conv-mesh-mcp`: Bidirectional stdio MCP server (11 tools + 4-panel UI)
- `conv-mesh-hook`: Lifecycle hook and management CLI (`pretool`, `posttool`,
  `trust`, `doctor`, `init`, `audit`, `metrics`, `support-bundle`, `a2a-card`)
- `conv-mesh-triage`: Offline `conv-mesh-diag/v1` bundle analyzer and
  `ConvMeshSpec` protocol-event trace replayer

Tradeoffs for Profile B in desktop IDE hosts:

1. **Windows `console_scripts` latency**: Entrypoint `.exe` wrappers always
   initialize `site.py` and add a launcher process hop, typically measuring
   `~78-80 ms` P50 under `cmd /c` (slower than Profile A `-S -O`).
2. **macOS / Linux GUI `PATH`**: Desktop applications launched outside a login
   shell frequently omit `~/.local/bin` from `PATH`. Configure the absolute path
   to `conv-mesh-mcp` / `conv-mesh-hook` when using Profile B in GUI hosts, or
   prefer Profile A plugin bundles.

## Documentation & Governance

- `docs/WORKSPACE_OPTIMIZATION_GUIDE.md`: Multi-agent workspace optimization playbook
- `docs/METRICS_REFERENCE.md`: 6-family local optimization metrics and Prometheus/OTel reference
- `docs/IDE_INTEGRATION_MATRIX.md`: Cross-IDE config paths, wire schemas, skills, and MCP/A2A interop
- `docs/ci_workspace_audit.yml`: Sample GitHub Actions readiness gate workflow
- `CONTRIBUTING.md`, `SECURITY.md`, `SUPPORT.md`, `GOVERNANCE.md`, `ECOSYSTEM.md`, `FUNDING.md`, `PATRONS.md`, `CHANGELOG.md`, `CODE_OF_CONDUCT.md`

## Formal Verification & Research

- Lean 4 proofs & Z3 SMT suite: [ConvMeshFormal](https://github.com/Camila-L-Johnson/ConvMeshFormal)
  ([interactive blueprint](https://camila-l-johnson.github.io/ConvMeshFormal/))
- Companion verification work: [SelfBoundingACICBF](https://github.com/Camila-L-Johnson/SelfBoundingACICBF)

## License & Citation

Licensed under the Apache License, Version 2.0 (see `LICENSE`).
For academic citation metadata (author, version, and ORCID), see `CITATION.cff`
and `.zenodo.json`.
