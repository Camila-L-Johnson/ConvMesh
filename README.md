# conv-mesh

[![conv-mesh CI](https://github.com/Camila-L-Johnson/ConvMesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Camila-L-Johnson/ConvMesh/actions/workflows/ci.yml)
[License: Apache-2.0](https://github.com/Camila-L-Johnson/ConvMesh/blob/main/LICENSE) | [Python 3.11+](https://github.com/Camila-L-Johnson/ConvMesh/blob/main/pyproject.toml) | [Formal Proofs & Paper](https://github.com/Camila-L-Johnson/ConvMeshFormal) | [Proof Blueprint](https://camila-l-johnson.github.io/ConvMeshFormal/) | [Ecosystem](https://github.com/Camila-L-Johnson/ConvMesh/blob/main/ECOSYSTEM.md)

Run 2 to 8 parallel AI coding agents on the same repository without clobbering
lockfiles, colliding on local GPUs/Docker/VMs, corrupting Git merges, or
breaking prompt KV-caches -- in a single zero-dependency Python 3.11+ package
that works across Claude Code, Cursor, Gemini CLI, Codex, VS Code, Goose, and
any MCP or hook-capable host.

```text
[Tab A] runs `cargo add serde`    --> rewrites Cargo.lock (clobbers Tab B's lockfile edit)
[Tab B] starts GPU test suite     --> collides with Tab A's training job (OOM + leaked VRAM)
[Tab C] merges branch onto main   --> races with Tab A's dirty index (corrupted ref state)
[Hooks] inject live peer status   --> mutates prefix (or churns append-only context) every turn
```

- **Repository:** [Camila-L-Johnson/ConvMesh](https://github.com/Camila-L-Johnson/ConvMesh) | **Formal Proofs (`ConvMeshSpec`):** [Camila-L-Johnson/ConvMeshFormal](https://github.com/Camila-L-Johnson/ConvMeshFormal) | [Interactive Blueprint](https://camila-l-johnson.github.io/ConvMeshFormal/)
- **Questions, Bugs & Security:** [Discussions](https://github.com/Camila-L-Johnson/ConvMesh/discussions) | [Issues](https://github.com/Camila-L-Johnson/ConvMesh/issues) | [Private Vulnerability Reporting](https://github.com/Camila-L-Johnson/ConvMesh/security/advisories/new)

## 2-Minute Quick Start (Read-Only First)

Install `conv-mesh` (zero third-party runtime dependencies), audit your repo
without modifying a single file, then wire non-destructive IDE configs and
universal skills:

```sh
pipx install conv-mesh                      # or: uv tool install conv-mesh / python -m pip install --no-deps conv-mesh
conv-mesh-hook audit . --markdown           # read-only 0-100 readiness score + tailored setup command
conv-mesh-hook init . --preset multi-agent --ide auto --with-skills --resolve-paths
conv-mesh-hook doctor .                     # verify DB, trust boundary, and IDE wiring
```

- **Universal Marketplace Bundle & Profile A Standalone Plugin ZIPs:**
  Download `conv-mesh-plugin-marketplace.zip` (universal cross-OS bundle
  requiring Node.js 18+ and Python 3.11+ on `PATH`, using zero-dependency Node
  `scripts/launch.mjs` with cached direct `sys.executable` resolution,
  zero-spawn idle `PreInvocation`/`Stop`/`PostToolUse` paths, and MCP tool
  `title`/`annotations` metadata across all 11 tools) or OS-targeted Profile A
  ZIPs (`conv-mesh-plugin-win.zip` / `conv-mesh-plugin-unix.zip`, direct
  `-I -S -O -X utf8` Python for fastest `< 75 ms` hook startup) + `SHA256SUMS.txt`
  from [GitHub Releases](https://github.com/Camila-L-Johnson/ConvMesh/releases)
  (or run `python scripts/build_plugin_zips.py --out-dir dist_plugins --stage-marketplace-dir dist_marketplace --write-checksums --verify`
  to build the ZIPs and stage a self-contained `marketplace` branch tree),
  unzip into `.agents/plugins/conv-mesh/`, and run `python ./.agents/plugins/conv-mesh/scripts/run_hook.py doctor .`.
  Hooks invoke relative `./scripts/launch.mjs` (Marketplace) or `./scripts/run_hook.py`
  (Profile A OS ZIPs) and `mcp_config.json` expands `${PLUGIN_ROOT}`; see
  `docs/IDE_INTEGRATION_MATRIX.md` for full profile and latency details.
- **From source:** `git clone https://github.com/Camila-L-Johnson/ConvMesh.git && cd ConvMesh && python -m pip install --no-deps .`

## 20-Second Live Proof (4-Beat Split-Pane Demo)

![conv-mesh split-pane live proof demo](https://github.com/Camila-L-Johnson/ConvMesh/raw/main/docs/demo_3beat.gif)

*Static pure-ASCII vector twin: [docs/demo_3beat.svg](https://github.com/Camila-L-Johnson/ConvMesh/blob/main/docs/demo_3beat.svg)*

```text
Beat 1 (audit):  conv-mesh-hook audit . --markdown  -> 47/100 (Grade D), detects rust+python+gpu -> init polyglot-ml -> 93/100 (Grade A)
Beat 2 (OCC):    [tab-a] cargo add serde -> ALLOW   | [tab-b] cargo add tokio -> DENY HARD_EXCLUSIVE_LEASE_CONFLICT + Hint
                 [tab-a] finishes -> release        | [tab-b] cargo add tokio -> ALLOW (0 clobbered lockfile bytes)
Beat 3 (taint):  [tab-a] VRAM leak -> TAINTED_RECOVERY | [tab-b] torchrun eval.py -> DENY SLOT_TAINTED_RECOVERY + clear-taint Hint
Beat 4 (clean):  clear-taint clean -> ALLOW         | status: tainted=0, split_brain=0, gossip_bytes=0, prefix=100%
```

Reproduce every line locally in an isolated temporary 3-file Git repo (never
scans or modifies your workspace; zero network calls):

```sh
python scripts/run_demo.py --verify              # guided 8-check Pre/Post walkthrough + SVG check
python scripts/run_demo.py --verify --markdown   # copy-paste Markdown Pre/Post table
python scripts/run_demo.py --verify --compact    # terse 5-line CI summary (or --json)
```

- **Why the sandbox stops at `93/100` (Grade A) instead of `100/100`:** The 7
  remaining points are optional upgrades, not errors -- `-3` because `init`
  wires Profile B CLI hooks (Profile A `-I -S -O` plugin ZIP adds `+3`), and
  `-4` because `CONV_MESH_GPU_PROBE=auto` is unset in the sandbox. Your own
  repo's baseline varies by host tier and hardware (CPU-only repos start at
  `55/100`; MCP-only IDEs such as VS Code or Codex score `10/10` on Hook Speed
  via MCP alone and can reach `100/100`).
- **PowerShell Quick Reference (Windows PowerShell 5.1+ / `pwsh`):**

```powershell
# 1. Full guided demo + SVG verify (safe temp sandbox)
python scripts/run_demo.py --verify
# 2. Copy-paste Markdown Pre/Post table
python scripts/run_demo.py --verify --markdown
# 3. Short 5-line CI summary (or raw JSON via --json)
python scripts/run_demo.py --verify --compact
# 4. Score your own repo safely (read-only + beginner glossary)
conv-mesh-hook audit . --markdown --explain
# 5. One-line Pre/Post diff on your own repo (PowerShell 5.1 safe ';')
conv-mesh-hook audit . --json --out before.json; conv-mesh-hook init . --preset auto --ide auto --with-skills --resolve-paths; conv-mesh-hook audit . --compare before.json --markdown
# 6. Enable optional live GPU leak check in this PowerShell session
$env:CONV_MESH_GPU_PROBE = "auto"; conv-mesh-hook audit . --markdown
```

## Why Not Just Native IDE Worktrees?

Native worktrees in Claude Code, Cursor, and Codex solve **source-file branch
isolation**, not shared local machine state or prompt-cache hygiene:

| Capability | Native IDE Worktrees (Claude Code, Cursor, Codex) | Advisory Prompt Hooks | `conv-mesh` v1.2.3 |
| :--- | :--- | :--- | :--- |
| Source-file branch isolation | Built-in | None | Built-in + serialized `merge-tree` CAS queue |
| Lockfile SHA-256 OCC (`Cargo.lock`, `package-lock.json`, ...) | Merge conflict after wasted run | Soft warnings | Hard-exclusive OCC + shell command interlock |
| Shared GPU / Docker / WSL2 / deploy slot leases | None (tabs still OOM each other) | None | Depth-1 `EXCLUSIVE_DRAIN` + FIFO queue |
| Post-crash VRAM leak containment (`TAINTED_RECOVERY`) | None (cascading failures) | None | Health-gated blocks + `clear-taint` gate |
| Dead-process stale-PID fencing recovery | Manual cleanup | None | Monotonic fencing token reap |
| Prompt KV-cache preservation (zero dynamic gossip) | N/A | Breaks prefix cache | Unread-once `.mailbox_open` wakeup (`0 B` idle) |
| Two-tier SHA-256 trust-pinned repo config | Per-IDE prompts | Often auto-executes | Passive safe defaults + explicit `trust add` pin |
| Cross-IDE coordination (e.g., Claude Code + Cursor + VS Code) | Siloed per IDE | Siloed per IDE | Shared local SQLite WAL / opt-in NATS KV |
| Runtime dependencies | IDE + Git | Often Node/SDK/Docker | Zero (pure stdlib Python 3.11+) |

## Honest Token Economics & 3-Command Zero-Trust Self-Audit

- **What `conv-mesh` actually saves on tokens:** Naive status-injecting hooks
  emit dynamic status every turn (`3,890 B` / `972.5` est. tokens across 20
  turns in Axis 3), invalidating KV-caches on prefix-mutating hosts (where
  fresh input tokens cost up to ~10x cached reads) or adding append-only
  tool-result context churn on tail-appending hosts. `conv-mesh` injects `0 B`
  on idle turns (`96.71%` direct hook-byte reduction) and blocks doomed
  parallel lockfile/GPU collisions before they burn retry turns. We do **not**
  claim arbitrary total-LLM-spend cuts -- the direct gain is prefix-cache
  preservation on prefix-mutating hosts, zero idle context churn, and safe
  multi-tab wall-time parallelism without rework.
- **Verify zero dependencies, zero egress, and safe untrusted defaults yourself:**

```sh
python -m pip show conv-mesh                             # confirms Requires: (empty, pure stdlib)
python -m unittest tests/test_standalone_ci.py -k network # static AST proof of zero unapproved network calls
conv-mesh-hook doctor . --json                           # confirms trusted: false default on untrusted clones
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

## Verified 4-Axis Benchmarks

Measured with `python benchmarks/run_benchmarks.py --markdown` (`n=200`
interleaved hook trials with `10` warmup discarded, `10` multi-process spawn
waves per `N=2..32`, and `3` multi-process merge waves) on Windows AMD64 (12
CPUs, Python 3.13.13, pure-stdlib SQLite WAL, isolated temporary Git repos):

| Benchmark Axis | Metric | `conv-mesh` (Measured) | Baseline / Unguarded |
| :--- | :--- | :--- | :--- |
| 1. Hook Startup | PreToolUse RO / RW OCC median (`-I -S -O`, `n=200`) | RO 63.870 ms (IQR 2.542, 95% CI [63.643, 64.106]); RW 115.097 ms; in-proc 0.543 ms | 69.993 ms default Python (8.75% RO P50 reduction) |
| 2a. Multiprocess OCC (`N=2..32`) | Split-brain / Prewarmed vs Cold (`10` waves/N) | 0 split-brain across 1,240 attempts; @ `N=32`: prewarmed 261.468 ms (IQR 19.444) / cold 464.568 ms | 570 lost updates across spawned unguarded waves |
| 2b. Drain & Worktrees (`wait+merge`) | Drain violations / Parallel merges (`3x4` procs) | 0 violations; 12/12 merges (1,842.386 ms avg / 2,895.352 ms median wave); stale PID reaped in 15.898 ms | Uncoordinated shared tree / stale lockfile |
| 3. Hook Byte Hygiene | Turn-level zero-mutation (`20` turns) | 95.0% quiet (128 B / 32.0 est. tokens; 1 unread-once ask) | 0.0% quiet (3,890 B / 972.5 est. tokens executed; 96.71% reduction) |
| 4. Fault Containment | Deterministic simulated fault-injection containment | 8/8 blocked (100.0% sim.; premature clear rejected; clean recovery `True`) | 0/8 blocked (0.0% executed `NeutralHealthProvider` control) |

Reproduce locally (creates and cleans up isolated temp dirs):

```sh
python benchmarks/run_benchmarks.py --markdown
python benchmarks/run_benchmarks.py --quick --out-json bench_report.json
```

## Terminal Operator CLI & Workspace Presets

```sh
conv-mesh-hook status . --json                 # Active slots, taints, leases, worktrees, open mailbox
conv-mesh-hook slots .                          # Inspect slot holders, waiters, and health state
conv-mesh-hook clear-taint gpu_train .          # Clear TAINTED_RECOVERY after health recovers
conv-mesh-hook release Cargo.lock . --kind manifest
conv-mesh-hook worktree create . --branch feat/x --base main
conv-mesh-hook mailbox poll . --cid <id>        # Also: mailbox ask / mailbox answer
conv-mesh-hook metrics . --format markdown      # Local 6-family metrics (json|markdown|prometheus|otel)
conv-mesh-hook audit . --min-score 75           # CI readiness gate (see docs/ci_workspace_audit.yml)
```

- **8 Stack Presets (`--preset`) + `auto`:** `auto`, `default`, `python-gpu`,
  `rust-cargo`, `node-monorepo`, `docker-compose`, `go-service`, `polyglot-ml`,
  `multi-agent` (`conv-mesh-hook init --list-presets`).
- **8 IDE Targets (`--ide`) + `auto` / `all`:** `antigravity`, `claude-code`,
  `gemini-cli`, `cursor`, `codex`, `goose`, `vscode`, `generic` (`--list-ides`).
- **6 Universal Skills (`--with-skills`):** `conv-mesh`,
  `conv-mesh-worktree-flow`, `conv-mesh-workspace-audit`,
  `conv-mesh-perf-triage`, `conv-mesh-context-hygiene`, `conv-mesh-safe-handoff`.
- **Automatic Install-Time Hardware Sync:** `conv-mesh-hook init` auto-detects
  CPU, RAM, and GPU vendor/model/VRAM via pure-stdlib probes into untracked
  `.git/conv-mesh/hardware_profile.json` and registers the node in `mesh_nodes`
  (pass `--no-hw-sync` to skip).
- **Explicit Trust Pinning:** Authorize executable `verify_commands`, custom
  providers, or storage/NATS overrides in `$PLUGIN_DATA/trusted_repos.toml` via
  `conv-mesh-hook trust add .`.

## Core Capabilities & Opt-In Extensions

- **Compute Slots & Depth-1 Hierarchies:** Node-prefixed `<node>:<slot>` locks
  with `EXCLUSIVE`, `SHARED_PARENT`, and `EXCLUSIVE_DRAIN` modes, FIFO waiters,
  monotonic fencing tokens, and live-PID external release protection.
- **Worktree-Scoped File Leases & Lockfile OCC:** Non-blocking collision notices
  for source files paired with hard-exclusive SHA-256 OCC for lockfiles
  (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`,
  `poetry.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`, `flake.lock`), plus
  shell-command lockfile interlocking (`cargo add`, `npm`/`pnpm`/`yarn`, `uv`,
  `poetry`, `go`, `bundle`, `composer`) with 1-line CLI recovery hints on deny.
- **Git Worktree Merge Queue:** Linked worktree bootstrap (`.worktreeinclude` +
  `CONV_MESH_PORT_OFFSET`), serialized `git merge-tree --write-tree` (`Git >= 2.38`),
  and atomic compare-and-swap ref advancement.
- **Zero-Gossip Peer Mailbox:** Direct and broadcast Q&A over read-only SQLite
  snapshots (`?mode=ro`) or opt-in pure-stdlib NATS JetStream, paired with an
  unread-once `.mailbox_open` wakeup sidecar.
- **Opt-In GPU Health Checks:** Machine-local
  `CONV_MESH_GPU_PROBE=auto|nvidia|amd|rocm|pdh|linux-drm|macos-iokit` (Windows
  PDH, Linux DRM sysfs, macOS IOKit `IOAccelerator` with explicit
  `UNSUPPORTED_VRAM_TELEMETRY` warning on headless VMs). Leaked VRAM transitions
  the slot to `TAINTED_RECOVERY` until a clean health check clears the fault.
- **Opt-In Local A2A Bridge (`CONV_MESH_ENABLE_A2A_BRIDGE=1`):** Read-only
  `a2a://conv-mesh/agent-card.json` MCP resource, `conv-mesh-hook a2a-card .`,
  and lossless mailbox/A2A task translators without opening network sockets.
- **Opt-In AST Symbol-Overlap Advisories (`CONV_MESH_ENABLE_SYMBOL_ADVISORY=1`):**
  Lazy pure-stdlib symbol overlap diagnostics (`[CONV_MESH_SYMBOL_OVERLAP]` /
  `[CONV_MESH_SYMBOL_DISJOINT]`) across Python, Rust, TS/JS, Go, and C/C++ with
  zero fast-path `ast` import when disabled.

## Requirements & Distribution Profiles

- **Requirements:** Python 3.11+ (zero runtime dependencies) and Git 2.38+
  (`git merge-tree --write-tree`).
- **Distribution Profiles, One Codebase:** The universal Marketplace ZIP
  (`conv-mesh-plugin-marketplace.zip`) and self-contained `marketplace` branch
  staging (`--stage-marketplace-dir`) require Node.js 18+ and Python 3.11+ on
  `PATH` and launch cross-OS via `scripts/launch.mjs` with cached direct
  `sys.executable` resolution, zero-spawn idle `PreInvocation`/`Stop`/`PostToolUse`
  hooks, and MCP tool annotations across all 11 tools; OS-targeted Profile A ZIPs
  (`conv-mesh-plugin-win.zip`, `conv-mesh-plugin-unix.zip`) run `-I -S -O -X utf8`
  directly on `./scripts/run_hook.py` (and `${PLUGIN_ROOT}/scripts/run_server.py`
  for MCP) for `63.870 ms` cold RO P50; Profile B (`pip`/`pipx`/`uv`) installs
  `conv-mesh-mcp`, `conv-mesh-hook`, and `conv-mesh-triage` (`--resolve-paths`
  handles desktop GUI `PATH` isolation). Full profile tradeoffs live in
  `docs/IDE_INTEGRATION_MATRIX.md`.

## Documentation & Governance

- `docs/IDE_INTEGRATION_MATRIX.md`: Cross-IDE config paths, wire schemas, Profile A/B startup latency, skills, and MCP/A2A interop
- `docs/WORKSPACE_OPTIMIZATION_GUIDE.md`: Multi-agent workspace optimization playbook
- `docs/METRICS_REFERENCE.md`: 6-family local optimization metrics and Prometheus/OTel reference
- `docs/ci_workspace_audit.yml`: Sample GitHub Actions readiness gate workflow
- `CONTRIBUTING.md`, `SECURITY.md`, `SUPPORT.md`, `GOVERNANCE.md`, `ECOSYSTEM.md`, `FUNDING.md`, `PATRONS.md`, `CHANGELOG.md`, `CODE_OF_CONDUCT.md`

## Formal Verification & Research

Every core concurrency guarantee (monotonic fencing, lockfile OCC
serializability, bounded clock-skew mutual exclusion, depth-1 drain isolation,
taint containment, write-ahead NATS reconciliation, merge-queue CAS, quiet-turn
hook byte accounting, and a unified four-subsystem coupled product automaton)
is machine-checked in zero-Mathlib Lean 4 (`40` primary audited declarations
within `135` source theorems across `8` domain modules, `7,516` domain / `7,694`
combined LOC, `0` `sorry`, standard axioms only), cross-checked with `29/29`
tri-query Z3 `5.1.0` SMT audits (`87` queries), and verified at runtime by a
compiled zero-Mathlib Lean 4 `trace_monitor` executable in
[ConvMeshFormal](https://github.com/Camila-L-Johnson/ConvMeshFormal)
([interactive blueprint](https://camila-l-johnson.github.io/ConvMeshFormal/)).
Companion control-barrier verification work:
[SelfBoundingACICBF](https://github.com/Camila-L-Johnson/SelfBoundingACICBF).

## License & Citation

Licensed under the Apache License, Version 2.0 (see `LICENSE`).
For academic citation metadata (author, version, and ORCID), see `CITATION.cff`
and `.zenodo.json`.
