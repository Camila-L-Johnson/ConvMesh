# Ecosystem & When to Use Another Tool

`conv-mesh` is designed as a small, composable local concurrency layer that
runs underneath coding agents, IDE harnesses, and orchestrators rather than
replacing them. Multi-agent coding infrastructure is growing rapidly, and we
believe honest tool routing serves the community best.

## Where `conv-mesh` Fits

| Layer | Examples | Role |
| :--- | :--- | :--- |
| **Coding Agents & IDEs** | Claude Code, Cursor, Codex CLI, Gemini CLI, Goose, VS Code, Windsurf, Zed, Cline, Aider | Prompting, code generation, tool invocation |
| **Agent Protocols** | Model Context Protocol (MCP), Agent2Agent (A2A) | Standard tool, resource, and task envelopes |
| **Local Concurrency Plane** | **`conv-mesh`** | Compute slot locks, lockfile SHA-256 OCC, serialized Git worktree merges, hardware taint gating, zero-gossip peer mailbox |
| **Version Control & Compute** | Git 2.38+ worktrees, SQLite WAL, optional NATS JetStream, local GPUs | Physical files, refs, and hardware execution |

## Honest Routing: When to Use Another Tool

If your primary requirement matches one of the rows below, we actively
recommend using that specialist tool (alone or paired with `conv-mesh`):

| If Your Primary Need Is... | Recommended Tool | Why & How It Composes With `conv-mesh` |
| :--- | :--- | :--- |
| **OS kernel sandbox (Seatbelt/bwrap), Copy-on-Write shadow workspaces, and L7 API secret proxy on macOS/Linux** | **`Aegis OS`** (`arXiv:2611.08516`) | Compiled Rust runtime solving confirmation fatigue and credential exfiltration on macOS/Linux. Use `Aegis OS` for kernel confinement; pair `conv-mesh` when you also need Windows/WSL2, GPU/VRAM taint slots, or verified prompt-cache hook hygiene. |
| **Planner-declared `ChangeIntent` scopes with a strict Linux broker** | **`Claim Plane`** (`arXiv:2607.21909`) | Strong pre-write authority model for planned multi-agent runs on Linux. Use `Claim Plane` when a central planner emits region intents; use `conv-mesh` for planner-free mixed-IDE sessions across Windows, macOS, and Linux. |
| **High-throughput Rust MCP + REST agent mailbox with Git audit trails and `pre-commit` guard** | **`mcp_agent_mail_rust`** | Mature compiled Rust daemon with FTS5 search and Git archive. Use it when you want a persistent Rust mail daemon; use `conv-mesh` for zero-dependency Python, synchronous `PreToolUse` IDE hooks, hierarchical GPU taint slots, and Lean 4 proofs. |
| **Visual desktop or Kanban launcher for Git worktrees and agent terminals** | **`Superset`**, **`Nimbalyst`**, **`claude-squad`**, or **`worktree-mcp`** | Strong UI/TUI ergonomics for managing parallel agent panes. Run `conv-mesh` underneath them to add SQLite OCC, hierarchical hardware slots, and prompt-cache-safe hooks. |
| **Live CRDT collaborative editing inside a shared file buffer** | **`AgentRoom`** (`arXiv:2608.23740`) / **`CodeCRDT`** (`arXiv:2510.18893`) | Purpose-built for concurrent text merging inside one shared buffer rather than strict worktree and lease serialization. |
| **Centralized greenfield repo synthesis from upfront specs** | **`CAID`** (`arXiv:2603.21489`) / **`AECP`** (`arXiv:2610.06481`) | Purpose-built leader-worker pipelines with contract artifacts and automated dependency graphs. |
| **Zero-dependency, cross-OS (Windows, macOS, Linux, WSL2) multi-IDE concurrency, GPU/VM taint gating, KV-cache-safe hooks, SHA-256 repo trust pinning, and Lean 4 proofs** | **`conv-mesh`** | Built for mixed-IDE sessions sharing one workstation with zero daemons, Docker, or telemetry. Companion Lean 4 proofs and paper live in [ConvMeshFormal](https://github.com/Camila-L-Johnson/ConvMeshFormal) ([interactive blueprint](https://camila-l-johnson.github.io/ConvMeshFormal/)). |

## Complementary Workflows

- **With Worktree Managers & Git GUIs**: Use any UI to inspect branches while
  routing parallel merges through `conv-mesh` so `git merge-tree --write-tree`
  verification and atomic ref updates stay serialized.
- **With Multi-Agent Orchestrators**: Orchestrators manage task decomposition
  and subagent graphs; `conv-mesh` prevents subagents from clobbering shared
  lockfiles, oversubscribing GPUs, or breaking prompt prefix caches.
- **With Mixed IDE Sessions**: Run one session in Claude Code, a second in
  Cursor, and a third in Codex CLI against the same repository -- all three
  coordinate through the same `.git/conv-mesh/mesh.db` WAL database.
- **With Local A2A Consumers**: Opt into `CONV_MESH_ENABLE_A2A_BRIDGE=1` to
  publish a local `stdio://conv-mesh-mcp` Agent Card and translate mailbox
  messages into A2A Task envelopes without exposing network ports or raw local
  filesystem paths.

## Adding a New IDE Adapter

1. Capture a scrubbed wire payload skeleton via `conv-mesh-hook support-bundle .`
   or test directly against `conv_mesh.hooks.wire_adapter`.
2. Open an issue using the `IDE Adapter Request` template on [GitHub Issues](https://github.com/Camila-L-Johnson/ConvMesh/issues).
3. Submit a pull request (signed off with `git commit -s`) adding schema
   detection, non-destructive config merge in `ide_installers.py`, and tests.
