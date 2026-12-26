---
name: conv-mesh-perf-triage
description: >-
  Diagnose multi-agent bottlenecks using the 6 local optimization metric
  families (KV-cache hygiene, hook latency, hot-file collisions, VRAM taints,
  mailbox RTT, and trust posture) and tune .conv_mesh.toml.
---

# Conv Mesh Performance & Optimization Triage

Use this skill when parallel sessions feel slow, hit frequent denials, burn
extra input tokens, or suffer repeated merge conflicts.

## 1. Collect Local Optimization Metrics

Inspect live metrics read-only directly via `mesh_status` (`metrics.optimization`)
or open the Metrics tab in the 4-panel dashboard (`mesh_open_panel`).

If you also install the optional CLI (`pipx install conv-mesh`), you can export
markdown, JSON, Prometheus, or OpenTelemetry reports and pin repo trust:

```sh
conv-mesh-hook metrics . --format markdown
conv-mesh-hook metrics . --format json
conv-mesh-hook metrics . --format prometheus
conv-mesh-hook metrics . --format otel
conv-mesh-hook trust add .
```

## 2. Diagnose by Metric Family

| Metric Family | Warning Signal | Concrete `.conv_mesh.toml` / Workflow Action |
| :--- | :--- | :--- |
| **1. Token & KV-Cache** | `prefix_preserved_turns_pct < 90%` or high `est_injected_tokens` | Ensure dynamic hook gossip is off; answer open mailbox asks promptly so wakeup notices clear; reduce shared-file collisions. |
| **2. Hook & Queue Latency** | `hook_pretool_p95_ms > 75 ms` or high `slot_denials_total` | Switch hooks from Profile B wrappers to Profile A `-I -S -O`; split overly broad `[[hooks.command_rules]]` into finer slots. |
| **3. Collisions & Merges** | Repeated hits in `top_hotspots` or `merge_pass_rate_pct < 85%` | Move parallel edits to linked worktrees (`conv-mesh-worktree-flow`); enable `[hooks] symbol_advisory = true` to separate disjoint symbol edits. |
| **4. Hardware Resilience** | `tainted_events_total > 0` or `stale_pids_reaped` rising | Enable `CONV_MESH_GPU_PROBE=auto`, inspect leaky test/training scripts, and verify child processes clean up VRAM on exit. |
| **5. Parallelism & Mailbox** | High `mailbox_rtt_p50_ms` or low `mailbox_answered_ratio_pct` | Target live top-level peer CIDs from `mesh_status` instead of stale sessions; keep asks concise and actionable. |
| **6. Trust & Safety** | `untrusted_ignored_keys > 0` when verify commands expected | Review `.conv_mesh.toml` and pin its digest with `conv-mesh-hook trust add .`. |

## 3. Choosing a Metrics Profile

Configure `[metrics]` in `.conv_mesh.toml` (or `CONV_MESH_METRICS_PROFILE`):

- `minimal` (default): slow-path counters and hot-file leaderboard only (zero
  extra writes on steady-state reads).
- `finops`: emphasizes KV-cache preservation and estimated injected tokens.
- `hardware`: emphasizes VRAM/RAM headroom and slot contention.
- `full`: adds a bounded 256-sample rolling latency ring for `P50 / P95` hook
  and wait profiling.
