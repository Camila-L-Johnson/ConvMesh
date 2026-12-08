# Optimization Metrics Reference

`conv-mesh` records local-only coordination telemetry inside the workspace
SQLite WAL database. Zero data leaves the machine unless you explicitly export
it via `conv-mesh-hook metrics`.

## Profiles (`[metrics] profile` or `CONV_MESH_METRICS_PROFILE`)

| Profile | Fast-Path Behavior | Best For |
| :--- | :--- | :--- |
| `off` | Telemetry recording disabled completely. | Strict minimal setups. |
| `minimal` (default) | Zero writes on steady-state silent `PreToolUse`; records slow-path safety counters and hot-file leaderboard only. | Everyday multi-agent coding (`< 75 ms` P50 target; `58.751 ms` RO P50 / `66.543 ms` P95 / `71.017 ms` P99 measured `-I -S -O`, `n=200`). |
| `finops` | Adds per-turn observation counts for exact KV-cache prefix preservation and estimated injected tokens (`chars / 4`). | Token and prompt-cache optimization. |
| `hardware` | Tracks peak VRAM deltas, minimum available RAM, and slot contention counters. | Local GPU / ML workstations. |
| `full` | Enables everything above plus a bounded 256-sample rolling ring for `hook_pretool_p50_ms` and `hook_pretool_p95_ms`. | Hook latency tuning and profiling. |

## The 6 Universal Metric Families

1. **Token & KV-Cache Hygiene (`token_kv_cache`)**:
   - `prefix_preserved_turns_pct`: percentage of observed turns without hook
     context mutation (target `>= 90%`).
   - `hook_ctx_chars_injected` and `est_injected_tokens`: total hook context
     bytes and rough `chars / 4` token estimate (explicitly labeled estimated,
     never billed provider charges).
   - `conflict_retries_prevented`: sum of lockfile OCC blocks, tainted cascade
     blocks, and AST symbol overlap alerts caught proactively.
2. **Latency & Queue Flow (`latency_and_queue`)**:
   - `hook_pretool_p50_ms` / `hook_pretool_p95_ms` (populated in `profile = "full"`).
   - `slot_claims_total`, `slot_denials_total`, `contention_ratio_pct`.
3. **Collisions & Merge Velocity (`collisions_and_merges`)**:
   - `manifest_occ_blocks`, `advisory_collisions`, `symbol_overlaps`,
     `symbol_disjoints`, `merge_pass_rate_pct`, `merge_elapsed_p50_ms`.
   - `top_hotspots`: ranked list of the most contended files in the repo.
4. **Hardware & Fault Resilience (`hardware_resilience`)**:
   - `tainted_events_total`, `tainted_cascades_blocked`, `stale_pids_reaped`,
     `peak_vram_delta_mb`, `min_ram_avail_mb`.
5. **Parallelism & Mailbox Health (`parallelism_and_mailbox`)**:
   - `mailbox_open`, `mailbox_answered`, `mailbox_answered_ratio_pct`,
     `mailbox_rtt_p50_ms`, `active_worktrees`, `effective_parallelism_hint`.
6. **Trust & Safety Posture (`trust_and_safety`)**:
   - `untrusted_ignored_keys`, `live_pid_blocks_total`,
     `verify_gate_pass_rate_pct`.

## CLI Export Formats (Pure Stdlib)

```sh
conv-mesh-hook metrics . --format json
conv-mesh-hook metrics . --format markdown
conv-mesh-hook metrics . --format prometheus
conv-mesh-hook metrics . --format otel
conv-mesh-hook metrics . --reset
```

The `prometheus` exporter emits standard `# HELP` / `# TYPE` / `conv_mesh_*`
metrics, and `otel` emits an OTLP/JSON `resourceMetrics` envelope without
requiring any third-party observability SDK.
