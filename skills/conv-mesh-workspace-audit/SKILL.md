---
name: conv-mesh-workspace-audit
description: >-
  Audit a repository for multi-agent readiness (0-100 score), detect workspace
  anti-patterns, and bootstrap an optimized conv-mesh configuration.
---

# Conv Mesh Workspace Readiness Auditor

Use this skill when onboarding a new repository or diagnosing why parallel
coding sessions suffer from file conflicts, slow hooks, prompt truncation, or
hardware contention.

## 1. Run Read-Only Diagnostics First

Marketplace plugin users can inspect live readiness, hotspots, and trust posture
directly with `mesh_status` and `mesh_open_panel`. For the offline 0-100 CLI
scorer (`audit`, `init`, `doctor`), install the optional `pipx install conv-mesh`
CLI package and run read-only diagnostics (never modifies repository files):

```sh
conv-mesh-hook audit . --markdown --explain
```

Save a baseline and compare Pre-Test vs. Post-Test after setup (or enforce a CI
gate with `--min-score 75`):

```sh
conv-mesh-hook audit . --json --out before.json
conv-mesh-hook audit . --compare before.json --markdown
conv-mesh-hook audit . --min-score 75
```

## 2. Interpret the 8 Readiness Checks

| Check | What It Flags | Recommended Fix |
| :--- | :--- | :--- |
| `git_worktree_readiness` | Git `< 2.38`, non-Git root, or dirty exclude state | Upgrade Git `>= 2.38` and initialize inside a Git repo. |
| `config_and_preset_alignment` | Missing `.conv_mesh.toml` or rules missing detected stacks | Run `conv-mesh-hook init . --preset <recommended>`. |
| `lockfile_occ_coverage` | Repo lockfiles or generated manifests unprotected | Add custom manifests under `[manifests] extra_paths`. |
| `instruction_prompt_budget` | Always-loaded rule files `> 8 KB` (or `> 24 KB` truncation risk) | Move long reference guides into progressive-disclosure `SKILL.md` files. |
| `hook_startup_profile` | Hooks missing or Profile B CLI (`7/10`) vs. Profile A `-I -S -O` (`10/10`); N/A (`10/10`) on Tier 2 MCP-only IDEs | Wire `init . --ide auto` or Profile A ZIP (`+3` optional). |
| `hardware_gpu_guard` | GPU CLI without `health_gated` (`2/10`) or unset `CONV_MESH_GPU_PROBE` (`6/10`) | Add `[slots.health_gated]` and set `CONV_MESH_GPU_PROBE=auto` (`+4` optional). |
| `trust_boundary_posture` | Untrusted ignored Tier-B keys or active tainted slots | Run `conv-mesh-hook trust add .` after reviewing `.conv_mesh.toml`. |
| `ide_and_skill_readiness` | Detected IDEs missing hook/MCP configs or universal skills | Run `conv-mesh-hook init . --ide auto --with-skills`. |

Note: `audit` is strictly repo-hermetic (Goose global `~/.config/goose/config.yaml` is outside the repo). On Tier 3 terminal-only repos, `conv-mesh-hook` shares `.git/conv-mesh/mesh.db` manually while auto-guards need Tier 1 hooks or Tier 2 MCP.

## 3. Apply Recommended Setup Safely

1. Preview planned config and skill merges without touching disk:
   ```sh
   conv-mesh-hook init . --preset <preset> --ide auto --with-skills --dry-run
   ```
2. Apply non-destructively (preserves existing user hooks, MCP servers, and
   rule text outside `conv-mesh` markers):
   ```sh
   conv-mesh-hook init . --preset <preset> --ide auto --with-skills
   ```
3. Verify environment readiness with `conv-mesh-hook doctor .` and re-run
   `conv-mesh-hook audit . --markdown` to confirm score improvement.
