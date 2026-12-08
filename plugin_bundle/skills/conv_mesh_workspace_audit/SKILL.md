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

Execute the read-only workspace audit (never modifies repository files):

```sh
conv-mesh-hook audit . --markdown
```

For CI pipelines, enforce a minimum readiness score:

```sh
conv-mesh-hook audit . --min-score 75
```

## 2. Interpret the 8 Readiness Checks

| Check | What It Flags | Recommended Fix |
| :--- | :--- | :--- |
| `git_worktree_readiness` | Git `< 2.38`, non-Git root, or dirty exclude state | Upgrade Git `>= 2.38` and initialize inside a Git repo. |
| `config_and_preset_alignment` | Missing `.conv_mesh.toml` or rules missing detected stacks | Run `conv-mesh-hook init . --preset <recommended>`. |
| `lockfile_occ_coverage` | Repo lockfiles or generated manifests unprotected | Add custom manifests under `[manifests] extra_paths`. |
| `instruction_prompt_budget` | Always-loaded rule files `> 8 KB` (or `> 24 KB` truncation risk) | Move long reference guides into progressive-disclosure `SKILL.md` files. |
| `hook_startup_profile` | Hooks missing or running slow wrappers instead of `-I -S -O` | Wire Profile A `-I -S -O` or `conv-mesh-hook init . --ide auto`. |
| `hardware_gpu_guard` | Local GPU CLI detected without `health_gated` GPU slot | Add GPU slot to `[slots.health_gated]` and set `CONV_MESH_GPU_PROBE=auto`. |
| `trust_boundary_posture` | Untrusted ignored Tier-B keys or active tainted slots | Run `conv-mesh-hook trust add .` after reviewing `.conv_mesh.toml`. |
| `ide_and_skill_readiness` | Detected IDEs missing hook/MCP configs or universal skills | Run `conv-mesh-hook init . --ide auto --with-skills`. |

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

Profile A plugin fallback (without `conv-mesh-hook` on `PATH`): substitute
`python -I -S -O "$PLUGIN_ROOT/hooks/run_hook.py"` for `conv-mesh-hook` on any
`audit`, `init`, `doctor`, or `trust` command above.
