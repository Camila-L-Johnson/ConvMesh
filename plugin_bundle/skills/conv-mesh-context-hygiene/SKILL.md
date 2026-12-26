---
name: conv-mesh-context-hygiene
description: >-
  Preserve LLM prompt prefix KV-caches and minimize token waste across parallel
  agent sessions using targeted reads, compact test output, and progressive
  disclosure.
---

# Conv Mesh Context & KV-Cache Hygiene

Long multi-agent coding sessions lose speed and multiply token costs when
dynamic context mutates on every turn or verbose command dumps flood history.
Apply these model-agnostic habits in every IDE.

## 1. Protect the Prompt Prefix Cache

- **Keep always-loaded rules small**: Keep root instruction files (`AGENTS.md`,
  `CLAUDE.md`, `GEMINI.md`, `.cursor/rules/*.mdc`) compact (`<= 4 KB` ideal,
  hard ceiling `< 8 KB`). Put deep procedures into on-demand `SKILL.md` files.
- **Zero per-turn gossip**: Never inject timestamps, live peer tables, or
  changing metrics into `PreToolUse` stdout on every turn. Rely on `conv-mesh`
  unread-once `.mailbox_open` wakeups and pull `mesh_status` only when needed.
- **Avoid mid-session stall expiration**: Delegate builds, training runs, or
  test suites expected to exceed 3-4 minutes to a thin background worker or
  separate session so the main session prompt cache does not expire idle.

## 2. Read and Test With Bounded Output

- **Targeted slices over full-file dumps**: Read only the relevant symbol or
  line range (`StartLine`/`EndLine` or AST symbol search) on files over 400
  lines.
- **Compact test runners by default**: Prefer quiet flags (`pytest -q --tb=short`,
  `cargo test --quiet`, `go test ./...`) and expand verbose logs only for a
  specific failing test case.
- **Spill large stdout to scratch files**: Redirect multi-megabyte build logs
  to a temporary file and inspect only the first error and summary lines.

## 3. Measure Context Discipline

Inspect your session's KV-cache preservation and estimated injected hook context
directly with `mesh_status` or the Metrics tab of the 4-panel dashboard
(`mesh_open_panel`).

If you also install the optional CLI (`pipx install conv-mesh`), you can run
terminal reports and prompt-budget audits:

```sh
conv-mesh-hook metrics . --format markdown
conv-mesh-hook audit .
```

Target `prefix_preserved_turns_pct >= 90%` on steady-state sessions and keep
`instruction_prompt_budget` green.
