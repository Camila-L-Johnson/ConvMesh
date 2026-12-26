---
name: conv-mesh-safe-handoff
description: >-
  Hand off work cleanly between parallel conversations, subagents, or different
  IDEs using verified Git worktree state and structured peer mailbox messages.
---

# Conv Mesh Cross-Session & Cross-IDE Safe Handoff

Use this skill when transferring an in-progress task from one conversation tab
or IDE (for example Claude Code, Gemini CLI, Cursor, Codex, or VS Code) to
another session without losing state or leaving dangling locks.

## 1. Pre-Handoff Checklist

Before handing off a task:

1. **Release held compute slots**: Call `mesh_claim_slot(action="release", ...)`
   and confirm the slot returns to `CLEAN_FREE` (not `TAINTED_RECOVERY`).
2. **Release explicit manifest locks**: Release any held lockfile claims via
   `mesh_claim_manifest(action="release", ...)` once writes are committed.
3. **Leave Git state unambiguous**:
   - Record the exact branch name, worktree path (if linked), and latest
     commit SHA (`git rev-parse --short HEAD`).
   - Run `git status --short` and state explicitly whether any files remain
     uncommitted.
4. **Answer pending inbox items**: Poll `mesh_poll_inbox` and resolve any
   `OPEN` asks directed to your session before closing.

## 2. Structured Handoff Payload

Send a concise, self-contained summary via `mesh_ask_peer` (targeting a live
peer CID from `mesh_status`, or `*` for the next available session):

```text
Subject: Handoff <branch_or_feature> (<short_sha>)
Body:
- Scope completed: <1-2 lines with exact file paths>
- Verified commands: <exact test/build command and pass/fail count>
- Remaining work: <ordered next 1-3 steps>
- Active worktree / branch: <branch_name> @ <short_sha> (clean|dirty)
- Open risks or blockers: <none or concrete detail>
```

## 3. Optional Local A2A Interop

When handing off to an Agent2Agent (A2A) aware local tool with
`CONV_MESH_ENABLE_A2A_BRIDGE=1`, read the MCP resource
`a2a://conv-mesh/agent-card.json` directly (or generate it from the optional
`pipx install conv-mesh` CLI via `conv-mesh-hook a2a-card .`) and translate
mailbox handoff entries losslessly using `mailbox_message_to_a2a_task()` and
`a2a_task_to_mailbox_ask()`.

## 4. Receiving a Handoff

The receiving session should:
1. Read `mesh_poll_inbox` and acknowledge the handoff with `mesh_answer_peer`.
2. Run `git status --short` and `mesh_status` to verify the branch SHA and
   ensure no tainted slots or stale file leases block execution.
