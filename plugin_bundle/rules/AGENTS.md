# Conv Mesh Coordination Rules

1. **Compute Slots**: Claim shared compute slots (`mesh_claim_slot` or `mesh_wait_slot`) before heavy builds, tests, or containers; release on completion. Never bypass `TAINTED_RECOVERY` or `PARENT_DRAIN_IN_PROGRESS`.
2. **Lockfiles & Parallel Edits**: Lockfiles (`Cargo.lock`, `package-lock.json`, `uv.lock`) enforce hard-exclusive SHA-256 OCC (`mesh_claim_manifest`). Use Git worktrees (`mesh_worktree`) for parallel multi-file edits.
3. **Worktree Merges**: Merge branches via `mesh_worktree(action="enqueue_merge")`, which serializes `git merge-tree --write-tree` and runs trusted verification before updating the base branch.
4. **Peer Mailbox**: Poll `mesh_poll_inbox` before asking peers (`mesh_ask_peer`); target active top-level sessions or `*`, and answer open items via `mesh_answer_peer`.
5. **Trust**: Repo `.conv_mesh.toml` is passive metadata; pin trusted repos via `conv-mesh-hook trust add`.
