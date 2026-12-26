---
name: conv-mesh-worktree-flow
description: >-
  Partition parallel multi-file tasks into isolated Git worktrees, defer shared
  lockfile edits safely, and serialize merges through git merge-tree checks.
---

# Conv Mesh Parallel Worktree Workflow

Use this workflow whenever two or more parallel sessions edit code in the same
repository so branches never race on `main` or clobber a shared working index.

## 1. Partition Before Editing

1. Check `mesh_status` to inspect active peer leases and open worktrees.
2. Assign each parallel worker a disjoint file or module boundary whenever
   possible.
3. Create an isolated linked worktree outside the main checkout:
   ```text
   mesh_worktree(action="create", run_id="<short_id>", branch_name="feat/<topic>")
   ```
4. Perform all edits, builds, and unit tests inside the returned
   `worktree_path`.

## 2. Handle Lockfiles Without Collisions

- Avoid regenerating shared lockfiles (`Cargo.lock`, `package-lock.json`,
  `uv.lock`, `pnpm-lock.yaml`, `go.sum`) inside multiple concurrent branches
  unless required.
- When a branch must update a lockfile, claim it inside its worktree via
  `mesh_claim_manifest` and commit the updated lockfile cleanly before merge.
- If two branches modify the same lockfile, let the first branch land via
  `enqueue_merge`, then rebase or regenerate the lockfile once on the second
  branch.

## 3. Serialize Merges Safely

1. Ensure the linked worktree has a clean `git status` and all intended commits
   are recorded on the feature branch.
2. Submit the branch to the serialized merge queue:
   ```text
   mesh_worktree(action="enqueue_merge", branch_name="feat/<topic>")
   ```
   This acquires `local:merge_queue`, runs `git merge-tree --write-tree`
   (`Git >= 2.38`), executes any trusted verification commands, and advances
   the base branch with compare-and-swap ref checks.
3. If `status == "CONFLICT"`, resolve conflicts inside the linked worktree and
   re-submit; never force-reset `main`.

## 4. Clean Teardown

After a successful merge (`status == "MERGED"`), remove the linked worktree
without discarding unexpected untracked files:

```text
mesh_worktree(action="cleanup", worktree_path="<path>", branch_name="feat/<topic>", delete_branch=true, force=false)
```

Only set `force=true` after confirming no uncommitted work remains.
