---
name: git-cleanup
description: Fast-forward main to origin/main, then delete merged local branches and their worktrees after the user confirms the list
disable-model-invocation: true
---

# Git Cleanup

Bring `main` up to date, then delete the local branches and worktrees that are no longer needed. Running this skill does not approve any deletion: the user approves the list in step 3.

Never run `git reset`, `git stash`, `git worktree unlock`, or `git worktree remove --force`, and never delete branches on GitHub.

## 1. Update main

```bash
git fetch --prune origin
git worktree list --porcelain
```

The first entry is the main checkout. Then:

- If a worktree has `main` checked out, run `git -C <that worktree> merge --ff-only origin/main`
- Otherwise, run `git fetch origin main:main`, which also only fast-forwards

If this fails, because `main` has diverged or local changes are in the way, stop. Report the cause and delete nothing.

## 2. Classify

Look at every local branch and every worktree.

A branch is **merged** if either holds:

- `git merge-base --is-ancestor <branch> origin/main` succeeds
- A merged PR into `main` has the branch's current tip as its head, which covers squash and rebase merges. Compare `headRefOid` with `git rev-parse <branch>`:

  ```bash
  gh pr list --state merged --base main --head <branch> --json number,headRefOid
  ```

If `gh` fails, use only the first check and say so in the report.

A new branch without commits also passes the first check. If no merged PR matches the branch, write "no merged PR found" next to it in the list.

**Always keep**, together with the branch checked out there:

- `main`, the main checkout, and the branch and worktree this session is in
- Locked worktrees. If the lock reason has a pid, report whether that process is still alive. `ps -p <pid>` alone can match a reused pid, so if the reason also has a `start` value, compare it with field 22 of `/proc/<pid>/stat`
- Worktrees where `git -C <worktree> status --porcelain --untracked-files=all` prints anything
- Worktrees with packet captures. They are ignored by git, so `git worktree remove` would delete them without a warning. Check with:

  ```bash
  git -C <worktree> ls-files --others --ignored --exclude-standard -- '*.pcap' '*.pcapng'
  ```

- Worktrees with a detached HEAD
- Branches that are not merged

If any check fails or its result is unclear, keep the item.

For a worktree whose directory is gone (`prunable` in the list), skip the checks that need the directory. Its entry can be deleted, and its branch is classified as usual.

## 3. Confirm

Show two lists:

- **Delete**: branch, short SHA, worktree path if any, and why it is safe (contained in `origin/main`, or the PR number)
- **Keep**: branch or worktree, and the reason

If there is nothing to delete, report that and finish. Otherwise, ask the user to approve the delete list, and wait for the answer. Delete only what they approve.

## 4. Delete

Run from the main checkout (`git -C <main checkout>`). For each approved item, repeat the check for capture files and confirm that the branch tip is still the SHA shown in step 3. Skip the item if anything has changed. Then, in this order:

1. `git worktree remove <path>`, or `git worktree prune` for entries whose directory is gone
2. `git branch -d <branch>`. Use `-D` only for a branch whose tip matched a merged PR in step 2

If a command refuses, leave that item, continue with the others, and report the refusal. Do not work around it.

## 5. Report

- The `main` SHA before and after the update
- What was deleted, with the full SHA of each branch and how to restore one: `git branch <name> <sha>`
- What was kept, and why
