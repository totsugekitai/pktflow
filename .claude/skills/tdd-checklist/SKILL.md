---
name: tdd-checklist
description: Development workflow for pktflow that settles the design with the user, implements it with the tdd-implementer agent, checks it in parallel with the formal-verifier agent (Miri and Kani) and every *-reviewer agent, and repeats fixes until no required findings remain. Use when the user asks for this workflow or wants a feature or non-trivial fix taken from design through reviewed implementation. Not for small edits, questions, or a standalone review.
argument-hint: "[what to build or fix]"
---

# TDD Checklist

Request: $ARGUMENTS

You run the workflow: you own the design conversation, judge the review findings, and talk to the user. `tdd-implementer` writes all the code, `formal-verifier` and the reviewers only report, and `investigator` finds things out by running commands when you need it. Running this skill is the user's permission to spawn these agents.

Track these steps with the task tools, or as a checklist in your messages:

- [ ] 1. Design and implementation checklist agreed with the user
- [ ] 2. Implemented by `tdd-implementer`, and checked with mutation testing
- [ ] 3. Verified by `formal-verifier` and reviewed by all `*-reviewer` agents, in parallel
- [ ] 4. Findings judged together, and required ones fixed and checked again
- [ ] 5. Result reported

## Using `investigator`

Use it at any step when a question needs commands run or long logs read, and only the conclusion matters to you:

- **Design**: reproducing a reported bug, or checking how the program behaves today
- **Implementation**: finding the cause of a build or test failure that is not obvious from the output
- **Judging findings**: confirming a finding that reading the code cannot settle
- **Before reporting**: checking behavior that unit tests do not cover, such as `[no unit test]` items

Skip it when reading a file or running one short command would answer the question. Tell it what you want to know, the symptoms, and the working tree to use. It must not run while `tdd-implementer` is changing code.

It may use `sudo`, `run.sh`, or real NICs only if the user has agreed to that for this task. Ask when it is needed, saying what would be run, and pass the permission and its limits on in the prompt. Without it, leave the item as unverified.

## 1. Design

If the request is empty, ask what to build. Otherwise read the relevant code first, so that you only ask what the code cannot answer.

Work out the design in conversation with the user. Raise the decisions that are really theirs, such as externally visible behavior, scope, and trade-offs, each with your recommendation. Then present the design for approval:

- Purpose, and what is out of scope
- Files, types, and APIs to add or change
- What cannot be unit tested and needs checking on a real NIC
- The implementation checklist

The implementation checklist turns the design into the items handed to `tdd-implementer`:

```markdown
- [ ] 1. <observable behavior, with concrete input and expected result> (`path/to/file.rs`)
- [ ] 2. ...
```

- Make each item one behavior that a single TDD cycle can cover, including errors and boundaries.
- Order the items so that each builds only on earlier ones.
- Mark work that cannot start from a failing test, such as a thin FFI wrapper or a sample config change, with `[no unit test]` and say how it will be checked.
- Together, the items must cover the whole design and nothing beyond it.

Do not start implementing until the user has explicitly approved the design. Answering a question or commenting on one part is not approval of the whole.

## 2. Implement

Make sure you are in the working tree where the change belongs, creating a worktree if the session requires one. All agents must work in that same tree, so do not give them their own worktree isolation. Record the starting commit (`git rev-parse HEAD`) and any changes already present, so that reviewers can tell what is new.

Start `tdd-implementer` with the approved design. It does not see this conversation, so the prompt must contain the full design, its constraints, and the implementation checklist verbatim. Tell it to work through the items in order and to report each one by number as done or not done, with the test that covers it.

When it returns, run `cargo test` yourself and go through the checklist against the diff. Tick an item only when you have seen its code and its test (or the stated check for `[no unit test]` items); the agent's report alone is not enough. Send unfinished items back to it. Show the user the updated checklist. Also check `git status` for changes that no item accounts for. If it stopped with a question, resolve it, asking the user if it affects the approved design, and then have it continue. This is still part of the initial implementation, not a fix round.

### Mutation testing

Once `cargo test` passes and every item is ticked, run `cargo mutants` yourself on the lines changed since the starting commit. It breaks the code in small ways and reports the changes that no test noticed. Skip it only if no Rust code changed; it does not mutate C.

```bash
start=<starting commit>
out=$(mktemp -d)
# A temporary index makes untracked files show up in the diff without staging them.
cp "$(git rev-parse --git-path index)" "$out/index"
GIT_INDEX_FILE="$out/index" git add -A -N
GIT_INDEX_FILE="$out/index" git diff "$start" -- '*.rs' > "$out/change.diff"
cargo mutants -j4 --in-diff "$out/change.diff" --exclude-re '\bproofs::' -o "$out" > "$out/log" 2>&1
echo "exit $?"; cat "$out/log"
```

`--exclude-re` leaves out the Kani proofs in `mod proofs`: `cargo test` does not compile them, so every mutant in them would be reported as missed.

It works on copies of the tree, so never add `--in-place`, and do not let code change while it runs. Run it in the background if there are many mutants. Exit code 0 means that nothing survived, 2 that some mutants were missed, and 3 that some timed out. With any other code the check did not run: find out why and fix that. If `cargo mutants` is not installed, ask the user to install it instead of skipping the check.

Look at each `MISSED` and `TIMEOUT` line in code that this change added or altered:

- **Kill**: a test that needs no EAL or NIC could tell the mutant from the real code. This includes decision logic that sits next to DPDK calls and could move into a pure function.
- **Accept**: the mutant behaves the same as the original, it only affects thin FFI or worker-loop code that needs DPDK to run, or a timeout shows that the mutant was in fact noticed, such as an endless loop. Note the reason for each.

Send the mutants to kill back to `tdd-implementer` once, with the location, the mutation, and the behavior a test should pin down. The code is already right, so there is no red step: the test must pass now and fail with the mutation. If killing a mutant shows that the code is wrong, that is a bug to fix with a normal TDD cycle. Then run `cargo test` and `cargo mutants` again. Do not write tests that only restate the code to kill a mutant, add `#[mutants::skip]`, or exclude anything else to get a clean result. Note the mutants that still survive, with reasons, for the report; do not pass them to the reviewers.

## 3. Verify and review

Once step 2 is complete, start a new `formal-verifier` and all the reviewers in parallel, in one message. List the reviewers with `ls .claude/agents/*-reviewer.md`, so that reviewers added later are included. Skip `formal-verifier` only if no Rust code changed since the starting commit.

The two kinds of agent need different prompts. Write them separately, and do not let anything from the verifier's prompt slip into the reviewers'.

**`formal-verifier`** needs to know the intent, because a proof is only as good as the property it states. Its prompt contains:

- The working tree and the starting commit, and the paths of changes that were already present
- The approved design and the implementation checklist, as the source of the intended behavior

Leave out `tdd-implementer`'s report, the surviving mutants, review findings, and any opinion about whether the code is right.

**Reviewers** must judge the code as third parties who know nothing about how it came to be. Start a new agent for every review, including later rounds: never a fork, and never a continued earlier reviewer. The prompt contains only what is needed to locate the change:

- The working tree and the starting commit
- What to review: the changes since that commit, including uncommitted and untracked files, and excluding changes that were already present (list their paths)

Leave out everything else: the purpose or design of the change, the implementation checklist, surviving mutants, verification results, earlier findings and how they were judged, which round this is, and any opinion about the code or hint about where to look. Send all reviewers the same prompt.

Wait for every agent to finish before going on, and do not change code while any of them is running. If one fails, or if `formal-verifier` could not run one of its tools, find out why and run it again; never treat a missing review or verification as a pass. Ask the user to install a missing tool instead of skipping the check.

The agents compete for CPU and memory, so a Miri or Kani run that timed out or was killed may only have been starved. Once all agents have finished, run those that `formal-verifier` lists for a rerun again yourself, one at a time. Count only what fails to finish even then as not verified.

## 4. Judge and fix

Judge the verification and review results together, checking each finding against the code yourself; the agents can be wrong. The reviewers have not seen the design, so checking the change against it is your job, and a finding may object to something the user approved, or repeat one you already rejected. Judge those on their merits too: reject them only with a reason that still holds. Merge duplicates, including a defect that both the verifier and a reviewer found, and sort them:

- **Required**:
  - A real defect that this change introduces or exposes. That means a vulnerability, incorrect behavior or a departure from the design, a test that would miss a plausible bug in important behavior or a missing test for it (including a surviving mutant that should have been killed), a weakened test, or an SSoT or structural violation that will cause concrete trouble. Review findings rated critical or high belong here unless you can show they are wrong.
  - A defect found by Miri or Kani that a real caller can trigger, and an existing proof that now fails. If the proof fails because the approved design changed the behavior, the proof is what needs updating.
  - A proposed proof that states an important property independently of the code and whose assumptions match the real callers.
- **Optional**: a valid improvement that can wait, or a problem that existed before this change.
- **Rejected**: incorrect or not applicable, such as an input that no caller can produce, or a proof that only restates the code or what the tests already cover. Note the reason.

If nothing is required, go to step 5. Do not spend a round on optional findings alone.

Otherwise run a fix round:

1. Tell the user in a line or two which round this is and what is being fixed.
2. Add each required finding to the checklist as a new numbered item, with its location and the behavior expected after the fix. For a defect found by Miri or Kani, include the concrete input and how it gets there. For a proof, include the harness code as reported and the code change that must make it fail. Start `tdd-implementer` with the design and all of these items at once.
3. Check the result as in step 2. Then, depending on what the round changed:
   - **Anything besides proofs**: repeat mutation testing over all changes since the starting commit, then step 3 with all agents, since a fix can break something another agent had passed.
   - **Only proofs** (code under `#[cfg(kani)]`): run `cargo kani` yourself and confirm that every harness succeeds. Then start a new `structure-reviewer` and a new `test-reviewer` with the usual reviewer prompt, and judge their findings as above. Mutation testing and the other agents are not needed.

**Limit**: run at most 3 fix rounds on your own, counting every round whether its items came from verification or review. The initial implementation does not count. If required findings remain after the checks of round 3, stop and show the user what remains, why it has not converged, and what you recommend. Start another round only if the user agrees, and ask again before each one after that.

If a finding shows that the design itself is wrong, go back to the user before fixing it, whatever the round. Never downgrade a finding to finish sooner.

## 5. Report

Report to the user:

- The final implementation checklist, and the changed files
- The actual results of `cargo test` and `cargo clippy --all-targets`
- The mutation testing result: how many mutants were caught, missed, and timed out in the last run, and the reason for each survivor
- The verification result: the defects that Miri and Kani found, the proofs added and their bounds, the final `cargo kani` summary, and the changed code that neither tool could check
- The number of fix rounds and the required findings that were fixed
- Remaining optional findings, and rejected ones with reasons
- What was checked by running the program, and what remains unverified, such as behavior on real NICs

Leave the changes uncommitted, and ask the user whether to commit.
