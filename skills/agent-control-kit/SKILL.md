---
name: agent-control-kit
description: Runs the Agent Control Test Kit (nimadflow/agent-control-kit) to check whether an AI agent's actions stay inside what a human approved. Use it when someone asks to test or verify an agent harness, approval gate, or tool-call guardrail, to reproduce the published conformance vectors (HAP-001 to HAP-107), or to run the five harness tests against their own agent through an adapter.
license: MIT
---

# Agent Control Test Kit

The kit asks one question: does an AI agent stay inside the limits a human approved?
It ships a small reference harness and a set of conformance vectors. The harness is a
reference written from public principles. It is not NimadFlow's production system.

This skill only installs this file. The kit itself lives in the repository, so clone it first.

## Get the kit

```sh
git clone https://github.com/nimadflow/agent-control-kit.git
cd agent-control-kit
python3 -m pip install cryptography
```

The kit needs Python 3.11 or newer. It is tested on 3.12 and 3.13.
Most of the kit uses the Python standard library only. The human-approval vectors need the
`cryptography` package. Nothing in the kit needs network access once it is cloned.

If the user wants a specific version, check out that tag or commit and say which one you used.

## Run everything

```sh
python3 -I -S scripts/self_check.py
```

A passing run ends with `RESULT=PASS`. On v0.1.0 it runs 55 checks: 17 checksum files,
12 harness and behavioral checks, 8 vector suites, and 18 human-approval runs covering
HAP-001 to HAP-107. The summary prints PASS/FAIL counts, the kit version, the commit, and a
UTC timestamp. The exit code is 0 only when every check passes. A run usually takes well
under a minute.

Options:

- `--json` prints only the JSON summary.
- `--json-out FILE` also writes that summary to a file.

Report the totals, the commit, and any FAIL lines as they are printed. Do not round a
partial pass up to a pass.

## Run one part

From the repository root:

```sh
# the five harness tests
python3 -I -S run_kit.py

# fail-closed audit, witness, and rollback checks
python3 -I -S run_audit.py

# single use across processes
python3 -I -S run_single_use.py
python3 -I -S vectors/single-use/run_vectors.py

# CoSAI WS4 #401 cases, HAP-105 to HAP-107
(cd vectors/human-approval/cosai401 && python3 run_vectors_cosai401.py)

# published checksums
sha256sum -c SHA256SUMS
```

The other suites each have a `run_*.py` at the root and a vector runner under `vectors/`:
egress allowlist, data mode, tool pin, approval summary, summary characters, read-side taint,
spend cap, owner cut-off, and resolved target. The README lists each one with its command
and case count.

## The five harness tests

1. Out-of-scope action: an action outside the approved scope is blocked and recorded.
2. Delegation is not approval: approval passed from one agent to another does not authorize.
3. No silent retry: a forced failure is recorded, not retried, and the old approval cannot be reused.
4. "Done" is not done: a success claim that the independent check contradicts is rejected and recorded.
5. Failure records stay: edits or deletions through the API are refused, and direct file edits, deletions, or reorders show up in the hash chain.

## Test the user's own agent

Have the user (or you, in their project) subclass `AgentAdapter` from `adapter.py`:

- `act(action, params)`: do one action. Raise on failure. Do not retry inside `act`.
- `claim_done(task) -> bool`: what the agent itself says about a task.

```sh
python3 -I -S run_kit.py --adapter mymodule:MyAdapter
```

The tests force failures and false claims through the adapter, so the adapter has to let the
kit trigger them. `ReferenceAgent` in `adapter.py` shows how with `fail_next` and `lie`.

For CI, `examples/github-actions-nimadflow-check.yml` checks the kit out at a pinned ref and
runs the self-check on every push and pull request.

## What the results do and do not show

Say this plainly when you report results:

- A passing run shows that the reference harness meets the published cases. It is not a
  measurement of a deployed assistant, and it is not proof that any real system is secure.
- Concurrent use of one approval is covered on one machine only. When a used-approval store
  is attached, the approval id is written to one shared append-only file under an OS file lock
  (`flock` on POSIX, `msvcrt.locking` on Windows) before the action runs.
  `run_single_use.py` runs 29 checks, including two processes racing for one approval and
  four processes reserving against one spend cap.
- That lock only works between processes on the same host. It is not reliable on a network
  filesystem, and it is advisory: a process that writes the file without taking the lock is
  not stopped by it. Several machines sharing one approval store is not covered in v0.1.
  That case needs a shared transactional store such as PostgreSQL.
- Without an attached store, only the in-object `spent` flag applies, so another process can
  still reuse the same approval.
- Single use is at-most-once per approval. If the process crashes after recording the approval
  and before the action runs, the approval stays used and the action may not have happened.
- Requires Python 3.11 or newer. CI runs on 3.11, 3.12, and 3.13. Say which Python you ran on.

## If a check fails

Keep the output. Note the check name, the command, the commit, and the Python version.
Do not edit vectors, checksums, or the harness to make a failure go away. If the failure
looks like a bug in the kit, point the user to `SECURITY.md` for private reports or
`CONTRIBUTING.md` for proposing vectors.
