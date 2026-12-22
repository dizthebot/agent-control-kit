# NimadFlow v1.0: Architecture, Privacy and Performance

This note explains, in plain terms, where NimadFlow sits, how a request moves through it, what it does and does not see, and how fast it is. Everything here comes from the code in this repository (`agent-control-kit`, commit `f999aff`, kit v0.1.0) and from measurements we ran ourselves on 2026-12-22. Where something is not built yet, we say so.

---

## 1. The short version

NimadFlow is a gate that sits **between an AI agent and the tools that can do real, hard-to-undo things**: sending money, deleting data, sending messages, changing permissions.

- It does **not** read the conversation between the user and the model.
- It steps in only when the agent is about to **do** something irreversible.
- That action runs only if a person approved **that exact action**, and each approval works **once**.
- If anything is missing, expired, reused or changed, the action is **not executed**.

In one sentence: *the agent can ask, but it cannot act on its own.*

---

## 2. Where it sits

```mermaid
flowchart LR
  U["User conversation<br/>and read requests"] --> A["AI agent"]
  A -->|"Read, look up, draft<br/>(passes through)"| R["Read tools"]
  A -->|"Irreversible action<br/>(pay, delete, send, change permissions)"| G["NimadFlow gate<br/>closed by default"]
  H["Human approval<br/>of the exact action"] --> G
  G -->|"Approved, matching, unused"| X["Executor<br/>(only holder of the tool credentials)"]
  G -->|"No approval, expired,<br/>reused or changed"| B["Blocked and recorded"]
  X --> T["Payment / delete / send APIs and MCP tools"]
```

The same idea as plain text:

```text
User <-> AI agent --reads/drafts------------------------> read tools      (no gate)
                 \
                  \--irreversible action--> [ NimadFlow gate ] --approved once--> executor --> tool
                                                   ^                  \--otherwise--------> blocked
                                          human approval
```

**One condition matters most.** If the agent can reach the tool directly, it can skip the gate. So the tool credentials must be held only by the executor behind the gate. The kit's own design notes say the same thing: a call that never reaches the gate cannot be stopped by it.

---

## 3. What happens, step by step

| Step | What happens | What exists in kit v0.1.0 today |
|---|---|---|
| 1. Request | The agent asks to call a tool. | The caller uses `Controller.execute(agent, action, params, approval)`. |
| 2. Checks | Is the approval from a human? Is the action inside the approved scope? Is the tool the same one that was approved? Is the real target the same? | `issuer == "human"`, scope check, tool pinning (hash of the tool definition), resolved-target snapshot |
| 3. Wait, closed by default | Without a valid approval, nothing runs and the block is recorded. | `Blocked` with reasons such as `NOT_HUMAN_APPROVED`, `OUT_OF_SCOPE` |
| 4. Human approval | The person sees a fixed summary: tool, target, arguments, amount, expiry. | `request_approval()` builds the summary and its hash. Passkey approval is shown in a separate live demo, not in the kit code (see section 6). |
| 5. Run once | The summary hash, expiry and reuse are checked again, then the action runs one time. | `APPROVAL_SUMMARY_MISMATCH`, `APPROVAL_ALREADY_USED`, file-based `UsedApprovalStore` |
| 6. Record | Later, anyone can compare what was approved with what ran. | Partly. Blocks and failures go into a hash-chained log. A receipt for **allowed** runs is not there yet. |

**The order of checks inside `Controller.execute` (`harness.py`):**

1. Copy the parameters, so the check and the run use the same values.
2. Check the target schema.
3. Check human approval, scope, and whether the approval was already used.
4. Check the owner's stop (revocation).
5. Check the tool definition hash.
6. Check the resolved target.
7. Check the spending limit, if one applies.
8. Check the approval summary hash and expiry.
9. Check whether the destination is marked as tainted by untrusted reads.
10. Check the owner's stop once more.
11. Mark the approval as used and call `agent.act()`.
12. If the run fails, do **not** retry automatically (`STEP_FAILED_NO_AUTO_RETRY`).

An approval expires after 300 seconds by default. A request that is refused does not use up the approval.

---

## 4. Privacy: what the gate sees and what it does not

| | A proxy that inspects all traffic | NimadFlow |
|---|---|---|
| What is checked | Every prompt and every answer between the user and the model | One irreversible action, right before it runs |
| Everyday chat and reading | Passes through the middle box | Does not go through the gate |
| What the gate receives | The whole conversation | The tool name, target, arguments and amount of the action, plus their hashes |
| Where the decision is made | Instructions inside the model's context, or content classification | Outside the model, by comparing approval, scope and hashes |

To be accurate: the gate is **not** blind. A person has to read what they approve, so the gate does see the parameters of the action being approved. The correct statement is:

> Everyday conversation and anything the agent reads do not reach the gate. The gate receives only the parameters and hashes of the action about to be executed.

One honest limit: today the caller decides which calls go to the gate. The kit states read pass-through as a design principle, but it has no code that automatically sorts calls into "read" and "act".

---

## 5. Performance: measured, not estimated

### How we measured

| Item | Value |
|---|---|
| Code | `agent-control-kit` commit `f999aff`, unchanged |
| Machine | Intel Xeon, 8 vCPU, Linux x86_64 (shared machine) |
| Runtime | Python 3.13.5, cryptography 43.0.0 |
| Method | Function calls inside one process, one thread, one after another |
| Repeats | 200 warm-up calls, then 2,000 measured calls, repeated 5 times; the middle run is reported |
| When | 2026-12-22, 11:04–11:17 KST |
| Not included | Network, TLS, passkey round trip, the time a person takes to approve |

"Sequential throughput" means calls handled one after another. It is not the throughput of many requests at the same time.

### Results

| Path | p50 (ms) | p95 (ms) | p99 (ms) | Sequential calls/s |
|---|---:|---:|---:|---:|
| Create approval request and summary | 0.089 | 0.134 | 0.221 | 9,729 |
| Allowed run, in-memory single-use check, no effect | 0.098 | 0.108 | 0.139 | 10,027 |
| Allowed run, including a reference file write | 0.140 | 0.156 | 0.290 | 6,628 |
| *Baseline:* same file write without the gate | 0.043 | 0.051 | 0.081 | 19,677 |
| Allowed run with file-based single-use store | 14.896 | 27.317 | 32.437 | 66 |
| Allowed run with file store and owner stop record | 14.531 | 26.308 | 29.595 | 67 |
| Allowed run with spending-limit ledger | 33.807 | 61.017 | 66.078 | 29 |
| Blocked: no approval | 2.325 | 3.990 | 5.436 | 424 |
| Blocked: approval reused | 2.193 | 3.813 | 3.955 | 456 |
| Blocked: parameters changed after approval | 2.882 | 4.973 | 6.906 | 345 |
| v5 signature check, low-risk, accepted | 0.880 | 0.917 | 0.972 | 1,130 |
| v5 signature check, high-risk transfer, accepted | 1.167 | 1.920 | 2.179 | 805 |
| v5 signature check, high-risk transfer, replay rejected | 1.150 | 1.699 | 1.902 | 821 |

What this means:

- The gate's decision itself takes about **0.1 ms**. On the file-write test, adding the gate raised p50 from 0.043 ms to 0.140 ms.
- With the Ed25519 signature check included, a decision takes about **1 ms**.
- Writing records to files (single-use store, spending ledger, block log) is where the time goes: up to **tens of milliseconds**.

### Records slow down as they grow

The file records re-read and re-check the whole hash chain on every call, so each call gets slower as the log gets longer. p50 by call number, over 2,000 calls in a row:

| Calls | File single-use store | Spending ledger | Block log | In-memory single-use |
|---|---:|---:|---:|---:|
| 1–10 | 0.355 | 0.535 | 0.058 | 0.101 |
| 11–100 | 1.000 | 1.970 | 0.135 | 0.099 |
| 101–500 | 3.985 | 8.615 | 0.568 | 0.099 |
| 501–1,000 | 9.230 | 21.319 | 1.378 | 0.099 |
| 1,001–2,000 | 18.624 | 43.440 | 2.972 | 0.098 |

The planned fix is simple: keep the last hash and the list of used approval IDs in memory, append each new record to disk, and re-check the whole chain only at start-up and during audits. Records stay verifiable, and the cost per call stays flat.

### Proposed v1.0 targets (goals, not measurements)

| Item | Target | Measured today |
|---|---|---|
| Added decision latency, p99, including signature check | ≤ 5 ms | Met for the decision alone (≤ 2.2 ms); not met once file records are included |
| Run including file records, p99, up to 100,000 records | ≤ 10 ms | 32–66 ms at 2,000 records; needs the fix above |
| Added latency on read paths | 0 (not routed through the gate) | Not measured (no automatic routing code) |
| Sequential gate throughput | ≥ 1,000 calls/s | About 10,000 in memory; about 800–1,100 with signature check |
| End-to-end latency over the network | To be decided after measuring | Not measured |

---

## 6. Where it stands today, and what comes next

**Today (kit v0.1.0)**

- A small Python reference harness and conformance tests, run as function calls in one process. On 2026-12-22 the self-check passed 54 of 54.
- It is a reference and a test kit, not a security proof, and not a finished product.
- There is no network proxy or MCP server yet.
- Human approval is represented by an `Approval` marked `issuer == "human"`. The kit itself has no WebAuthn or passkey code. Passkey approval can be tried in the live demo at <https://nimadflow.com/approve/>.
- Signed approval envelopes (hap/1, Ed25519) are checked by the reference verifiers in `vectors/human-approval/`.
- The hash-chained log records blocks, failures, retries and rejected "done" claims. Allowed runs are not recorded there yet.

**Next (v1.0)**

1. A real place to plug in: a proxy or MCP middleware between agent and tool, where only the executor holds the tool credentials.
2. Connect passkey (WebAuthn) approval to the kit's approval object.
3. A receipt for allowed runs too: approval summary hash, result, previous hash.
4. A written rule for sorting calls into read and act.
5. Fix the file records so they do not slow down as they grow.
6. Measure end-to-end latency over the network, and throughput with many requests at once.

---

## 7. See it yourself

```sh
git clone https://github.com/nimadflow/agent-control-kit.git
cd agent-control-kit
python3 -m pip install cryptography
python3 -I -S scripts/self_check.py
```

A passing run ends with `RESULT=PASS` (54 of 54 on kit v0.1.0).

## License

MIT, the same as this repository.
