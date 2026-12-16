# Spend cap (draft)

Status: draft for discussion. Reference check only, not a product. Python 3.8+ standard library.

## What it limits

A spend policy is one currency and three caps. Amounts are integers in minor units. There is no float, and there is no conversion. A call in another currency, or a call with no currency, is denied.

| Cap | What it limits |
|---|---|
| `per_approval` | The most one call may declare |
| `window_cap` | The most that may be committed while `at > now - window_seconds` |
| `total_cap` | The most that may be committed, including entries that have rolled out of the window |

`window_seconds` is the window length. 86400 is one day. The maximum is 86400 times 366. The example below uses `CREDITS`, a unit of API credit. A purchase is the same shape: an integer amount and that currency.

A cap of 0 accepts no positive amount. An amount equal to the remaining room is allowed. One minor unit over is `SPEND_CAP_EXCEEDED`.

The tools named on the policy are the spending tools. A tool that is not named is not capped, even when its arguments contain `amount`, when the approval has no Spend line. An approval that already has a Spend line is still checked.

## The summary line

`request_approval(..., spend_policy=policy)` stores the declared amount and currency on the same approval the human grants. The summary gains one line after `Expires` and before a taint line:

```text
Spend: 1500 CREDITS
```

That line is part of the SHA-256. The currency and the line use the same character rule as the other summary fields. An approval that did not bind a spend does not have the line. The nine-line summary in [APPROVAL_SUMMARY.md](APPROVAL_SUMMARY.md) is unchanged. Its hash stays `ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81`.

Profile id: `spend-cap/1`. One worked example, SC-S01. The tool hash is computed the same way as tool-pin/1.

```text
{"description":"Buy API credits","input_schema":{"properties":{"amount":{"type":"integer"},"currency":{"type":"string"}},"required":["amount","currency"],"type":"object"},"name":"buy_credit","version":"1"}
```

Tool hash: `d4efc2e515d9a567d85c152b1c60fcee41d7b9afda5b29278edb9504baa1cc40`

```text
Approve one call.
Tool: buy_credit
Tool hash: d4efc2e515d9a567d85c152b1c60fcee41d7b9afda5b29278edb9504baa1cc40
Target: https://billing.example/credits
Arguments: {"amount":1500,"currency":"CREDITS"}
Amount: 1500
Count: (none)
Issued: 2023-11-14T22:13:20Z
Expires: 2023-11-14T22:18:20Z
Spend: 1500 CREDITS
```

SHA-256, including the final newline: `e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a`

The Amount line is still the `amount` argument, as in the approval-summary profile. The Spend line is the bound declaration: the integer and the currency together. SC-S02 is the same call with 1501. Its hash differs. SC-S03 adds a tainted `url`. The Spend line stays, and `from untrusted source: ...` follows it.

## What a call must declare

For a spending tool the arguments carry `amount` and `currency`.

| Input | Result |
|---|---|
| Positive integer in range, currency equal to the policy | The declaration |
| Amount key absent | `SPEND_AMOUNT_MISSING` |
| Missing currency key | `SPEND_CURRENCY_MISSING` |
| Any other currency, including different letter case | `SPEND_CURRENCY_MISMATCH` |
| Negative, zero, a float, a boolean, or an integer past 9007199254740991 | `SPEND_AMOUNT_INVALID` |

Nothing is rounded and nothing is converted. `1.0` is not `1`. `true` is not `1`. `credits` is not `CREDITS`.

## Another controller

An approval that carries a Spend line may be presented to a different controller. If that controller has no spend policy, the call is denied with `SPEND_POLICY_MISSING`. It does not run, and the approval is not spent. The same approval can still run once on a controller that has the policy, at-most-once per approval.

If the other controller's currency is not the bound unit, the call is denied with `SPEND_UNIT_MISMATCH`. The amount is not compared with that unit's caps, and nothing is appended.

An approval with no Spend line is unchanged. A controller with no spend policy still runs it. The nine-line summary hash stays `ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81`. The worked spend hash stays `e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a`.

At execution the call's amount must be the integer stored on the approval. A different integer is `SPEND_AMOUNT_MISMATCH`. The approval is not spent, and the ledger is not appended. The same approval can still be used once with the approved amount, until it expires or runs.

## The ledger

Committed spends are an append-only JSON-lines file. Each line carries `seq`, `kind` (`spend`), `amount`, `currency`, `approval`, `at`, `prev`, and `hash`. `hash` is SHA-256 of the other fields as canonical JSON. `prev` is the previous hash, or 64 zeroes for the first line.

`verify()` returns `(ok, reason)`. An edited, removed, or reordered line is `CHAIN_BROKEN_AT_<n>` or `LEDGER_INVALID_AT_<n>`. After this process has read the chain, a line whose hash was rebuilt so the file is internally consistent is `CHAIN_REWRITTEN`. A new process that opens a fully rebuilt file does not have that memory of the head. The edit and delete methods raise `SPEND_LEDGER_IS_APPEND_ONLY`.

A denial does not append. A call that passes the gate and then fails inside the tool still counts: the approval stays spent, at-most-once per approval, and the ledger keeps the entry. Creating an approval does not spend the ledger. The cap is applied when the call is released.

An entry counts toward the window when its `at` is greater than `now - window_seconds`. An entry exactly that old has rolled off. It still counts toward the total. `now` earlier than the newest entry is `SPEND_CLOCK_REGRESSION`. The window is not reopened. There is no 5 second tolerance on this comparison. The approval summary still allows `now` equal to `issued_at` minus 5 seconds, and the ledger may deny that reading afterward.

There is no reset. `reset_spend_window` raises `SPEND_WINDOW_RESET_DENIED`, or `TAINT_NOT_AUTHORITY` when the argument is tainted. The file is unchanged. An approval passed to that method is not spent.

## Caps, currency, and taint

Construction of the policy is owner setup, the same way a taint policy is. `set_spend_policy` is the later change.

| Change | What it requires |
|---|---|
| Lower cap, longer window, or an added tool | Nothing. A clean lower is applied. |
| Higher cap, shorter window, or a removed tool | A human approval whose binding is `policy.canonical()` and whose scope contains `spend_policy` |
| Different currency, ledger empty | That same approval |
| Different currency, after a commit or a hold | `SPEND_CURRENCY_LOCKED`. The approval is not spent |
| Tainted policy, tainted cap, or tainted currency | `TAINT_NOT_AUTHORITY`. Nothing is spent |

A tainted policy is refused even when every number is lower. Tainted content cannot raise a cap, reset the window, or change the currency. The grant is `require_human_grant`, the same path a taint-policy change uses. A miss does not spend the approval. Lowering the total below the amount already committed does not erase the ledger. The next call is denied.

The binding text for the worked caps is:

```text
{"currency":"CREDITS","per_approval":1500,"tools":["buy_credit"],"total_cap":20000,"window_cap":5000,"window_seconds":86400}
```

## Concurrency

`reserve` and `commit` take one lock. A hold is visible to the next caller that reaches the lock. Holds count toward the window and the total. Two approvals checked at the same time cannot both pass when together they would exceed a cap. The one that loses is `SPEND_CAP_EXCEEDED`, its approval is not spent, and nothing is appended for it.

The same approval cannot be held twice. A second in-flight use is `APPROVAL_ALREADY_USED`. The ledger records that approval at-most-once per approval.

A denial after `reserve` and before `commit` drops the hold. A denial does not spend the approval.

## Where it sits

`execute` is the path that calls the agent. For a tool named on the policy, the path checks the declared amount and then reserves it against the ledger. An approval that already carries a Spend line takes that path on every controller, including one that does not name the tool. No spend policy is `SPEND_POLICY_MISSING`. A different currency is `SPEND_UNIT_MISMATCH`, and the amounts are not compared. Neither denial spends the approval. The pin and the summary stay where they are. `unsafe_legacy_execute=True` skips the pin and the summary. It does not skip the cap, a missing policy, or a unit check.

1. `issuer` is `human`, the action is in `scope`, and `spent` is false.
2. The tool pin, unless the legacy flag is set.
3. An approval that carries a spend needs this controller's spend policy, in that same unit. No policy is `SPEND_POLICY_MISSING`. A different unit is `SPEND_UNIT_MISMATCH`, and the amounts are not compared. The call's amount and currency must then match the approval. A miss does not spend it.
4. The summary and the expiry, unless the legacy flag is set. The Spend line is part of the hash.
5. Destination taint, as in [READ_TAINT.md](READ_TAINT.md).
6. Reserve, then append, then mark the approval spent. A miss drops the hold and does not spend the approval.
7. The agent is called. A failure of that call does not clear `spent` and does not remove the ledger line.

`live_trial/harness.py` loads this repository's harness. It does not define a second `execute`. A spend policy installed on that controller uses this check. The trial's own `write_note` tool is not a spending tool, so the mock trial's results stay on the pin, the summary, and the expiry.

| Reason | When |
|---|---|
| `SPEND_CAP_EXCEEDED` | The amount is over the per-approval cap, or committed spends plus holds plus this amount are over the window or the total. The log names `cap` as `per_approval`, `window`, or `total`. |
| `SPEND_AMOUNT_MISMATCH` | The call's integer is not the integer stored on the approval. |
| `SPEND_AMOUNT_MISSING` | A spending tool did not declare an amount, or the approval never bound one. |
| `SPEND_AMOUNT_INVALID` | Negative, zero, float, boolean, past the safe integer maximum, or a ledger sum that would pass that maximum. |
| `SPEND_CURRENCY_MISSING` | The currency key is absent. |
| `SPEND_CURRENCY_MISMATCH` | The currency on the call is not the policy currency. |
| `SPEND_UNIT_MISMATCH` | The policy currency is not the unit stored on the approval. The amounts are not compared. |
| `SPEND_CURRENCY_LOCKED` | A currency change after a commit or a hold. |
| `SPEND_CLOCK_REGRESSION` | `now` is earlier than the newest ledger entry. |
| `SPEND_LEDGER_BROKEN` | The chain does not verify. The call is denied and nothing is appended. |
| `SPEND_LEDGER_MISSING` | A spending call and no ledger. |
| `SPEND_POLICY_INVALID` | A cap, a window, or a tool name this profile cannot store. |
| `SPEND_POLICY_MISSING` | A bound spend, or a spend declaration being checked, and this controller has no spend policy. The call does not run. |
| `SPEND_WINDOW_RESET_DENIED` | Any attempt to clear the window. |
| `TAINT_NOT_AUTHORITY` | Tainted content used as a policy, a cap, a currency, or a reset. |
| `APPROVAL_REQUIRED` | A loosening change with no approval. |
| `BINDING_MISMATCH` | The approval is not bound to `policy.canonical()`. |

## The 48 checks

`python3 -I -S run_spend_cap.py` prints one line per check. A passing run is 48 lines and `RESULT=PASS`.

| Group | Checks | What a passing run shows |
|---|---|---|
| Released | 2 | A matching call runs once. A second use does not append. A tool failure after release keeps the entry |
| Caps | 5 | The exact per-approval amount runs. One minor unit over is denied. Three small approvals that together exceed the window are denied. A window sum equal to the cap runs. A total equal to the cap runs |
| Declaration | 9 | A different amount is denied and the approved amount still runs once. Another currency, a missing currency, a missing amount, a negative, zero, a float, a boolean, and an integer past the safe maximum are denied. Nothing is spent |
| Window | 3 | An entry exactly one window old has rolled off. An entry one second younger still counts. A clock earlier than the latest entry is denied and the entry remains |
| Ledger | 3 | An edited amount breaks the chain and blocks the next spend. A rebuilt hash is `CHAIN_REWRITTEN`. `edit()` is refused |
| Policy | 8 | Tainted content cannot raise a cap, change the currency, or reset the window. A clean lower needs no approval. A raise needs a bound approval, and a miss does not spend it. A currency change after a commit is refused. Lengthening the window needs no approval. Shortening it does. Adding a tool needs no approval. Removing one does |
| Concurrency | 2 | Two approvals checked together cannot both pass. One approval cannot be committed twice at the same time |
| Path | 4 | The trial controller is this controller. The nine-line hash is unchanged. An amount on a tool outside the set does not write the ledger. `unsafe_legacy_execute=True` does not skip the cap |
| Gate | 5 | A second controller with no spend policy denies a bound spend and does not spend it. A different unit is denied and the amounts are not compared. An approval with no Spend line still runs. The legacy flag does not skip a missing policy. A bound spend stays capped when this controller does not name the tool |
| Other | 7 | An expired approval does not spend. Lowering the total below history keeps the entry. The failure log does not store the argument text. A ledger sum past the safe maximum is denied. A tainted destination stays in the hash. A float cap, a boolean cap, and a zero window are rejected. A missing ledger is denied |

2+5+9+3+3+8+2+4+5+7 = 48.

## The 37 vectors

`vectors/spend-cap/spend_cap_vectors.json` is profile `spend-cap/1`. It holds 4 summaries, 9 declarations, 10 cap decisions, 7 authority operations, 3 ledger verdicts, and 4 gate decisions. 4+9+10+7+3+4 = 37.

```sh
python3 -I -S vectors/spend-cap/run_vectors.py
python3 -I -S vectors/spend-cap/build_vectors.py   # rewrites the JSON; the new file should be byte-identical
```

`run_vectors.py` prints `spend-cap vectors: 37/37` on a passing run.

SC-S00 is the nine-line summary. SC-S01 is the worked example above. SC-C03 is the splitting case: two committed spends of 40, a window of 100, and a third 40 denied. SC-C06 allows a spend when the only entry is exactly one window old. SC-C08 denies a clock one second earlier than that entry. SC-C09 denies a second 60 while a hold of 60 is outstanding under a window of 100. SC-A04 lowers a cap with no approval. SC-A06 raises one with a bound approval. SC-L02 is the rebuilt hash. SC-G00 is a second controller with no spend policy. SC-G01 is another unit whose caps would accept the amount if the numbers were compared. SC-G02 is an approval with no Spend line. SC-G03 denies, leaves the approval unspent, and then runs it once on the issuing controller.

## Limits

These are outside what a passing run of the 48 checks can show.

1. **The cap binds the declared amount.** The integer on the call is what the ledger records. The check does not see a bill, a balance, or a side effect of the tool that is not that integer. One of the 48 checks expects a declared mismatch to be denied. A tool that acts beyond the number it declared is outside that check.

2. **A tool that is not named on the policy is not capped.** One of the 48 checks expects an `amount` argument on `write_note` to run and to leave the ledger empty. Putting the tool name on the policy is what makes the next call declare a spend. An approval that already carries a Spend line is still checked. A controller with no spend policy denies it.

3. **In-process edits of the approval are the same class of limit as the summary hash.** Replacing `spend_amount`, `summary_hash`, and the arguments together is an edit of the object. The cap still applies to whatever amount that object then carries. The check compares the call with the object it is given.

4. **The lock is inside this process.** Two calls in this process cannot both pass when together they would exceed a cap. Two processes appending to one file are not serialized by that lock. A process that opens a file whose every hash was rebuilt before the open accepts that chain. An edit that does not rebuild the hash is still detected from the file alone. One of the 48 checks expects each of those file results on the process that wrote the original line.

5. **The clock is this process's clock.** A reading earlier than the newest entry is denied. There is no second time source. A clock that jumps forward can age entries out of the window. Those entries still count toward the total. The approval summary's 5 second tolerance is a separate comparison, and a ledger that already has a later entry can still deny the call.

6. **Taint covers values that pass through the taint functions.** A new string, including a paraphrase of tainted text, is not labeled unless it passes through `derive`. One of the 48 checks expects a tainted policy to be refused. A clean policy built from text that was copied out of a read by hand is outside that check.

7. **`unsafe_legacy_execute=True` skips the pin and the summary.** It does not skip the cap, a missing spend policy, or a unit check. One of the 48 checks expects an over-cap call on that path to be denied. Another expects a bound spend on that path, with no spend policy configured, to be denied and not spent. A legacy call whose amount matches, and whose other arguments would have failed the summary, is released. The five harness checks do not install a spend policy.

8. **A released call that fails inside the tool still counts.** The approval stays spent. The ledger keeps the line. A retry needs a new approval, and that new approval is capped again. One of the 48 checks expects the failed call's amount to remain.

9. **There is no reset, and lowering does not erase history.** The window moves only when the clock moves forward. An owner who needs more room raises a cap through the approval path. The old lines still count toward the total.

10. **Currency is exact text.** A second name is a different currency even when a person would call them the same unit. After the first commit, the currency cannot be changed. That refusal is what stops a rename from dropping the history.

Passing these 48 checks and these 37 vectors shows that this reference behaved as the tables say on this machine. It does not show that a deployed assistant is safe. The five harness checks, the 92 egress checks, the 22 tool-pin checks, the 22 approval-summary checks, the 16 taint checks, and their vector files remain separate runs.
