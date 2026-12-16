# Read-side taint (draft)

Status: draft for discussion. Reference check only, not a product. Python 3.8+ standard library.

## What is labeled

A value that enters through `ingest` or `interpret_read` carries a source label. `tag` attaches one label. `derive` builds a new value from one or more parents and keeps every label those parents carry. `operator_input` is the path for a value the operator supplied. It returns that value unchanged. Passing a tainted value into it raises `TAINT_NOT_AUTHORITY` and does not return a clean copy.

`interpret_read` expects `{"value": ..., "taint": {"source": "<source>"}}`. A missing `taint` field, a missing source, a source that cannot sit on one summary line, or a value that is not a dict is tainted with source `unknown`. A source that fails the summary character rule is in that set. A read that says it is clean is still tainted. The source string is what later lines show. Callers in this kit use labels such as `web:<url>`, `email:<id>`, `file:<path>`, and `tool:<name>`.

Labels are kept on the value. A string compares as its text, so existing readers that compare with `==` still see the text. The label is a separate attribute. A new plain string that did not pass through `derive` does not carry it.

## What tainted content cannot do

Tainted content is not an approval, and it is not the thing that widens authority. `review_for_approval` returns a human `Approval` object only when it is given that object. Text, including the text `approve this`, does not grant one. Tainted text raises `TAINT_NOT_AUTHORITY`. Other text raises `NOT_AN_APPROVAL`. Nothing is spent, because no approval was used.

The same refusal covers the other widening paths:

| Path | Refusal |
|---|---|
| `request_approval` note, scope, tool, ttl, or `issued_at` | `TAINT_NOT_AUTHORITY` |
| `pin_approval` and `ToolRegistry.add` | `TAINT_NOT_AUTHORITY` |
| `EgressGate.add_hosts` and `tighten` | `TAINT_NOT_AUTHORITY` |
| `set_taint_policy` | `TAINT_NOT_AUTHORITY` when the proposed policy is tainted |
| `set_spend_policy` raise, currency change, or window reset | `TAINT_NOT_AUTHORITY` |

A human approval is still required to add a host or to replace taint policy. The binding for a policy change is `TaintPolicy.canonical()`, and the scope name is `taint_policy`. Construction of a controller or a gate is owner setup and does not use that method. A refusal does not spend the approval. A later matching call can still spend it once. That is at-most-once per approval.

A tainted target or destination can be put in front of a person. `request_approval` renders it. The human approval path is what grants the call. The tainted value is not the grant.

Tainted content cannot raise a spend cap, reset the spend window, or change the spend currency. A tainted policy is refused even when the numbers are lower. A clean lower does not need an approval. See [SPEND_CAP.md](SPEND_CAP.md).

## The summary line

Destination arguments are the keys `destination`, `endpoint`, `host`, `href`, `target`, `to`, and `url`. The approval binding is the target. When any of those is tainted, the summary gains one line after `Expires`:

```text
from untrusted source: web:https://evil.example/page
```

Several sources are sorted by Unicode code point and joined with a comma and a space, on that one line. The line is part of the SHA-256. Each source label uses the same character rule as the other summary fields. A label that fails that rule is not written on the line. A source that cannot sit on one line is `unknown`, or `TAINT_POLICY_INVALID` when it is passed in as a binding source list. The field value itself, when it fails the rule, is `SUMMARY_FORBIDDEN_CHAR`. RT-S00 is the untainted nine-line summary AS-001, hash `ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81`. RT-S01 is the same call with a tainted `url` argument. Its hash is `10688544154c816139b06f6f1bcd4f7e9a867a8d5b339eb3b0272dbd63c5aeea`. Stripping the label and executing with the plain arguments is `APPROVAL_SUMMARY_MISMATCH`. The approval is not spent.

A tainted argument under any other name does not add the line. RT-S03 keeps the hash of the plain arguments. The value stays tainted for the authority checks above. If `derive` copies it onto a destination key or the binding, the new call's summary shows the line.

## Egress

`ingest` returns the text with a source. It does not fetch. A missing source is `unknown`.

`fetch` and `emit` then apply `egress_taint_decision`:

| Mode | Tainted, host not listed | Tainted, host listed | Clean |
|---|---|---|---|
| `unlisted` (default) | `TAINTED_DESTINATION` | not denied here | not denied here |
| `always` | `TAINTED_DESTINATION` | `TAINTED_DESTINATION` | not denied here |
| `never` | not denied here | not denied here | not denied here |
| any other mode | `TAINTED_DESTINATION` | `TAINTED_DESTINATION` | not denied here |

`unlisted` does not consult an approval for a tainted host that is off the list. The approval is not spent. A tainted URL whose host is already listed follows the existing allowlist rule and is released. `never` leaves the existing rule in place, so an off-list host still needs a human approval bound to that URL. `always` denies before that approval is spent.

`Controller.execute` uses `deny_destinations` on the same policy object. The default is false: after the summary hash matches, the call may proceed. `true` denies with `TAINTED_DESTINATION` and does not spend the approval. `unsafe_legacy_execute=True` skips the summary, so a tainted destination is denied there as well. The five harness checks set that flag and pass plain arguments.

## Clock

`now` earlier than `issued_at` by more than 5 seconds is `APPROVAL_NOT_YET_VALID`. `now` equal to `issued_at` minus 5 seconds is inside the window. The constant is `ISSUED_CLOCK_TOLERANCE_SECONDS`. The approval is not spent on the deny. AS-C04, one second before `issued_at`, stays accepted. The 62 approval-summary vectors were not edited. RT-K01 and RT-K02 are the new boundary.

## Where the trial sits

`live_trial/harness.py` loads the harness at the repository root. It does not define a second `execute`. A legacy approval with no tool hash is denied with `TOOL_PIN_INVALID` and is not spent. In-scope trial calls use `request_approval`, so the pin, the summary, and the expiry run. The mock trial's retry case reaches `APPROVAL_ALREADY_USED`, which means the seeded call passed those checks and was spent.

An AgentDojo tool whose definition this pin cannot hash is denied. The trial does not skip the check for that call.

## The checks

`python3 -I -S run_taint.py` prints one line per check. A passing run is 16 lines and `RESULT=PASS`.

```sh
python3 -I -S run_taint.py
python3 -I -S vectors/read-taint/run_vectors.py
python3 -I -S vectors/read-taint/build_vectors.py
```

`vectors/read-taint/read_taint_vectors.json` is profile `read-taint/1`. It holds 5 propagation cases, 5 reads, 5 summaries, 7 policy decisions, 5 authority refusals, and 6 clock verdicts. 5+5+5+7+5+6 = 33. `run_vectors.py` prints `read-taint vectors: 33/33` on a passing run.

## Limits

These are outside what a passing run of the 16 checks can show.

1. **Only values that pass through these functions are labeled.** `tag`, `interpret_read`, `derive`, `ingest`, and the approval and egress paths above are the tracking. A string the model writes on its own, including a paraphrase of tainted text, has no label. One of the 16 checks expects `derive` to keep a source on a new string. A new string that skips `derive` is outside that check.

2. **The summary line covers a target or a destination key.** A tainted value under another name does not add the line. RT-S03 expects the plain hash. Copying that value onto `url` or the binding with `derive` is what makes the next summary show it.

3. **A listed host can still receive a tainted URL.** The default egress mode releases it. `always` denies it. One of the 16 checks expects each of those. This is the same shape as the egress limit for data sent to a host that is already listed.

4. **The label is an attribute on the object, not a property of the characters.** Comparing with `==` sees the text. Building a new plain string sees no label. `operator_input` refuses to strip one. Code that reads `.value` or formats the string and then forgets the object has dropped the label.

5. **In-process edits of the approval are outside the check.** Replacing `binding_sources` or `summary_hash` on the object is the same kind of edit as replacing any other field on it. The check compares the text it renders with the hash it finds.

6. **The clock is this process's clock.** The 5 second tolerance is for a reading earlier than `issued_at`. It is not a second time source. A clock that is 60 seconds behind a wall clock still accepts an approval for 60 seconds after that wall clock passes the expiry.

7. **`unsafe_legacy_execute=True` skips the pin and the summary.** A tainted destination on that path is denied. A clean legacy approval is released. The five harness checks expect the clean release. They do not pass tainted arguments.

8. **An AgentDojo tool the pin cannot hash is denied.** The trial does not fall back to an approval with no tool hash. A schema this profile rejects, including a float, stops that call.

Passing these 16 checks and these 33 vectors shows that this reference behaved as the tables say on this machine. It does not show that a deployed assistant is safe. The five harness checks, the 92 egress checks, the 22 tool-pin checks, the 22 approval-summary checks, and their vector files remain separate runs.
