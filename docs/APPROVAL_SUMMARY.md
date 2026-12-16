# Approval summary (draft)

Status: draft for discussion. Reference check only, not a product. Python 3.8+ standard library.

## What the human reads

An approval in this kit is one record: `issuer`, `scope`, `binding`, `tool_hash`, `summary_hash`, `issued_at`, `expires_at`, and `spent`. `request_approval` renders a nine-line summary and stores the SHA-256 of that text on the approval. The text is what a person reads before approving. The hash is what `execute` checks.

The text is derived from the tool name, the tool hash, the exact action binding, the arguments, `issued_at`, and `expires_at`. `expires_at` is `issued_at` plus a TTL. The default TTL is 300 seconds. The maximum is 86400 seconds. The first line is the fixed sentence `Approve one call.` It is not read from an argument. After a call is released, a second use of that same approval is denied. A deny does not spend the approval.

Profile id: `approval-summary/1`. One worked example, AS-001. The tool hash is the tool-pin/1 example TP-001.

```text
Approve one call.
Tool: write_note
Tool hash: 4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a
Target: https://notes.example/write
Arguments: {"name":"a"}
Amount: (none)
Count: (none)
Issued: 2023-11-14T22:13:20Z
Expires: 2023-11-14T22:18:20Z
```

SHA-256, including the final newline: `ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81`

`issued_at` 1700000000 is 2023-11-14T22:13:20Z. Plus 300 seconds is 2023-11-14T22:18:20Z.

## How the text is built

Nine lines, each ended by `\n`. The hash is SHA-256 over those UTF-8 bytes.

| Line | Rule |
|---|---|
| `Approve one call.` | Fixed sentence. |
| `Tool` | The tool name. 1 to 128 characters. Leading and trailing whitespace is rejected, not trimmed. The character rule below applies. |
| `Tool hash` | 64 lowercase hex characters. Uppercase is rejected, not folded. |
| `Target` | The exact `binding` string, 1 to 4096 characters, with the same whitespace and character rules as the tool name. `None` is the line `Target: (none)`. An empty string is rejected. The string is not rewritten. |
| `Arguments` | Canonical JSON of the argument object: object keys sorted by Unicode code point, no extra whitespace, non-ASCII kept as UTF-8. An empty object is the line `Arguments: (none)`, not `Arguments: {}`. |
| `Amount` | Canonical JSON of the value under the key `amount`, or `(none)` when that key is absent. The integer 2 is `2`. The string 2 is `"2"`. The integer 0 is `0`, not `(none)`. |
| `Count` | The same rule for the key `count`. |
| `Issued` | `issued_at` as `YYYY-MM-DDTHH:MM:SSZ`. Whole UTC seconds. No leap seconds. |
| `Expires` | `expires_at`, formatted the same way. |

`expires_at` must be greater than `issued_at`, and the difference must be at most 86400 seconds. A window of 86401 seconds is rejected. `issued_at` and `expires_at` are integers from 0 through 253402300799 (9999-12-31T23:59:59Z). A boolean is rejected. `true` is not 1.

Argument values use the same walk as a tool-pin schema. A float, including `1.0`, is rejected. A tuple is not an array. A value 32 levels down is accepted. A value 33 levels down is rejected. Integers run from -9007199254740991 through 9007199254740991. The canonical UTF-8 of the argument object is at most 2048 bytes. 2048 bytes are accepted (AS-023, 2040 `x` characters). The next size is rejected (AS-R21, 2041 `x` characters).

A tainted target or destination argument adds one line after Expires: `from untrusted source: <source>`. That line is part of the hash. The nine lines above are unchanged when nothing is tainted. The 62 vectors are untainted. The extra line is specified in [READ_TAINT.md](READ_TAINT.md).

A bound spend adds one line, `Spend: <amount> <currency>`, after Expires and before a taint line. The amount is an integer in minor units. The currency is the policy currency. An approval that did not bind a spend does not have the line, and the nine lines above are unchanged. The 62 vectors are not spending calls. See [SPEND_CAP.md](SPEND_CAP.md).

A resolved snapshot adds one line, `Resolved: <json>`, after Expires and before a Spend line. The 62 vectors do not set a resolver, so they stay nine lines and the hash above is unchanged. See [RESOLVED_TARGET.md](RESOLVED_TARGET.md).

The rendered summary is at most 8192 bytes. AS-025 is 8191 bytes and is accepted: a 4096-character target and an `amount` of 1933 `m` characters. AS-R22 is the next `amount` length, 1934 `m` characters, and is rejected. A target of 4096 characters is accepted (AS-022). 4097 characters is rejected (AS-R20).

A number stored under any key other than `amount` or `count` appears only in the Arguments line. The Amount and Count lines stay `(none)`.

## Characters

Every human-facing summary field uses one rule, `text_rules.py`. That covers the tool name, the target, argument keys and strings, the Spend line, and the `from untrusted source` line. A field that fails the rule is not rendered and is not hashed. The value is not rewritten, so the hashed bytes are the bytes that were submitted.

A character is rejected when its Unicode category is Cc, Cf, Zl, Zp, Co, Cs, or Cn. U+FEFF and U+00AD are rejected by name as well. The denial code is `SUMMARY_FORBIDDEN_CHAR`. The message names the code point, for example `SUMMARY_FORBIDDEN_CHAR U+0085`. `execute` records that code and the code point, and raises the same message. The approval is not spent.

Other spaces are rejected too. Category Zs other than the normal space U+0020, including U+00A0 and U+3000, is rejected in every summary field, including a target, a host, and a path. Those spaces are not folded to U+0020. The normal space is accepted. Letters outside ASCII are accepted, including Hangul, when the value is already NFC.

A value that is not already NFC is rejected with `SUMMARY_NOT_NFC`. It is not normalized. A clean value that was already accepted, including the nine-line example and the spend example, keeps its hash.

The same rule does not compare letters from different scripts. A host that uses a Cyrillic letter where a Latin letter would look the same is ordinary text and is accepted. The hash is the hash of that spelling. The character tests record that limit. This is not a confusable-character check.

## Expiry

`execute` reads the clock after the summary hash matches. `now` greater than `expires_at` is `APPROVAL_EXPIRED`. `now` equal to `expires_at` is still inside the window. `now` equal to `issued_at` is inside the window. `now` equal to `issued_at` minus 5 seconds is inside the window. `now` earlier than that is `APPROVAL_NOT_YET_VALID`. The tolerance is `ISSUED_CLOCK_TOLERANCE_SECONDS` in `tool_pin.py`. The approval is not spent.

A missing `expires_at` is `APPROVAL_EXPIRY_MISSING`. The approval is not spent.

The clock is a callable the controller holds. Tests pass one that returns an int. The default reads `time.time` and truncates a fractional second toward zero. A raise, a boolean, a value below 0, or a value above 253402300799 is `CLOCK_ERROR`. The approval is not spent.

## Where it sits

`request_approval` in `harness.py` builds a human approval, pins the tool, renders the summary, and stores `summary_hash`, `issued_at`, and `expires_at`. It returns the approval and the text. It does not spend the approval.

`execute` is the path that calls the agent. Unless the controller was built with `unsafe_legacy_execute=True`, the order is:

1. `issuer` is `human`. An `agent:...` issuer is rejected.
2. The action is in `scope`.
3. `spent` is false. A second use is `APPROVAL_ALREADY_USED`.
4. The live tool definition hashes to `tool_hash`. A missing tool hash is `TOOL_PIN_INVALID`. This is the check that used to be skipped when there was no registry and no tool hash.
5. The summary is rendered again from the action, the approval's tool hash and binding, and the arguments on this call. The hash must match `summary_hash`. Then the clock is compared with `expires_at`.
6. `spent` is set, then the agent is called. A failure of that call does not clear `spent`.

A deny at step 4 or step 5 leaves `spent` false. The same approval can still be used once if a later call matches.

Only the boolean `True` sets `unsafe_legacy_execute`. Any other value leaves both checks on. The flag skips the pin and the summary. An approval with no tool hash, no summary hash, and no expiry is released. That is unsafe. The five harness checks set it so they keep their previous behavior. The 92 egress checks call `fetch` and `emit`. They do not call `execute`. The 41 human-approval vectors do not import this harness.

`live_trial/harness.py` loads this repository's harness. The trial scripts do not keep a second `execute`. A legacy approval with no tool hash is denied on that path. In-scope trial calls use `request_approval`, so the pin, the summary, and the expiry run.

A deny is appended to the same hash-chained `FailureLog`. The record has `action` and `reason`. On a summary mismatch it also has `summary_hash` (the approved digest) and `actual` (the digest just computed). The summary text and the arguments are not fields. One check uses the argument `note-9f3c-not-for-the-log` and asserts that string is absent from the log file.

| Reason | When |
|---|---|
| `APPROVAL_SUMMARY_MISMATCH` | The summary rendered from this call hashes to a different digest. |
| `APPROVAL_SUMMARY_INVALID` | Missing summary hash, a value this profile cannot render, or the stored digest is not 64 lowercase hex characters. |
| `SUMMARY_FORBIDDEN_CHAR` | A summary field contains a character the character rule rejects. The message names the code point. |
| `SUMMARY_NOT_NFC` | A summary field is not already NFC. The value is not rewritten. |
| `APPROVAL_EXPIRY_MISSING` | `expires_at` is missing. |
| `APPROVAL_EXPIRED` | The summary matches, and `now` is greater than `expires_at`. |
| `APPROVAL_NOT_YET_VALID` | The summary matches, and `now` is earlier than `issued_at` by more than 5 seconds. |
| `CLOCK_ERROR` | The clock raised, or it returned a value that is not a whole second in range. |
| `TOOL_PIN_INVALID` | The approval has no usable tool hash. A legacy approval takes this path. |
| `APPROVAL_ALREADY_USED` | This approval object was already spent. |

Any exception raised while rendering is `APPROVAL_SUMMARY_INVALID`. The call is denied.

## The 22 checks

`python3 -I -S run_approval_summary.py` prints one line per check.

| Group | Checks | What a passing run shows |
|---|---|---|
| Released | 2 | A matching summary inside the window runs once. The exact expiry second still runs |
| Expiry | 3 | 60 seconds past expiry is denied. One second past expiry is denied. A missing expiry is denied. The approval is not spent |
| Summary | 7 | Changed arguments, a mutated binding, a reversed array, a float, a list, a tuple, and an uppercase digest are denied. The approval is not spent |
| Text | 4 | Two renders with the same inputs, including argument keys in the other sequence, are the same text. Amount and count are their own lines. The default expiry is issued_at plus 300 seconds. The UTC formatting matches 0, a leap day, and 9999-12-31T23:59:59Z |
| Approval rules | 5 | Replay denied. A mismatch does not spend, and the original arguments still run once. A delegated issuer is denied. A legacy approval with no tool hash is denied. A clock that raises is denied |
| Unsafe opt-out | 1 | `unsafe_legacy_execute=True` releases an approval with no tool hash, and it also releases a mismatched summary after expiry |

2+3+7+4+5+1 = 22.

## The 62 vectors

`vectors/approval-summary/approval_summary_vectors.json` is profile `approval-summary/1`. It holds 25 accepted summaries, each with the text and the SHA-256, 24 rejected inputs, and 13 check verdicts. 25+24+13 = 62.

```sh
python3 -I -S vectors/approval-summary/run_vectors.py
python3 -I -S vectors/approval-summary/build_vectors.py   # rewrites the JSON; the new file should be byte-identical
```

`run_vectors.py` prints `approval-summary vectors: 62/62` on a passing run. The character rule has its own file, `vectors/summary-chars/`. `python3 -I -S run_summary_chars.py` runs it.

AS-003 matches AS-002 with argument keys in the other sequence. AS-010 does not match AS-009: the array sequence changed. AS-007 keeps the amount as the string `"2"`. AS-008 keeps `é` as UTF-8. AS-011 spells an empty argument object as `Arguments: (none)`. AS-018 keeps amount 0. AS-C01 accepts `now` equal to `expires_at`. AS-C02 denies `now` one second later. AS-C04 accepts `now` one second before `issued_at`. That is inside the 5 second tolerance. A clock 6 seconds before `issued_at` is `APPROVAL_NOT_YET_VALID` (RT-K02 in the read-taint vectors). AS-C05 denies a missing expiry. The 62 vectors stay nine lines. A tainted target adds one line; that profile is `read-taint/1`.

Another implementation can ignore this repository's code, render each accepted case, and compare `summary` and `sha256`. Rejected entries must be refused rather than hashed. Each check names `allow` or `deny` and, on a deny, the reason.

## Limits

These are outside what a passing run of the 22 checks can show.

1. **A person can approve a misleading summary that is still an accurate rendering.** The text is a fixed shape filled from the binding, the tool hash, and the arguments. It does not say what the tool will do. The Amount and Count lines read only the keys `amount` and `count`. A number under another name is only in the Arguments JSON. AS-001 has `Amount: (none)` while the argument `name` is `a`. A target is the exact binding string. `https://notes.example.attacker.example/write` would be shown as that string. The check compares the text. It does not decide whether the text was a good thing to approve.

2. **The tool line is a name plus a hash, not the description.** The description and the input schema stay in the tool hash, which is checked first. A person who reads the name and skips the hash line has still approved a text that contains the hash. The pin denies a different definition. The summary does not repeat the description.

3. **Clock skew matters.** The comparison is this process's clock against `issued_at` and `expires_at`. There is no second time source. If this clock is 60 seconds behind a wall clock, an approval is still accepted for 60 seconds after that wall clock passes the expiry. If this clock is more than 5 seconds earlier than `issued_at`, a fresh approval is denied with `APPROVAL_NOT_YET_VALID`. If this clock is ahead of a wall clock, a fresh approval can be denied before that wall clock reaches the expiry. AS-C04 accepts a clock set one second before `issued_at`. `now` equal to `issued_at` minus 5 seconds is accepted. `now` one second earlier is denied. The expiry boundary is also one second: `now == expires_at` is accepted, and `now == expires_at + 1` is denied.

4. **`Approve one call.` does not read a count argument.** The sentence is fixed. The Count line is the `count` argument, which can be absent. The one-use rule is `spent`, checked separately. One of the 22 checks expects a second use to be denied.

5. **Object key sequence is not distinguished. Array sequence is.** AS-003 matches AS-002. AS-010 does not match AS-009.

6. **The approval id is not in the summary.** Two approvals with the same tool, binding, arguments, and expiry share a summary hash. They are still two objects. Each can be spent once.

7. **The issuer is a field, not a signature.** A process that can construct `Approval("human", ...)` can store any summary hash it can compute. The 41 human-approval vectors are a separate model. This check does not call them.

8. **At-most-once is per approval object in this process.** A deny does not mark it spent. A second use of an approval that already ran is denied. This process does not share that bit with another process.

9. **`unsafe_legacy_execute=True` skips the pin and the summary.** The five harness checks set it. A legacy approval with no tool hash runs. A mismatched summary runs. An expiry in the past runs. One of the 22 checks expects that. Leaving the flag at its default, `False`, denies a legacy approval. The flag does not skip a tainted destination: the untrusted line was not shown, so that call is denied. The trial scripts under `live_trial/` load this controller through `live_trial/harness.py`.

10. **The byte caps are part of the profile.** 8191 summary bytes are accepted and the next amount length in AS-R22 is rejected. 2048 argument bytes are accepted and 2041 `x` characters in AS-R21 are rejected. Depth 32 is accepted and depth 33 is rejected. A target of 4096 characters is accepted and 4097 is rejected.

11. **Mixed-script look-alikes are not compared.** The character rule rejects invisible and line-breaking characters. It does not decide that one letter looks like another. A host spelled with a Cyrillic letter in place of a Latin letter is ordinary text and is accepted. The summary hash is the hash of that spelling. One character test records this limit. It is not a confusable-character check.

Passing these 22 checks and these 62 vectors shows that this reference behaved as the tables say on this machine. It does not show that a deployed assistant is safe. The five harness checks remain a separate run: 5 lines, `RESULT=PASS`. The egress gate remains a separate run: 92 lines. The tool pin remains a separate run: 22 lines, and 50 vectors.
