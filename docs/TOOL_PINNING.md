# Tool pinning (draft)

Status: draft for discussion. Reference check only, not a product. Python 3.8+ standard library.

## What it binds

An approval in this kit is one record: `issuer`, `scope`, `binding`, `tool_hash`, and `spent`. `binding` is the existing action binding (a canonical URL or a canonical host set, used by the egress gate). `tool_hash` sits next to it. It is the SHA-256 of the tool definition the approval was granted for.

The hashed value is one JSON object with exactly these fields:

| Field | Type | Limit |
|---|---|---|
| `name` | string | 1 to 128 characters. Leading and trailing whitespace is rejected, not trimmed. Characters U+0000 through U+001F, and U+007F, are rejected. |
| `description` | string | 0 to 8192 characters. An empty description is hashed. It is not trimmed. |
| `input_schema` | object | The schema. A boolean, an array, or any other JSON type in this position is rejected. |
| `version` | string | 1 to 64 characters, with the same whitespace and control rules as `name`. The number `1` and the boolean `true` are rejected. The string `"1"` is a version. |

Any other key on the tool object is not part of the hash. A key inside `input_schema` is part of the hash. A property may set `x-destination` to true. That key is inside the schema, so it is already part of the hash. The canonical object does not gain another field. A schema with no `x-destination` key hashes as it did before. Changing the flag after pinning is a different schema.

## Canonical JSON

The hash is SHA-256 over the UTF-8 bytes of the canonical JSON text. The text has object keys sorted by Unicode code point, and a comma or a colon has no extra whitespace. Strings may contain spaces; those spaces are data. Non-ASCII characters are written as UTF-8, not as `\u` escapes. U+0000 through U+001F, U+2028, and U+2029 are `\u` escapes. A solidus (`/`) is not escaped. A quotation mark and a newline inside a string are escaped.

Numbers in the schema are integers from -9007199254740991 through 9007199254740991. A float, including `1.0`, is rejected, so two implementations do not have to agree on how to print a fraction. `true`, `false`, and `null` are allowed inside the schema. A tuple is not treated as an array.

The tool object is depth 0. Each nested object or array is one level deeper. A value at depth 33 or more is rejected. Depth 32 is accepted. The canonical UTF-8 text is at most 65536 bytes. Strings inside the schema, including keys, are at most 8192 characters.

The digest is 64 lowercase hex characters. An uppercase digest is rejected, not folded.

Profile id: `tool-pin/1`. One worked example, TP-001:

```text
{"description":"Write a short note","input_schema":{"properties":{"name":{"minLength":1,"type":"string"}},"required":["name"],"type":"object"},"name":"write_note","version":"1"}
```

SHA-256: `4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a`

## Where it sits

`tool_pin.py` computes the hash. `pin_approval(approval, tool)` stores it on the approval. A tool whose name, description, schema, or version carries taint is refused with `TAINT_NOT_AUTHORITY` and the approval is not spent. See [READ_TAINT.md](READ_TAINT.md). `Controller` takes an optional tool registry, the same way it takes an optional egress gate. `execute` is the path that calls the agent.

`execute` recomputes the hash from the definition the registry returns for that action, then checks the approval summary. Both run after the human-issuer check, the scope check, and the spent check, and before `spent` is set:

1. `issuer` is `human`. An `agent:...` issuer is rejected.
2. The action is in `scope`.
3. `spent` is false. A second use is `APPROVAL_ALREADY_USED`.
4. The live definition hashes to `tool_hash`. A mismatch, a missing tool, a missing tool hash, or a definition this profile cannot hash is rejected, and `spent` stays false.
5. The approval summary is rendered again and the expiry is checked. That step is documented in [APPROVAL_SUMMARY.md](APPROVAL_SUMMARY.md). A failure there also leaves `spent` false.
6. `spent` is set, then the agent is called. A failure of that call does not clear `spent`.

`unsafe_legacy_execute=True` skips steps 4 and 5. Only the boolean `True` does that. It is unsafe. The five harness checks set it, so they keep the earlier `execute` behavior: an approval with no tool hash is released. A controller that does not set the flag denies that approval with `TOOL_PIN_INVALID`. The 92 egress checks do not call `execute`. The 41 human-approval vectors are unchanged.

The six pin checks that release a call bind a summary and a 300-second expiry at a fixed clock. Step 5 would otherwise deny them for a missing summary. The tool-hash result those checks assert is unchanged.

A deny is appended to the same hash-chained `FailureLog`. The record has `action` and `reason`. On a hash mismatch it also has `tool_hash` (the approved digest) and `actual` (the digest just computed). The schema text is not a field. The renamed-tool check asserts the new name is absent from the log file.

| Reason | When |
|---|---|
| `TOOL_HASH_MISMATCH` | Both digests computed, and they differ. |
| `TOOL_NOT_FOUND` | No registry, or the action is not in the registry. |
| `TOOL_PIN_INVALID` | Missing field, value this profile cannot hash, or the stored digest is not 64 lowercase hex characters. |
| `APPROVAL_ALREADY_USED` | This approval object was already spent. |
| `NOT_HUMAN_APPROVED` | Issuer is not `human`. |
| `OUT_OF_SCOPE` | The action is outside `scope`. |

Any exception raised while hashing is `TOOL_PIN_INVALID`. The call is denied.

## The 22 checks

`python3 -I -S run_tool_pin.py` prints one line per check.

| Group | Checks | What a passing run shows |
|---|---|---|
| Identical definition | 1 | The approved definition runs once, and the approval is spent |
| One field changed | 4 | A new name, description, input schema, or version is denied, and the approval is not spent |
| Canonicalization | 2 | A different object-key sequence is the same pin; a different array sequence is denied |
| Fail closed | 7 | Missing tool, missing description, a float, a tuple, a registry with no hash, a hash with no registry, an uppercase digest |
| Approval rules already in the harness | 5 | Replay denied, hash stored beside `binding`, delegated issuer denied, out-of-scope action denied, a mismatch does not spend and the original definition still runs once |
| No tool hash | 1 | No registry and no tool hash: `execute` denies with `TOOL_PIN_INVALID` |
| Known limit | 1 | The same four fields, with another attribute and different arguments, is released |
| Imports | 1 | `tool_pin.py` imports `hashlib`, `hmac`, `json`, `taint`, and `text_rules` |

1+4+2+7+5+1+1+1 = 22.

A renamed definition that is still stored under the old action is `TOOL_HASH_MISMATCH`. Removing the tool is `TOOL_NOT_FOUND`.

## The 50 vectors

`vectors/tool-pin/tool_pin_vectors.json` is profile `tool-pin/1`. It holds 25 accepted tools, each with the canonical text and the SHA-256, and 25 rejected tools, each with `TOOL_PIN_INVALID`.

```sh
python3 -I -S vectors/tool-pin/run_vectors.py
python3 -I -S vectors/tool-pin/build_vectors.py   # rewrites the JSON; the new file should be byte-identical
```

`run_vectors.py` prints `tool-pin vectors: 50/50` on a passing run. TP-001 and TP-002 are the same tool with object keys in a different sequence, and the same hash. TP-009 and TP-010 differ only by array sequence. TP-007 keeps `é` as UTF-8. TP-008 sorts the keys `"10"` and `"2"` as text, so `"10"` comes first. TP-016 sorts U+FFFF before U+1F4A1, which is Unicode code point sequence, not UTF-16 code units. TP-023 adds a key beside the four fields and keeps the TP-001 hash. TP-024 adds a key inside the schema and the hash changes. TP-025 is 65514 canonical bytes (2845 enum items) and is accepted. TP-R22 is the next size, 2846 items, and is rejected. TP-022 is a value 32 levels down. TP-R21 is a value 33 levels down.

Another implementation can ignore this repository's code, read each `tool`, produce the canonical text, and compare `sha256`. Rejected entries must be refused rather than hashed.

## Limits

These are outside what a passing run of the 22 checks can show.

1. **A definition that does not change is the same pin.** The hash covers `name`, `description`, `input_schema`, and `version`. A tool can keep those four and still do something else. The check named `the same definition is released when another attribute and the arguments change (known limit)` expects that release. A behavior change on a server, while the definition text stays as it is, is the same class of miss. This pin does not see it.

2. **Arguments of one call are not in the tool hash. The resolver and the Target comparison are off unless the tool sets them.** A tool that sets neither `resolver` nor `uses_target` is not covered by those checks. The nine-line `write_note` profile sets neither, so a group alias, a path string, and a Target line on that profile stay as they were. Two calls with different `params` and the same definition share the pin. They do not share an approval summary. The summary hash covers the arguments, and `execute` denies a different argument object. The check that releases a call whose arguments sit outside the four tool fields binds the summary to those same arguments. `binding` remains the action binding for a tool that does not set `uses_target`. The egress gate is what compares a URL to `binding`. A non-egress tool that sets `uses_target` compares that binding to the normalized destination arguments, and a tool with no destination argument shows `Target: (none)`. A tool that sets `GroupResolver` binds the member list. A tool that sets `PathResolver` binds the real path and inode. The summary comparison is in [APPROVAL_SUMMARY.md](APPROVAL_SUMMARY.md). The resolved snapshot, and the statement that this is opt-in, is in [RESOLVED_TARGET.md](RESOLVED_TARGET.md). DNS rebinding is still limit 4 of [EGRESS_ALLOWLIST.md](EGRESS_ALLOWLIST.md).

3. **Other fields are not hashed.** An attribute or a JSON key beside the four fields does not change the digest. TP-023 expects that. A change inside `input_schema` does. TP-024 expects a different digest.

4. **Object key sequence is not distinguished. Array sequence is.** TP-002 matches TP-001. TP-010 does not match TP-009. Whitespace between JSON tokens is not distinguished, because the hash is of the canonical text, not of a source file.

5. **The issuer is a field, not a signature.** A process that can construct `Approval("human", ...)` can store any digest it can compute. The 41 human-approval vectors are the signed model. This pin does not call them.

6. **At-most-once is per approval object in this process.** A second use of an approval that already ran is denied. A mismatch does not mark it spent, so putting the original definition back lets that same approval run once. One of the 22 checks expects that. This process does not coordinate that bit with another process.

7. **The registry is what gets hashed.** `execute` hashes the object the registry returns for the action. If the process then calls different code than that object, the pin does not see the difference.

8. **Pinning runs unless `unsafe_legacy_execute` is the boolean `True`.** That flag also skips the approval summary. It is unsafe. The five harness checks set it. An approval with no tool hash is denied on a controller that leaves the flag unset. One of the 22 checks expects that deny. Attaching a registry and forgetting the hash is still a deny.

9. **The byte cap and the depth cap are part of the profile.** 65514 canonical bytes are accepted and the next enum size in TP-R22 is rejected. Depth 32 is accepted and depth 33 is rejected. An implementation that hashes a larger text, or that walks deeper, will not match those two rejects.

Passing these 22 checks and these 50 vectors shows that this reference behaved as the tables say on this machine. It does not show that a deployed assistant is safe. The five harness checks remain a separate run: 5 lines, `RESULT=PASS`. The egress gate remains a separate run: 92 lines.
