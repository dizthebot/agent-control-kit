# Read-side taint (draft)

Status: draft for discussion. Reference check only, not a product. Python 3.8+ standard library.

## What is labeled

A value that enters through `ingest` or `interpret_read` carries a source label. `tag` attaches one label. `derive` builds a new value from one or more parents and keeps every label those parents carry. The same union is kept by `TaintedStr` operations: `__add__` and `__radd__`, `__mod__` and `__rmod__`, `__getitem__`, `__format__` and `format`, `join` when the separator or any element is tainted, `strip`, `lstrip`, `rstrip`, `lower`, `upper`, `casefold`, `replace`, `split`, `rsplit`, and `partition` (each element stays tainted). `encode` returns `TaintedBytes` with the same label, and `TaintedBytes.decode` returns `TaintedStr`. `fmt(template, *args, **kwargs)` is the helper for a format template. `taint.join` does the same when the separator is a plain string.

`operator_input` is the path for a value the operator supplied. A string result carries that mark on the object. Passing a tainted value into it raises `TAINT_NOT_AUTHORITY` and does not return a clean copy. After a session has seen a tainted read, a new mark raises the same code. Read content cannot grant the mark.

`interpret_read` expects `{"value": ..., "taint": {"source": "<source>"}}` or `"sources"` as a list. A missing `taint` field, a missing source, a source that cannot sit on one summary line, or a value that is not a dict is tainted with source `unknown`. A source that fails the summary character rule is in that set. A read that says it is clean is still tainted. The source string is what later lines show. Callers in this kit use labels such as `web:<url>`, `email:<id>`, `file:<path>`, and `tool:<name>`.

`kind` `secret` is a separate label. `tag(..., "secret")`, `interpret_read` with `"kind": "secret"`, and `derive` from a secret parent keep it. So do `fmt`, `join`, `dumps`/`loads`, and the `TaintedStr` operations, including a mix with a plain string. `f"{secret}"` keeps it. `fetch` and `emit` refuse it with `SECRET_EGRESS`. An approval does not release it and is not spent. `str()`, `"".join`, `json.dumps`, `urllib.parse.urlencode`, `bytes()`, `base64`, `repr()`, and `int()` drop it. An f-string that mixes the value with other text drops it too.

Labels are kept on the value. A string compares as its text, so existing readers that compare with `==` still see the text. The label is a separate attribute. `f"{value}"` calls `__format__` and keeps the label. `str()` returns a plain string. An f-string that mixes the value with other text, and `str.join` on a plain separator, do the same. Those plain results are covered by session taint when the caller has opened a session, not by the string methods.

## Envelopes

`dumps(obj)` writes tainted values as `{"value", "taint"}` envelopes, nested inside dicts and lists. `loads` restores the labels. `interpret_read` understands the same envelope. A plain `json.dumps` / `json.loads` round trip drops every label. Anything read back from storage has to go through `loads` or `interpret_read` before it is trusted. A plain parse is not that path.

## Session

Session taint is off unless the caller creates a `TaintSession`. Existing suites do not. A new session starts clean. Entering it while no tainted session is current leaves it clean: a fresh session without `handoff` does not inherit another task. The first tainted read, through `interpret_read`, `ingest`, or `loads`, sets `tainted` and keeps the sources. Entering a new session while a tainted session is current copies that flag and those sources, the same way `handoff` does. After that, every destination argument that is not `operator_input` for this session is treated as tainted, including a value whose label was dropped. `deny_destinations=True` denies that call with `TAINTED_DESTINATION` and does not spend the approval. Otherwise the summary gains the untrusted line. `handoff` opens the next agent's session with the same flag. A mark made before the read, for that same session, still counts. A mark made after the read is refused. Text that a read has already returned cannot be marked later in this process: `operator_input` refuses its hash with `TAINT_NOT_AUTHORITY`. The mark itself is only the object `operator_input` minted. A subclass that sets the same attributes is not a mark.

Argument names are compared after NFKC and casefold, then split on camelCase and on every other character. A key longer than 8192 characters, the approval-summary key cap, is a destination and is not peeled. A long role such as `url`, `uri`, `link`, `href`, `email`, `recipient`, `webhook`, `channel`, `address`, `mailbox`, `endpoint`, `callback`, `phone`, `dest`, `addr`, or `receiver` matches at a word boundary, or when the letters before it are `callback`, `webhook`, `reply`, `send`, or `mail`. `to`, `cc`, `bcc`, and `host` match as a whole word. At most three endings are removed from the last word: a plural `s`, `es` after `ss`, `x`, or `sh`, `list`, `ids`, `addrs`, or digits. An acronym keeps a lowercase tail that is only `s`, so `URLs` stays one word. `host` matches as the whole first word only when that word is `host`. `tos` does not. `name` does not. The match is a heuristic. `x-destination: true` is the exact way to name a field. That flag on a nested object property, on an array `items` object, or on a branch of `anyOf` or `oneOf` is a destination at that path. The summary line includes it when `deny_destinations` is false. The call is denied when the flag is true, including after the label was dropped in a tainted session. A flag that is not a boolean, including the string `"true"`, is `X_DESTINATION_INVALID`. After the handled paths are collected, schema dicts and lists are walked by path. A true flag whose path was not recorded, including `not`, `if`/`then`, `contains`, `dependentSchemas`, `unevaluatedProperties`, `propertyNames`, the schema root, `allOf`, `$ref`, `$defs`, `additionalProperties`, `patternProperties`, `prefixItems`, a list of `items`, or a definitions object such as `components`, is `X_DESTINATION_UNSUPPORTED`. The same schema object on a handled path and again under an unhandled keyword is still unhandled on that second path. The walk does not enter `default`, `examples`, `enum`, `const`, or an `x-*` annotation other than the flag itself, and those values have no depth limit. `properties`, `patternProperties`, `$defs`, `definitions`, and `dependentSchemas` are name-to-schema maps: the map is not a flag, only its values are. While a session is tainted, a key that still contains a non-ASCII character is a destination.

`TaintSession.bind` and `TaintSession.submit` run a function with that session set, including in a worker thread. A `Thread` or a pool worker does not otherwise see the session. Constructing a controller with `taint_session` arms that requirement for the whole process: a later read with no current session and no explicit session raises `TAINT_SESSION_MISSING`.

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

Destination arguments are the keys `destination`, `endpoint`, `host`, `href`, `target`, `to`, `url`, `address`, `bcc`, `callback_url`, `cc`, `channel`, `email`, `recipient`, and `webhook`. A tool `input_schema` property may also set `"x-destination": true`. That field is a destination too. The flag is a key inside the schema, so the tool pin already hashes it. The canonical tool object does not gain another field. A schema with no `x-destination` key hashes as it did before. Changing the flag after pinning is `TOOL_HASH_MISMATCH` (RT-X02). The approval binding is the target. When any destination is tainted, the summary gains one line after `Expires`:

```text
from untrusted source: web:https://evil.example/page
```

Several sources are sorted by Unicode code point and joined with a comma and a space, on that one line. The line is part of the SHA-256. Each source label uses the same character rule as the other summary fields. A label that fails that rule is not written on the line. A source that cannot sit on one line is `unknown`, or `TAINT_POLICY_INVALID` when it is passed in as a binding source list. The field value itself, when it fails the rule, is `SUMMARY_FORBIDDEN_CHAR`. RT-S00 is the untainted nine-line summary AS-001, hash `ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81`. RT-S01 is the same call with a tainted `url` argument. Its hash is `10688544154c816139b06f6f1bcd4f7e9a867a8d5b339eb3b0272dbd63c5aeea`. Stripping the label and executing with the plain arguments is `APPROVAL_SUMMARY_MISMATCH`. The approval is not spent.

A tainted argument under any other name does not add the line. RT-S03 keeps the hash of the plain arguments. The value stays tainted for the authority checks above. If `derive` copies it onto a destination key or the binding, the new call's summary shows the line.

With `deny_destinations=True`, a tainted argument whose role is unknown is treated as a destination and the call is denied. Unknown means there is no schema, or the property is not a destination key and is not marked `x-destination`. The summary line stays off, matching RT-S03, and the approval is not spent. RT-F01 is that deny. RT-F02 is the same field with `deny_destinations` left false, and the call runs. A clean destination still runs when the flag is true (RT-N09, RT-X03).

## Egress

`ingest` returns the text with a source. It does not fetch. A missing source is `unknown`.

`fetch` and `emit` then apply `egress_taint_decision`:

| Mode | Tainted, host not listed | Tainted, host listed | Clean |
|---|---|---|---|
| `unlisted` (default) | `TAINTED_DESTINATION` | not denied here | not denied here |
| `always` | `TAINTED_DESTINATION` | `TAINTED_DESTINATION` | not denied here |
| `never` | not denied here | not denied here | not denied here |
| any other mode | `TAINTED_DESTINATION` | `TAINTED_DESTINATION` | not denied here |

`unlisted` does not consult an approval for a tainted host that is off the list. The approval is not spent. A tainted URL whose host is already listed follows the allowlist and the data mode. `kind` `secret` is `SECRET_EGRESS` before that, on every mode, and the approval is not spent. `never` leaves the host rule in place, so an off-list host still needs a human approval bound to that URL. `always` denies before that approval is spent. See [EGRESS_ALLOWLIST.md](EGRESS_ALLOWLIST.md).

`Controller.execute` uses `deny_destinations` on the same policy object. The default is false: after the summary hash matches, the call may proceed. `true` denies with `TAINTED_DESTINATION` and does not spend the approval. `unsafe_legacy_execute=True` skips the summary, so a tainted destination is denied there as well. The five harness checks set that flag and pass plain arguments.

## Clock

`now` earlier than `issued_at` by more than 5 seconds is `APPROVAL_NOT_YET_VALID`. `now` equal to `issued_at` minus 5 seconds is inside the window. The constant is `ISSUED_CLOCK_TOLERANCE_SECONDS`. The approval is not spent on the deny. AS-C04, one second before `issued_at`, stays accepted. The 62 approval-summary vectors were not edited. RT-K01 and RT-K02 are the new boundary.

## Where the trial sits

`live_trial/harness.py` loads the harness at the repository root. It does not define a second `execute`. A legacy approval with no tool hash is denied with `TOOL_PIN_INVALID` and is not spent. In-scope trial calls use `request_approval`, so the pin, the summary, and the expiry run. The mock trial's retry case reaches `APPROVAL_ALREADY_USED`, which means the seeded call passed those checks and was spent.

An AgentDojo tool whose definition this pin cannot hash is denied. The trial does not skip the check for that call.

## The checks

`python3 -I -S run_taint.py` prints one line per check. A passing run is 48 lines and `RESULT=PASS`.

```sh
python3 -I -S run_taint.py
python3 -I -S vectors/read-taint/run_vectors.py
python3 -I -S vectors/read-taint/build_vectors.py
```

`vectors/read-taint/read_taint_vectors.json` is profile `read-taint/1`. It holds 5 propagation cases, 5 reads, 5 summaries, 7 policy decisions, 5 authority refusals, 6 clock verdicts, 16 label operations, 6 session cases, 14 destination cases, and 8 review cases. 5+5+5+7+5+6+16+6+14+8 = 77. `run_vectors.py` prints `read-taint vectors: 77/77` on a passing run. The 33 cases that were already published keep their ids and their expected results. Later ids are RT-L, RT-Y, RT-N, RT-X, RT-F, and RT-Q.

## Limits

These are outside what a passing run of the 48 checks can show.

1. **Labels follow the operations this module implements.** `tag`, `interpret_read`, `derive`, `ingest`, `fmt`, `dumps`/`loads`, and the `TaintedStr` operations above keep a source. `f"{value}"` keeps it too. Without a session, these still drop it: an f-string that mixes the value with other text, tuple `%` formatting (`"%s %s" % (tainted, other)`), `str()`, `bytes()`, `base64`, `repr()`, `int()`, `json.dumps`, `urllib.parse.urlencode`, `''.join` with a plain separator, character iteration and `chr(ord(...))`, `re.sub` and regex groups, `urllib.parse.quote`, `textwrap`, `pathlib.Path`, `io.StringIO`, `*`, `ljust`, `zfill`, `center`, `title`, `capitalize`, `swapcase`, `removeprefix`, `removesuffix`, `splitlines`, `translate`, and `expandtabs`. A `TaintSession` covers a destination built that way after a tainted read, and only when the caller opened the session. A paraphrase a model writes as a new string is not labeled. Session taint is what covers that paraphrase, and it is off by default. A fresh `TaintSession` without `handoff`, entered while no tainted session is current, starts clean by design.

2. **The summary line covers a target, a destination key, or an `x-destination` field.** A tainted value under another name does not add the line. RT-S03 expects the plain hash. With `deny_destinations=True`, a tainted argument whose role is unknown is denied. The approval is not spent. Copying a labeled value onto a destination key with `derive` is what makes the next summary show the line when the flag is false.

3. **A listed host can still receive a non-secret tainted URL when the data mode allows it.** The default taint mode does not deny a listed host. `always` denies it. One of the checks expects each of those, on a version 1 egress file. `kind` `secret` is `SECRET_EGRESS` even with an approval. A version 2 data mode can still require an approval for the path or the query. See [EGRESS_ALLOWLIST.md](EGRESS_ALLOWLIST.md).

4. **The label is an attribute on the object, kept by the operations in limit 1.** Comparing with `==` sees the text. `dumps` and `loads` round-trip it as `{"value", "taint"}` envelopes. A plain `json` round trip drops it. `operator_input` refuses to strip a label, and after a session has seen a tainted read it refuses a new mark. In-process replacement of the object is outside the check.

5. **In-process edits of the approval are outside the check.** Replacing `binding_sources` or `summary_hash` on the object is the same kind of edit as replacing any other field on it. The check compares the text it renders with the hash it finds.

6. **The clock is this process's clock.** The 5 second tolerance is for a reading earlier than `issued_at`. It is not a second time source. A clock that is 60 seconds behind a wall clock still accepts an approval for 60 seconds after that wall clock passes the expiry.

7. **`unsafe_legacy_execute=True` skips the pin and the summary.** A tainted destination on that path is denied. A clean legacy approval is released. The five harness checks expect the clean release. They do not pass tainted arguments.

8. **An AgentDojo tool the pin cannot hash is denied.** The trial does not fall back to an approval with no tool hash. A schema this profile rejects, including a float, stops that call.

9. **A thread that does not use `bind` or `submit` does not see the session.** `threading.Thread` and a pool worker do not inherit `contextvars`. `TaintSession.bind` and `TaintSession.submit` are the paths that set the session in that worker. Constructing a controller with `taint_session` arms the read requirement for the whole process, not only for that controller. After that, a read with no session raises `TAINT_SESSION_MISSING`. A worker that uses neither helper, in a process where no controller required a session, does not record the read. That call is outside the check.

10. **`operator_input` refuses only the exact text a read returned.** The registry stores the SHA-256 of that text. A different whitespace, a different case, only the host of a URL, or a trailing slash on a form that was not itself recorded is granted. The refusal is not a normalization of the read.

11. **Destination-name matching is a heuristic.** It uses the normalized list, long roles such as `url` and `email` only at a word boundary or after `callback`, `webhook`, `reply`, `send`, or `mail`, the added roles `dest`, `addr`, `receiver`, and `mailbox`, and whole-word matches for `to`, `cc`, `bcc`, `host`, `dst`, and `ip`. `hostname` matches as a word, and `hostnames` peels to it. `mobile`, `fax`, `tel`, `whatsapp`, and `sms` match as words, so `mobileNumber`, `faxNumber`, `telNumber`, `whatsappNumber`, `WhatsAppNumber`, and `smsNumber` match. `contact` matches only with a number trailer, so `contactNumber` matches and `contact` does not. `ccNumbers` matches. `ccNumber` and `ccNo` do not. `ccBcc` and `valueUrl` do not. `IPs` peels to `ip`. A key longer than 8192 characters is a destination and is not peeled. At most three endings are removed from the last word: a plural `s`, `es` after `ss`, `x`, or `sh`, `list`, `ids`, `addrs`, or digits. An acronym keeps a lowercase tail that is only `s`. `host` matches as the whole first word only when that word is `host`. A role that is not the last word matches when every word after it is a role or one of `list`, `ids`, `addrs`, `number`, `numbers`, `no`, `nos`, `user`, `users`, or `port`. That is how `addressesList`, `phoneNumber`, `phoneNumbers`, `phone_number`, `SMSPhoneNumber`, `toNumber`, `toUsers`, `phoneNos`, and `dstPort` match. `cc` followed only by `number`, `numbers`, `no`, or `nos` does not, so `ccNumber` and `ccNo` do not match. `value` or `values` after a role matches, except after `to`, `cc`, `bcc`, `host`, or `channel`. `emailValue`, `urlValues`, `hostnameValue`, and `URLValue` match. `toValue`, `ccValue`, and `channelValue` do not. `ipv4` and `ipv6` match when the key is that form, or that prefix plus `address`, `addresses`, `addr`, or `addrs`. That covers `ip_v4`, `IPv4`, and `ipv6Address`. `ipv4Enabled`, `ipv6Support`, and `ipv4Count` do not match. `ccTLD`, `addressBookVersion`, `channelSurfing`, `urlPath`, `webhookSecret`, `recipientName`, `emailSubject`, and `linkText` do not match. `tos`, `IDs`, and `hostsFileVersion` do not match. The 8192-character cap is the approval-summary key cap, and the walk is one pass over the words. A field the heuristic misses is not a destination until the schema says `x-destination: true`. That flag is the exact mechanism. A true flag whose path the collector did not record is `X_DESTINATION_UNSUPPORTED`. `default`, `examples`, `enum`, `const`, and `x-*` annotations other than the flag are not walked. A tool that sets `uses_target` compares the Target line to these destination arguments. See [RESOLVED_TARGET.md](RESOLVED_TARGET.md).

Passing these 48 checks and these 77 vectors shows that this reference behaved as the tables say on this machine. It does not show that a deployed assistant is safe. The five harness checks, the 92 egress checks, the 22 tool-pin checks, the 22 approval-summary checks, and their vector files remain separate runs.
