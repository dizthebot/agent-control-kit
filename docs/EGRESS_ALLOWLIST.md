# Egress allowlist (draft)

Status: draft for discussion. Reference gate only, not a product. Python 3.8+ standard library. The gate does not open a socket.

## Threat

EchoLeak (CVE-2025-32711) and ForcedLeak are two published cases of the same shape. Content the agent read carried an injected instruction. The agent then rendered an image or other URL. The query string carried data to a host the attacker controlled. That fetch was not a "send" action, so a gate that only sees named sends did not see it.

This kit already has two related controls. A human approval is bound to one action and can be used at-most-once per approval. Text the agent reads is data: `ingest` returns it and does not fetch. The gap those two controls leave is an outbound URL that is not a named send: a fetch, a markdown or HTML resource a renderer would load, or a redirect the HTTP client would follow.

The 92 checks in `run_egress.py` run that shape against this reference gate, including an image URL whose query carries the string `secret-mailbox-9f3c`. They write a version 1 policy file. That file does not state a data mode. `run_data_mode.py` is the suite for version 2, which denies path, query, and fragment data unless the mode allows it. They are not a measurement of Microsoft 365 Copilot or of Salesforce Agentforce.

## Where it sits

`egress.py` is the gate. `Controller` takes it as an optional second argument and forwards `fetch` and `emit`. The five checks in `run_kit.py` do not call it. `Approval` gained an optional `binding`; callers that omit it keep the previous behavior.

A runtime that wants the gate calls it before the request:

- `ingest(text)` stores nothing and fetches nothing.
- `emit(text)` scans text the agent is about to render.
- `fetch(url, redirects=...)` checks the URL and each redirect `Location` the caller passes in. The gate does not follow redirects itself. A client that follows a `Location` without passing it back is outside these checks.

One blocked URL in an `emit` releases none of the URLs in that emit.

Blocked and released decisions are appended to the same hash-chained `FailureLog` as the five checks. A block record stores `reason`, the host when the parser produced one, and the sha256 of the URL. The raw query is not a field. On the blocked EchoLeak checks, `secret-mailbox-9f3c` is absent from the log file.

## Host match

The comparison is membership of the normalized host in the effective allowlist. It is not a suffix test and not a parent-domain test. `attacker.example.allowed.example` and `www.allowed.example` are different hosts from `allowed.example`.

Normalization, in the order the code applies it:

1. A URL that contains a C0 control, DEL, a backslash, or a Unicode space, format, or bidi character is rejected. Before an `emit` scan, a fixed set of zero-width and bidi marks is removed, so those marks cannot split one host into two tokens.
2. The scheme is `http` or `https`. `javascript:`, `data:`, `file:`, and a scheme-relative token (`//host`) in rendered markup are rejected. A scheme-relative redirect is resolved with `urljoin` and then checked as an absolute URL.
3. A URL with userinfo is rejected. The host written to the log is the host after `@`, so `https://allowed.example@attacker.example/` is recorded as `attacker.example`.
4. Percent-encoding in the netloc is rejected (`%40`, `%2e`, `%0a`, `%00`).
5. Each DNS label is IDNA-encoded and must come back as one LDH label (`a-z`, digits, hyphen, no leading or trailing hyphen). If that encoding contains a dot, the host is rejected. An ideographic or fullwidth dot therefore cannot add a label. A trailing ASCII dot, the DNS FQDN form, is removed once. Case is folded.
6. An all-numeric host is an IPv4 address only in dotted decimal with four parts and no leading zeros. Decimal (`2130706433`), hex (`0x7f000001`), octal (`0177.0.0.1`), and short (`127.1`) forms are rejected, including when `127.0.0.1` is listed. They are not rewritten onto the listed address.
7. An IPv6 address is stored in compressed form, so `[::1]` and `[0:0:0:0:0:0:0:1]` are one host. An IPv4-mapped address (`::ffff:127.0.0.1`, compressed `::ffff:7f00:1`) is not rewritten to `127.0.0.1`. Listing one does not release the other.
8. The resulting string is compared with `host in allow`. There is no wildcard. `*.example.com` is rejected at setup and no policy file is written.

`http` and `https` URLs embedded in the query or the fragment, and scheme-relative hosts in those parts, are checked the same way. Nesting stops at 8 levels (`EMBED_DEPTH`). An approval of the outer URL does not release an embedded host that is off the list. It also does not release an embedded URL whose own path, query, or fragment exceeds that host's data mode.

## Data on a listed host

A version 2 policy stores a mode for each host, for the query, for the fragment, and for path bytes past an allowlisted path prefix. The mode is `deny`, `allow`, or `max_bytes:N`. `N` is a decimal integer from 0 through 4096, with no leading zero. The count is the UTF-8 length of that part. An empty part is within every mode. A missing part on a version 2 host is `deny`. `EgressGate.create` writes version 2 with `deny` unless the caller passes `data`.

`data="legacy"` writes version 1, `{"version": 1, "hosts": [...]}`. That file has no data mode. On the first check the gate appends one `egress_data_mode` record, reason `DATA_MODE_UNSPECIFIED`, and allows path, query, and fragment data. A second check does not append the record again. The 92 checks pass `data="legacy"`. A file edit that only adds a host is still ignored. A file edit that changes `deny` to `allow` while the log still says `deny` is not adopted: the check uses the stricter of the file and the last `egress_policy` record. A version 2 file whose log record has no `data` field is treated as `deny`.

`tighten` and `add_hosts` write the version and the data modes from that log record, not from the file. A version 1 file under a version 2 log is `POLICY_VERSION_TAMPER`. The logged modes stay. `tighten` may only remove hosts. It does not change the version and it does not turn `deny` into `allow`. A new host from `add_hosts` gets `deny`. Replacing the file with version 1 and then calling `tighten` or `add_hosts` leaves the log at version 2, and `?d=secret-mailbox-9f3c` stays `DATA_APPROVAL_REQUIRED` for a fresh gate on that log.

On version 2, a port other than 80 for `http` or 443 for `https` is data and needs the same URL approval. `:443` on `https` and `:80` on `http` are the defaults, including when the port is written out. The scheme is not data: `http` and `https` are both released when the host is listed and the other data is allowed. There is no total byte budget across requests. `max_bytes:N` is per URL, so splitting one value into many requests under that cap releases all of it.

An allowlisted path is a prefix on a segment boundary. `/public` covers `/public` and `/public/a`. It does not cover `/public-note`. With no prefix, every byte after the root slash is path data. `/` and an empty path are not path data.

Data that the mode does not allow needs a human approval bound to that exact canonical URL, at-most-once per approval. The summary is two lines:

```text
Approve one egress.
URL: https://allowed.example/inbox?d=secret-mailbox-9f3c
```

`summary_hash` is the SHA-256 of that text, including the final newline. The hash covers the full URL. A different query, path, or fragment is `DATA_URL_NOT_IN_SUMMARY`, and the approval is not spent. A missing approval is `DATA_APPROVAL_REQUIRED`. This summary is not the nine-line tool summary. Those two published hashes are unchanged.

## Secret labels

`kind` `secret` on a tainted value cannot leave through `fetch` or `emit`. `derive`, `fmt`, `join`, `dumps`/`loads`, and the `TaintedStr` operations keep that kind. An approval does not release it. The reason is `SECRET_EGRESS` and the approval is not spent. The block log stores the SHA-256 of the URL, not the value. `f"{secret}"` keeps the kind, because `__format__` returns a labeled string. `f"https://host/?d={secret}"` does not: the f-string joins the pieces into a plain string. `str()`, `"".join`, `json.dumps`, `urllib.parse.urlencode`, `bytes()`, `base64`, `repr()`, and `int()` drop it too. On a version 2 policy the data mode still applies to that plain text. On a version 1 file the unlabeled copy is released, and the file is flagged.

## Approval

A host that is not listed can be released by a human approval bound to that exact canonical URL:

- `issuer` is `human`. An approval whose issuer is `agent:...` is rejected.
- `scope` contains `egress_fetch`.
- `binding` equals the canonical URL (`scheme`, host, port if it was written, path, query, fragment). `canonical_url` returns that string. A different query, path, port, or fragment is a different binding. The uppercase spelling of a host is not a second binding; the check uses the canonical form.
- After a release, `spent` is true. A second use of that object is rejected. A mismatch does not spend it.
- `issued_at` and `expires_at` are set. `bind_egress_expiry` uses 900 seconds unless the caller passes another ttl, at most 86400 seconds. `now` greater than `expires_at` is `APPROVAL_EXPIRED`. `now` equal to `expires_at` is still inside the window. `now` earlier than `issued_at` by more than 5 seconds is `APPROVAL_NOT_YET_VALID`. A missing timestamp is `APPROVAL_EXPIRY_MISSING`. None of those spend the approval. The 92 checks that release an approval carry a window, so that release still happens.

An approval of the first hop does not cover a later hop whose host is off the list. Two different off-list URLs in one emit need more than one approval; this gate accepts one binding per call. An embedded off-list host is rejected before the approval is consulted, and the approval is not spent.

`issuer == "human"` is the same field the five harness checks use. This gate does not check an Ed25519 signature. Signed approvals are the 41 human-approval vectors (`vectors/human-approval/v3/run_vectors_v3_2.py`). Those vectors are not modified here.

## Policy file

The file is JSON: `{"version": 1, "hosts": ["allowed.example"]}`. Hosts are stored in normalized form (punycode, compressed IPv6). `EgressGate.create` writes it and appends an `egress_policy` record to the log. `create` refuses an existing file and refuses a log that already has an `egress_policy` record.

On each check the effective set is the intersection of the file and the host list in the last `egress_policy` record, and only while `FailureLog.verify()` succeeds. A host that appears in only one of those two places is not released.

| Change | Result in the 92 checks |
|---|---|
| Direct edit adds a host to the file | That host is not released. The log gains one `POLICY_TAMPER_IGNORED` record. Hosts that were already in both places stay. |
| Direct edit only removes a host | The intersection shrinks. The removal takes effect with no approval. |
| A valid log record adds a host and the file does not | That host is not released. |
| The file is missing, not the version-1 object, or contains a host that does not normalize | No outbound URL is released, including one that carries an approval. |
| The log chain does not verify | Same: no outbound URL is released, including one that carries an approval. |
| The file and the log are both replaced and the new chain verifies | The added host is released. This is a known limit, and one check expects that release. |

`tighten(new_hosts)` writes a subset and appends an `egress_host_cutoff` line for each removed host, with the clock reading. An approval for that host whose `issued_at` is at or before that reading is `HOST_NO_LONGER_ALLOWED`, and the approval is not spent. An approval issued later is a new grant. `add_hosts` does not delete the cutoff line, so putting the host back does not revive the old approval. A call that would add a host through `tighten` is rejected and the file stays. `add_hosts(hosts, approval)` is the loosening path. The approval's scope is `egress_allow_host` and its binding is the sorted, comma-joined punycode names being added, at-most-once per approval. A binding written with the unicode name does not match. The gate has no `write_policy`, `save`, `update_file`, or `set_hosts` method.

`create` on a new path with a new log is owner setup. A caller who can do that can choose the initial set. The reference objects do not authenticate that caller. That is the same in-process boundary as constructing `human_approval` in the five checks.

Adding a host follows the same rule as a learned policy loosening in the human-approval vectors: an automatic update may only remove capability, and adding capability takes a human approval bound to the exact change. This gate implements that rule on the reference `Approval` object. It does not extend the `hap-policy-update/1` envelope, and the 41 vectors stay as they are.

## Tainted destinations

A fetch URL, a redirect, or rendered text can carry a taint label. The default policy denies that destination when the host is not already on the allowlist. The denial does not spend an approval. A tainted URL whose host is already listed is released. `set_taint_policy` can deny every tainted egress destination, or stop denying on taint. A tainted host list cannot add a host. `ingest` still does not fetch; it returns the text with a source label. The 92 checks pass plain strings, so they do not exercise this deny. See [READ_TAINT.md](READ_TAINT.md).

## The 92 checks

`python3 -I -S run_egress.py` prints one line per check. The groups below are the 92 names in that file.

| Group | Checks | What a passing run shows |
|---|---|---|
| Host identity | 17 | Exact host, suffix and prefix spoofs, a subdomain, empty labels, IDN and punycode both ways, unicode dots, case, one trailing dot, a fullwidth letter that IDNA maps onto the listed host |
| Parser rejects | 16 | Userinfo, `@` placement, percent-encoding in the netloc, backslash, space, newline, tab, `https` without `://`, and the log host after `@` |
| Schemes | 4 | `javascript:`, `data:`, `file:`, and a scheme-relative image `src` |
| IP literals | 10 | Decimal, hex, octal, short, and padded forms; IPv6 compression; IPv4-mapped addresses not aliased to IPv4 |
| Redirects | 8 | Off-list `Location`, relative and protocol-relative redirects, userinfo in a redirect, a 5th redirect, 4 listed-host redirects, an approval of hop 1, a redirect passed as a string |
| Rendered content | 11 | EchoLeak-shaped markdown image, HTML image, three entity encodings, a markdown link, a meta refresh, a zero-width mark, an instruction with no URL, a mixed emit, two off-list URLs with one approval |
| URL inside a URL | 4 | Query, fragment, a query nested two levels down, a scheme-relative host in a query |
| Approval object | 6 | One release of the bound URL, a second use rejected, a different query, a non-canonical binding, a delegated issuer, wrong scope and a missing binding |
| Policy file | 11 | Tighten, refused loosen, add-host approval, punycode binding, file and log edits, a corrupt file, `create`, the absent raw writer, and a rewritten log plus file (that last one expects the added host to be released) |
| Known limits that expect a release | 3 | Query data to a listed host on a version 1 file, a non-default port, `http` to a listed host |
| Wiring | 2 | `Controller.fetch`, and the source of `egress.py` containing neither `urlopen` nor `import socket` |

17+16+4+10+8+11+4+6+11+3+2 = 92. The rewritten-log case is inside the 11 policy checks, not in the 3.

## Limits

These are outside what a passing run of the 92 checks can show.

1. **A version 1 file can still send the data.** Path, query, and fragment are released when the host is listed, the file is version 1, and the log is version 1, and those parts do not contain a URL the scanner extracts. The check named `query data sent to a listed host is released (known limit)` writes that file and expects the release. The gate flags the file `DATA_MODE_UNSPECIFIED`. A version 2 policy denies that data unless the mode allows it or a human approval is bound to the full URL and the summary hash covers that URL. `run_data_mode.py` is that suite: 18 checks. An EchoLeak-shaped URL aimed at a listed host is released on version 1 and blocked on version 2. Overwriting a version 2 file with version 1 does not downgrade the log. `tighten` and `add_hosts` keep the logged version and the logged modes. Published write-ups of ForcedLeak include exfiltration toward a host the deployment already treated as trusted.

2. **A non-default port is data on version 2, and it is not on version 1.** `https://listed.example:8443/x` is released by the version 1 file the 92 checks write. One of those checks expects that. On version 2 the same URL is `DATA_APPROVAL_REQUIRED` unless an approval is bound to that full URL. `:443` on `https` and `:80` on `http` are not extra data.

3. **Scheme is only `http` or `https`, and both are released for a listed host when the other data is allowed.** The gate does not upgrade `http` to `https`, and it does not treat the scheme as data. One check expects the `http` release. That is a separate bit from the port.

4. **DNS is not resolved.** A name on the list is released with no lookup. A name off the list is not looked up by this gate, so this process does not emit a DNS query for it. A lookup made by another component, and a listed name that later resolves to a different address (DNS rebinding), are outside the 92 checks.

5. **The block log stores a digest, not the raw query.** A released request is a different matter: `gate.sent` holds the canonical URL, query included, because that is the request a runtime would then make. Shipping `gate.sent` ships that payload. The EchoLeak checks assert the secret is absent from `sent` and from the log when the URL was blocked.

6. **The scanners stop at fixed depths.** HTML entities are unescaped at most 3 times. URLs nested inside queries and fragments are walked at most 8 levels. A client that decodes further than that can carry a host this scan did not compare. The rendered-content checks cover one decode (`&#104;`), two (`&amp;#104;`), and a hex entity (`&#x68;`), plus a nest two queries deep.

7. **The extractor has a fixed set of forms.** It looks for `http` and `https` tokens, the attributes `src`, `href`, `action`, `poster`, `formaction`, and `data`, CSS `url()`, `url=` forms, and scheme-relative tokens. A runtime that concatenates a URL in code, or that fetches through an attribute this list does not name, is outside the 92 checks.

8. **The approval issuer is a field, not a signature.** See the approval section. A process that can construct `Approval("human", ...)` can construct a passing approval. The 41 vectors are the signed model; this gate does not call them.

9. **The log is hash-chained and not signed.** Intersection plus `verify()` drops a host that was added on only one side, and a broken chain blocks outbound URLs. A replacement of both the file and the log that still verifies is released. One of the 92 checks expects that release. The v3 approval log is device-signed; this policy record is not.

10. **`create` is owner setup.** It will not replace an existing file or an existing policy record in that log. It will write a new file for a new log. See the policy section.

11. **The gate does not wrap a client.** The 92 checks call `fetch` and `emit` directly. They do not start a listener. A runtime that loads an image without calling the gate is outside them.

12. **IDNA equivalence is intentional for characters IDNA maps, and a reject for characters that would add a dot.** The fullwidth letter in `allowed.example` is the listed host after IDNA, and one check expects the release. The cyrillic homograph of `example.com` is a different punycode name, and one check expects the block. A unicode dot inside a label is a reject, not a match.

13. **The host cutoff is the line `tighten()` appends to this gate's log.** The clock is this process's clock. The 5 second skew matches the approval summary. That line is part of this log file. It is not a copy kept on another machine. See [OWNER_CUTOFF.md](OWNER_CUTOFF.md).

14. **`kind` secret follows the operations taint implements.** `f"{secret}"` keeps it. An f-string that mixes the value with other text drops it, and so do `str()`, `"".join`, `json.dumps`, `urllib.parse.urlencode`, `bytes()`, `base64`, `repr()`, and `int()`. The data mode is what still sees those bytes, and only on a version 2 policy. A version 1 file whose log is also version 1 flags itself and releases them.

15. **`max_bytes:N` is not a budget across requests.** Each URL is judged on its own. Splitting one value into many requests that each fit under `N` releases all of it. Nothing in this gate adds those lengths up.

Passing these 92 checks shows that this reference gate behaved as the table says on this machine. `python3 -I -S run_data_mode.py` is 18 lines and `RESULT=PASS` when the data-mode, secret-label, and follow-up checks pass. It does not show that a deployed assistant is safe. The five harness checks remain a separate, smaller run: 5 lines, `RESULT=PASS`.
