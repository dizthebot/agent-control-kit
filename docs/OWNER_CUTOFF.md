# Owner cut-off (draft)

Status: draft for discussion. Reference check only, not a product. Python 3.8+ standard library.

## What it does

The owner can cut off approvals that are still outstanding. The record is one append-only file. Each line is hash-chained the same way as the spend ledger: `seq`, `prev`, and `hash`, with `hash` the SHA-256 of the other fields as canonical JSON. `prev` is the previous hash, or 64 zeroes on the first line.

Two operations:

| Operation | What it covers |
|---|---|
| `revoke` | One approval id |
| `revoke_before` | Every approval whose `issued_at` is missing or is at or before the timestamp |

An approval issued at that timestamp is covered. An approval issued one second later is not. A later entry with a smaller timestamp does not move the cut earlier. The effective cut is the greatest `before` in the file.

Writing either line uses `require_human_grant`, the same grant a spend-policy raise and a taint-policy change use. The scope is `owner_cutoff`. The binding is the canonical JSON of that one operation. A miss does not spend the grant and does not append. Tainted content is `TAINT_NOT_AUTHORITY` and writes nothing.

There is no un-revoke. `edit` and `delete` raise `REVOCATION_RECORD_IS_APPEND_ONLY`.

## Where it is checked

When a record is attached, these paths read it before a call is released:

| Path | What a hit does |
|---|---|
| `Controller.execute`, including `unsafe_legacy_execute=True` | `APPROVAL_REVOKED`. The approval is not spent |
| `check_tool_pin` | same, as `ToolPinError` |
| `check_approval_summary` | same, as `SummaryError` |
| `EgressGate.fetch` and `emit`, and `add_hosts` | same, as `EgressBlocked` |
| `SpendLedger.reserve` and `commit` | same, as `SpendError`. The ledger is not appended |

No record means those paths do not apply a cut-off. An unreadable file, a line this profile does not recognize, or a chain that does not verify is `REVOCATION_RECORD_INVALID`. The check is denied. The approval is not spent.

The summary text is unchanged. The nine-line hash stays `ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81`. The spend example stays `e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a`.

## Egress expiry and tighten

An egress approval carries `issued_at` and `expires_at`. `bind_egress_expiry` sets the window once. A second call, when either field is already set, is `APPROVAL_EXPIRY_ALREADY_SET` and leaves the stored window as it is. The default is 900 seconds. The maximum is 86400 seconds. `now` greater than `expires_at` is `APPROVAL_EXPIRED`. `now` equal to `expires_at` is still inside the window. `now` earlier than `issued_at` by more than 5 seconds is `APPROVAL_NOT_YET_VALID`. `now` equal to `issued_at` minus 5 seconds is still inside the window. A missing timestamp is `APPROVAL_EXPIRY_MISSING`. A denial does not spend the approval, so a call that was not yet valid can still run once the clock is inside the window.

`tighten()` appends an `egress_host_cutoff` line for each host it removes, with that clock reading. An approval for that host whose `issued_at` is at or before the reading is `HOST_NO_LONGER_ALLOWED`. An approval issued later is a new grant. `add_hosts` does not delete the line. Putting the host back does not revive the old approval.

A released call is still at-most-once per approval.

## Run

```sh
python3 -I -S run_revocation.py
python3 -I -S vectors/revocation/run_vectors.py
```

`run_revocation.py` prints one line per check. The vector run recomputes 23 published decisions. See [vectors/revocation/README.md](../vectors/revocation/README.md). These checks are not a measurement of a deployed assistant.

## Limits

These are outside what a passing run can show.

1. **The record is one file.** The lock is inside this process. Another process appending to the same file is not coordinated by that lock. A copy of the file on another machine is not this record. Multi-host distribution is not covered.

2. **The memory of the chain head is this object.** After this process has read the chain, a file whose hashes were rebuilt is `REVOCATION_RECORD_INVALID`. A new process that opens a fully rebuilt file does not have that memory of the head. That is the same limit as the spend ledger.

3. **The owner grant is a field, not a signature.** A process that can construct `Approval("human", ...)` can write a cut-off. That is the same in-process boundary as the other owner actions. The 41 human-approval vectors are the signed model. This record does not call them. Setting `expires_at` or `issued_at` directly on the approval object in this process is not defended.

4. **The clock is this process's clock.** Egress expiry uses the same 5 second skew as the approval summary. A clock behind a wall clock still accepts an approval the wall clock would call expired.

5. **The host cutoff lives in that gate's failure log.** It is not a second copy. A log that does not contain the line does not apply it.

6. **No record means no cut-off.** Callers that do not attach `RevocationRecord` keep the previous checks. Attaching one and then making it unreadable denies the checks that consult it.
