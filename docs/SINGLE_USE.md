# Single use (draft)

Status: draft for discussion. Reference check only, not a product. Python 3.8+ standard library.

## What it does

An approval is at-most-once per approval. The `spent` flag lives on the approval object. A second controller, a second egress gate, or another process can hold a copy of that object whose flag is still false. When a used-approval store is attached, the effect paths record the approval id, and the nonce when the approval has one, in one shared file before the effect.

The file is append-only and hash-chained in the same way as the revocation record. Each line is canonical JSON. `prev` is the previous hash, or 64 zeroes on the first line. `hash` is SHA-256 of the other fields. `consume` holds an exclusive file lock across the read and the append. A second consumer is `APPROVAL_ALREADY_USED`. That denial appends nothing and does not mark the approval spent.

No store means those paths do not consult a shared file. The in-object `spent` flag still applies to that object. Cross-process single use is then not guaranteed. That is the previous behavior.

## Where it is checked

When a store is attached, these paths record the approval before the effect:

| Path | When the record is written |
|---|---|
| `Controller.execute`, including `unsafe_legacy_execute=True` | After the pin, the summary, the cut-off, and the spend match, and before `spent` is set. A spend goes through `SpendLedger.commit`, which records before the ledger line |
| `EgressGate.fetch`, `emit`, and `add_hosts` | After the binding, the expiry, the cut-off, and the host cutoff, and before `spent` is set |
| `SpendLedger.commit` | After the cap check, and before the ledger line |

A miss on an earlier check does not record the approval and does not spend it. A cap denial does not record it. `edit` and `delete` on the store raise `USED_STORE_IS_APPEND_ONLY`.

## Spend cap across processes

`SpendLedger.reserve` and `commit` hold an exclusive OS file lock from the balance read through the append. The ledger is read again under that lock. The lock stays held from `reserve` until `commit` or `release`, so a reservation in this process is visible to the next one: the next process waits, then reads the appended lines.

Four processes that each reserve 60 against a cap of 100 cannot commit more than 100. The check is at-most-once per approval for an approval id already in the ledger file, because the second process reads that line before it appends.

The lock is `fcntl.flock` on POSIX and `msvcrt.locking` on Windows, taken on a descriptor of the data file. The lock follows that file. A symlink and a hardlink wait on the same lock. If that mechanism cannot be imported, a lock file created with `O_CREAT|O_EXCL` is the fallback. The sidecar is `realpath(path) + '.lock'`, so a symlink uses the target's sidecar. A hardlink is a second name. The fallback does not treat two hardlinks as one lock.

`lock_timeout`, in seconds, is optional on the store and on the ledger. When it is set, a wait longer than that raises `LOCK_TIMEOUT`. Nothing is appended and the approval is not spent. The default is to wait. On Windows that wait retries `LK_LOCK`, which otherwise stops after a few tries. Any other lock failure is `LOCK_TIMEOUT` as well. Two `SpendLedger` objects opened on the same path in one thread block each other until the first calls `commit` or `release`, because each holds its own descriptor.

Replacing the path while a descriptor is held, which is what `os.replace` does, leaves the lock on the old file. `still_current` compares that descriptor with the path. A mismatch is `STORE_INVALID` for the store and `SPEND_LEDGER_BROKEN` for the ledger. The holder appends nothing and does not mark the approval spent. The append itself is written through the locked descriptor, at the end of that file. The `O_EXCL` fallback does not see a replaced data file, because its lock is the sidecar.

## Witness

`head_hash()` on the store and on the ledger is the chain head, or 64 zeroes when the file is empty. A chain that does not verify raises `STORE_INVALID` or `LEDGER_INVALID`. `SpendLedger.reserve` and `commit` still report `SPEND_LEDGER_BROKEN` for a broken ledger, which is the reason those paths already used.

`record_witness` writes the head hashes. `check_witness` compares them. A missing witness, a malformed witness, or a recorded head that is not 64 lowercase hex characters fails closed. A truncated file, a rebuilt line, or a rollback to an earlier valid prefix fails closed: `STORE_INVALID`, `LEDGER_INVALID`, or `FAILURE_LOG_INVALID` when a failure log is included. Nothing is marked spent. A broken chain on the same object also fails closed, the same way an invalid revocation record does. A fresh object does not remember the previous head. The witness is that memory for a later process.

## Run

```sh
python3 -I -S run_single_use.py
python3 -I -S run_audit.py
python3 -I -S vectors/single-use/run_vectors.py
```

`run_single_use.py` runs 29 checks. The vector run recomputes 19 published decisions. See [vectors/single-use/README.md](../vectors/single-use/README.md). These checks are not a measurement of a deployed assistant.

The nine-line summary hash stays `ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81`. The spend example stays `e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a`.

## Limits

These are outside what a passing run can show.

1. **The lock is same-host.** `flock` and `msvcrt.locking` coordinate processes on one machine. They are not reliable on a network filesystem. A copy of the file on another machine is not this store and not this ledger.

2. **The lock is advisory.** It is honored by this store and this ledger. A process that writes the file without taking the lock is not stopped by it.

3. **No store means no shared single-use check.** Callers that do not attach `UsedApprovalStore` keep the in-object `spent` flag. A second object, or another process, can run the same approval id. The 29 checks include that case so the limit stays visible.

4. **In-process tampering is out of scope.** A caller who sets `spent` back to false, replaces the approval id on the live object, or builds `Approval("human", ...)` is outside this check. That is the same boundary as the other owner actions. The 41 human-approval vectors are the signed model. This store does not call them.

5. **At-most-once per approval is not a claim that the effect ran.** A crash after the store line is appended and before the effect runs leaves the approval recorded. A later consumer is denied. The effect may not have happened. This is at-most-once per approval.

6. **The `O_CREAT|O_EXCL` fallback is not released by the kernel.** It is used only when `flock` or `msvcrt` cannot be imported. If that process dies while holding it, the lock file remains. `flock` and `msvcrt` are released when the process dies. Symlinks share that sidecar because the name is `realpath(path) + '.lock'`. Hardlinks do not. Under `flock` and `msvcrt` a hardlink is the same lock, because the lock is on the data file.

7. **Two objects in one thread wait on each other.** Each `SpendLedger` or store holds its own descriptor. A second one opened on the same path in that thread blocks until the first releases the lock. Set `lock_timeout` to make that wait fail closed with `LOCK_TIMEOUT`. The default has no timeout.

8. **The witness sees one file at a time.** If the witness file is replaced together with the store, the ledger, or the failure log, the comparison does not see the rollback. A chain that does not verify still fails closed without the witness. A missing or malformed witness fails closed when rollback protection is requested. A fresh process that is not shown a witness accepts a shortened file whose remaining prefix still verifies. That is the same limit as the revocation record's memory of the head, and the witness is how a later process can be shown the old head.

9. **The store and the ledger are different files.** The ledger lock is taken before the store lock. They are not one transaction across hosts.

10. **The fallback does not notice a replaced data file.** `flock` and `msvcrt` do: the holder fails closed and the new file stays as it was copied. The `O_EXCL` sidecar stays current across that replace, so this check does not apply there.
