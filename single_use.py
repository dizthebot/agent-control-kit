"""Shared used-approval store. Append-only, hash-chained.

One file records approval ids, and nonces when an approval carries one,
that have already been consumed. The chain matches the revocation record:
each line is canonical JSON, prev is the previous hash or 64 zeroes, and
hash is SHA-256 of the other fields.

consume holds an exclusive OS file lock across the read and the append.
The lock is on this data file, so a symlink or a hardlink waits too.
A second consumer, including another process or a fresh object that opens
the same file, is APPROVAL_ALREADY_USED. That denial appends nothing and
does not mark the approval spent. No store means this check is not
configured. Cross-process single use is then not guaranteed.
lock_timeout, in seconds, gives up with LOCK_TIMEOUT instead of waiting.
The default is to wait. Two stores opened on the same path in one thread
block each other until the first releases.

A broken chain is STORE_INVALID. edit and delete raise. The memory of
the head on this object matches revocation: after this object has read
the chain, a rewritten file is STORE_INVALID. A fresh object does not
share that memory. record_witness and check_witness keep a head hash so
a later process can see truncation or rollback. A mismatch fails closed.

The lock is same-host. It is not a lock on a network filesystem.
"""
import hashlib
import json
import os
import threading

from filelock import ExclusiveLock, LockTimeout


GENESIS = "0" * 64

STORE_INVALID = "STORE_INVALID"
LEDGER_INVALID = "LEDGER_INVALID"
APPROVAL_ALREADY_USED = "APPROVAL_ALREADY_USED"
USED_STORE_IS_APPEND_ONLY = "USED_STORE_IS_APPEND_ONLY"


class UsedStoreError(Exception):
    def __init__(self, reason, extra=None):
        super().__init__(reason)
        self.reason = reason
        self.extra = {} if extra is None else dict(extra)


class WitnessError(Exception):
    def __init__(self, reason, extra=None):
        super().__init__(reason)
        self.reason = reason
        self.extra = {} if extra is None else dict(extra)


def _digest(body):
    return hashlib.sha256(
        json.dumps(body, sort_keys=True).encode("utf-8")
    ).hexdigest()


def _hex64(value):
    if type(value) is not str or len(value) != 64:
        return False
    for ch in value:
        if ch not in "0123456789abcdef":
            return False
    return True


def _token(value):
    if type(value) is not str or not 1 <= len(value) <= 128:
        return False
    if value != value.strip():
        return False
    return True


def _tainted(*values):
    from taint import contains_taint, is_tainted
    for value in values:
        if is_tainted(value) or contains_taint(value):
            return True
    return False


def _ensure_file(path):
    if os.path.exists(path):
        return
    try:
        open(path, "x").close()
    except FileExistsError:
        pass


class UsedApprovalStore:
    """Append-only file of consumed approval ids and nonces."""

    def __init__(self, path, lock_timeout=None):
        if _tainted(path) or _tainted(lock_timeout):
            from taint import TAINT_NOT_AUTHORITY, TaintError
            raise TaintError(TAINT_NOT_AUTHORITY)
        if type(path) is not str or path == "":
            raise UsedStoreError(STORE_INVALID)
        self._path = path
        self._lock = threading.RLock()
        self._os = ExclusiveLock(path, timeout=lock_timeout)
        self._seen = None
        _ensure_file(path)

    @property
    def path(self):
        return self._path

    def _text(self):
        """The file this lock still guards. A replaced path is STORE_INVALID."""
        if not self._os.still_current():
            raise UsedStoreError(STORE_INVALID)
        data = self._os.read_bytes()
        if data is None:
            if self._os.locks_data_file():
                raise UsedStoreError(STORE_INVALID)
            with open(self._path, encoding="utf-8") as handle:
                return handle.read()
        return data.decode("utf-8")

    def _entries(self):
        text = self._text()
        return [json.loads(line) for line in text.splitlines() if line.strip()]

    def _append_line(self, line):
        """Append through the locked descriptor. A replaced path writes nothing."""
        if not self._os.still_current():
            raise UsedStoreError(STORE_INVALID)
        payload = line.encode("utf-8")
        if self._os.append_bytes(payload):
            return
        if self._os.locks_data_file() or not self._os.still_current():
            raise UsedStoreError(STORE_INVALID)
        with open(self._path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

    def _shape(self, entry):
        if type(entry) is not dict:
            return False
        allowed = {"seq", "kind", "approval", "nonce", "prev", "hash"}
        if set(entry) != allowed or entry.get("kind") != "used":
            return False
        if not _token(entry.get("approval")):
            return False
        nonce = entry.get("nonce")
        if nonce != "" and not _token(nonce):
            return False
        if type(entry.get("seq")) is not int or entry.get("seq") < 0:
            return False
        if not _hex64(entry.get("prev")) or not _hex64(entry.get("hash")):
            return False
        return True

    def _verify_holding(self):
        prev = GENESIS
        try:
            entries = self._entries()
        except (OSError, UnicodeError, ValueError):
            return False, "UNPARSEABLE"
        for index, entry in enumerate(entries):
            if not self._shape(entry):
                return False, "STORE_INVALID_AT_%d" % index
            digest = entry.get("hash")
            body = {key: value for key, value in entry.items() if key != "hash"}
            if (entry.get("seq") != index or entry.get("prev") != prev
                    or _digest(body) != digest):
                return False, "CHAIN_BROKEN_AT_%d" % index
            prev = digest
        if self._seen is not None and prev != self._seen:
            return False, "CHAIN_REWRITTEN"
        self._seen = prev
        return True, "OK"

    def _os_acquire(self):
        try:
            held = self._os.acquire()
        except LockTimeout:
            raise UsedStoreError("LOCK_TIMEOUT")
        if not held:
            raise UsedStoreError(STORE_INVALID)

    def _os_release(self):
        self._os.release()

    def verify(self):
        """Return (ok, reason). Does not spend an approval."""
        with self._lock:
            self._os_acquire()
            try:
                return self._verify_holding()
            finally:
                self._os_release()

    def entries(self):
        with self._lock:
            self._os_acquire()
            try:
                try:
                    return list(self._entries())
                except (OSError, UnicodeError, ValueError):
                    return []
            finally:
                self._os_release()

    def head_hash(self):
        """The chain head, or 64 zeroes when the file has no lines.

        A chain that does not verify raises STORE_INVALID. This includes
        a file this object has already seen and that was then shortened
        or rebuilt.
        """
        with self._lock:
            self._os_acquire()
            try:
                ok, _reason = self._verify_holding()
                if not ok:
                    raise UsedStoreError(STORE_INVALID)
                try:
                    entries = self._entries()
                except (OSError, UnicodeError, ValueError):
                    raise UsedStoreError(STORE_INVALID)
                if not entries:
                    return GENESIS
                digest = entries[-1].get("hash")
                if not _hex64(digest):
                    raise UsedStoreError(STORE_INVALID)
                return digest
            finally:
                self._os_release()

    def edit(self, *args, **kwargs):
        raise UsedStoreError(USED_STORE_IS_APPEND_ONLY)

    delete = edit

    def _identity(self, approval):
        if approval is None or _tainted(approval):
            from taint import TAINT_NOT_AUTHORITY, TaintError
            if approval is not None and _tainted(approval):
                raise TaintError(TAINT_NOT_AUTHORITY)
            raise UsedStoreError(STORE_INVALID)
        approval_id = getattr(approval, "id", None)
        nonce = getattr(approval, "nonce", None)
        if _tainted(approval_id, nonce):
            from taint import TAINT_NOT_AUTHORITY, TaintError
            raise TaintError(TAINT_NOT_AUTHORITY)
        if not _token(approval_id):
            raise UsedStoreError(STORE_INVALID)
        if nonce is None or nonce == "":
            nonce = ""
        elif not _token(nonce):
            raise UsedStoreError(STORE_INVALID)
        return approval_id, nonce

    def _already(self, entries, approval_id, nonce):
        for entry in entries:
            if type(entry) is not dict:
                return True
            if entry.get("approval") == approval_id:
                return True
            if nonce != "" and entry.get("nonce") == nonce:
                return True
        return False

    def consume(self, approval):
        """Record this approval. A second record is APPROVAL_ALREADY_USED.

        The approval's spent flag is not changed. A denial does not append.
        An unreadable file or a broken chain is STORE_INVALID and does not
        append.
        """
        approval_id, nonce = self._identity(approval)
        with self._lock:
            self._os_acquire()
            try:
                ok, _reason = self._verify_holding()
                if not ok:
                    raise UsedStoreError(STORE_INVALID)
                try:
                    entries = self._entries()
                except (OSError, UnicodeError, ValueError):
                    raise UsedStoreError(STORE_INVALID)
                if self._already(entries, approval_id, nonce):
                    raise UsedStoreError(APPROVAL_ALREADY_USED)
                prev = entries[-1]["hash"] if entries else GENESIS
                body = {
                    "seq": len(entries),
                    "kind": "used",
                    "approval": approval_id,
                    "nonce": nonce,
                    "prev": prev,
                }
                body["hash"] = _digest(body)
                line = json.dumps(body, sort_keys=True) + "\n"
                self._append_line(line)
                self._seen = body["hash"]
                return body
            finally:
                self._os_release()


def _component_head(component, invalid):
    if component is None:
        return None
    try:
        digest = component.head_hash()
    except WitnessError as exc:
        raise WitnessError(invalid if exc.reason != invalid else exc.reason)
    except Exception:
        raise WitnessError(invalid)
    if not _hex64(digest):
        raise WitnessError(invalid)
    return digest


def record_witness(path, store=None, ledger=None):
    """Write the current head hashes. A bad chain writes nothing.

    store and ledger are objects with head_hash(). A missing object is
    recorded as null. At least one is required. Truncation is not visible
    until a later check_witness.
    """
    if _tainted(path, store, ledger):
        from taint import TAINT_NOT_AUTHORITY, TaintError
        raise TaintError(TAINT_NOT_AUTHORITY)
    if type(path) is not str or path == "":
        raise WitnessError(STORE_INVALID)
    if store is None and ledger is None:
        raise WitnessError(STORE_INVALID)
    body = {
        "ledger": _component_head(ledger, LEDGER_INVALID),
        "store": _component_head(store, STORE_INVALID),
    }
    text = json.dumps(body, sort_keys=True) + "\n"
    tmp = "%s.tmp.%d" % (path, os.getpid())
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(tmp, flags, 0o644)
    try:
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp, path)
    return body


def check_witness(path, store=None, ledger=None):
    """Compare head hashes to a recorded witness. Fail closed.

    A store mismatch, an unreadable witness, or a store chain that does
    not verify is STORE_INVALID. A ledger mismatch or a ledger chain that
    does not verify is LEDGER_INVALID. Nothing is marked spent.
    """
    if _tainted(path, store, ledger):
        from taint import TAINT_NOT_AUTHORITY, TaintError
        raise TaintError(TAINT_NOT_AUTHORITY)
    if type(path) is not str or path == "":
        if store is not None:
            raise WitnessError(STORE_INVALID)
        raise WitnessError(LEDGER_INVALID)
    if store is None and ledger is None:
        raise WitnessError(STORE_INVALID)
    try:
        with open(path, encoding="utf-8") as handle:
            recorded = json.loads(handle.read())
    except (OSError, UnicodeError, ValueError):
        if store is not None:
            raise WitnessError(STORE_INVALID)
        raise WitnessError(LEDGER_INVALID)
    if type(recorded) is not dict:
        if store is not None:
            raise WitnessError(STORE_INVALID)
        raise WitnessError(LEDGER_INVALID)
    if store is not None:
        current = _component_head(store, STORE_INVALID)
        if recorded.get("store") != current:
            raise WitnessError(STORE_INVALID)
    if ledger is not None:
        current = _component_head(ledger, LEDGER_INVALID)
        if recorded.get("ledger") != current:
            raise WitnessError(LEDGER_INVALID)
    return True
