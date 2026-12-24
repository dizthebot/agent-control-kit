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
a later process can see truncation or rollback. A missing or malformed
witness, including a recorded head that is not 64 lowercase hex
characters, fails closed. A mismatch fails closed.

The first consume, head_hash, or verify reads the file and checks the
whole chain. After that, this object keeps the head hash, the used
approval ids and nonces, and a digest of the file bytes in memory.
consume appends one line. On Linux it skips the re-read while an inotify
watch reports no change and the inode and size still match. A same-size
rewrite is visible to that watch even when the filesystem leaves mtime
unchanged. If the watch is not available, consume compares a digest of
the file bytes and re-verifies on a mismatch. Another process appending
under the lock is a change, and the chain is verified again. verify()
always re-reads and re-checks every line.

The lock is same-host. It is not a lock on a network filesystem.
"""
import hashlib
import json
import os
import threading

from filelock import ExclusiveLock, FileChangeWatch, LockTimeout


GENESIS = "0" * 64

STORE_INVALID = "STORE_INVALID"
LEDGER_INVALID = "LEDGER_INVALID"
APPROVAL_ALREADY_USED = "APPROVAL_ALREADY_USED"
USED_STORE_IS_APPEND_ONLY = "USED_STORE_IS_APPEND_ONLY"
FAILURE_LOG_INVALID = "FAILURE_LOG_INVALID"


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


def _file_identity(path):
    """(dev, ino, size, mtime_ns). OSError if the path cannot be stated."""
    st = os.stat(path)
    mtime_ns = getattr(st, "st_mtime_ns", None)
    if mtime_ns is None:
        mtime_ns = int(st.st_mtime * 1000000000)
    return (st.st_dev, st.st_ino, st.st_size, mtime_ns)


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
        self._loaded = False
        self._ident = None
        self._head = GENESIS
        self._count = 0
        self._approvals = set()
        self._nonces = set()
        self._snap = None
        _ensure_file(path)
        self._watch = FileChangeWatch(path)

    @property
    def path(self):
        return self._path

    def _bytes(self):
        """The file this lock still guards. A replaced path is STORE_INVALID."""
        if not self._os.still_current():
            raise UsedStoreError(STORE_INVALID)
        data = self._os.read_bytes()
        if data is None:
            if self._os.locks_data_file():
                raise UsedStoreError(STORE_INVALID)
            with open(self._path, "rb") as handle:
                return handle.read()
        return data

    def _text(self):
        """The file this lock still guards. A replaced path is STORE_INVALID."""
        return self._bytes().decode("utf-8")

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

    def _identity_holding(self):
        if not self._os.still_current():
            raise UsedStoreError(STORE_INVALID)
        try:
            return _file_identity(self._path)
        except OSError:
            raise UsedStoreError(STORE_INVALID)

    def _drop_cache(self):
        self._loaded = False
        self._ident = None
        self._snap = None

    def _install_cache(self, entries):
        approvals = set()
        nonces = set()
        for entry in entries:
            approvals.add(entry["approval"])
            nonce = entry.get("nonce")
            if nonce:
                nonces.add(nonce)
        self._approvals = approvals
        self._nonces = nonces
        self._count = len(entries)
        self._head = entries[-1]["hash"] if entries else GENESIS
        self._snap = hashlib.sha256(self._bytes()).hexdigest()
        self._ident = self._identity_holding()
        self._loaded = True
        self._watch.drain()

    def _verify_holding(self):
        prev = GENESIS
        try:
            entries = self._entries()
        except (OSError, UnicodeError, ValueError):
            self._drop_cache()
            return False, "UNPARSEABLE"
        for index, entry in enumerate(entries):
            if not self._shape(entry):
                self._drop_cache()
                return False, "STORE_INVALID_AT_%d" % index
            digest = entry.get("hash")
            body = {key: value for key, value in entry.items() if key != "hash"}
            if (entry.get("seq") != index or entry.get("prev") != prev
                    or _digest(body) != digest):
                self._drop_cache()
                return False, "CHAIN_BROKEN_AT_%d" % index
            prev = digest
        if self._seen is not None and prev != self._seen:
            self._drop_cache()
            return False, "CHAIN_REWRITTEN"
        self._seen = prev
        try:
            self._install_cache(entries)
        except UsedStoreError:
            self._drop_cache()
            return False, "STORE_INVALID"
        return True, "OK"

    def _ready_holding(self):
        """Use the in-memory head when the verified file snapshot still matches."""
        try:
            ident = self._identity_holding()
        except UsedStoreError:
            self._drop_cache()
            raise
        dirty = self._watch.dirtied()
        if (self._loaded and not dirty and self._ident is not None
                and ident[0] == self._ident[0] and ident[1] == self._ident[1]
                and ident[2] == self._ident[2]):
            return True, "OK"
        if self._loaded and not self._watch.available:
            try:
                snap = hashlib.sha256(self._bytes()).hexdigest()
            except UsedStoreError:
                self._drop_cache()
                raise
            except (OSError, UnicodeError):
                self._drop_cache()
                return False, "UNPARSEABLE"
            if ident == self._ident and snap == self._snap:
                return True, "OK"
        return self._verify_holding()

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
                ok, _reason = self._ready_holding()
                if not ok:
                    raise UsedStoreError(STORE_INVALID)
                digest = self._head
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
                ok, _reason = self._ready_holding()
                if not ok:
                    raise UsedStoreError(STORE_INVALID)
                if (approval_id in self._approvals
                        or (nonce != "" and nonce in self._nonces)):
                    raise UsedStoreError(APPROVAL_ALREADY_USED)
                prev = self._head
                body = {
                    "seq": self._count,
                    "kind": "used",
                    "approval": approval_id,
                    "nonce": nonce,
                    "prev": prev,
                }
                body["hash"] = _digest(body)
                line = json.dumps(body, sort_keys=True) + "\n"
                self._append_line(line)
                self._approvals.add(approval_id)
                if nonce != "":
                    self._nonces.add(nonce)
                self._count += 1
                self._head = body["hash"]
                self._seen = body["hash"]
                try:
                    if not self._watch.available:
                        self._snap = hashlib.sha256(self._bytes()).hexdigest()
                    self._ident = self._identity_holding()
                    self._loaded = True
                    self._watch.drain()
                except (UsedStoreError, OSError, UnicodeError):
                    self._drop_cache()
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


def _witness_invalid(store, ledger, log):
    if store is not None:
        return STORE_INVALID
    if ledger is not None:
        return LEDGER_INVALID
    if log is not None:
        return FAILURE_LOG_INVALID
    return STORE_INVALID


def record_witness(path, store=None, ledger=None, log=None):
    """Write the current head hashes. A bad chain writes nothing.

    store, ledger, and log are objects with head_hash(). A missing object
    is recorded as null. At least one is required. Truncation is not
    visible until a later check_witness.
    """
    if _tainted(path, store, ledger, log):
        from taint import TAINT_NOT_AUTHORITY, TaintError
        raise TaintError(TAINT_NOT_AUTHORITY)
    if type(path) is not str or path == "":
        raise WitnessError(_witness_invalid(store, ledger, log))
    if store is None and ledger is None and log is None:
        raise WitnessError(STORE_INVALID)
    body = {
        "ledger": _component_head(ledger, LEDGER_INVALID),
        "store": _component_head(store, STORE_INVALID),
    }
    if log is not None:
        body["log"] = _component_head(log, FAILURE_LOG_INVALID)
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


def check_witness(path, store=None, ledger=None, log=None):
    """Compare head hashes to a recorded witness. Fail closed.

    A missing witness, a malformed witness, a recorded head that is not
    64 lowercase hex characters, a chain that does not verify, or a head
    that no longer matches is rejected. A store mismatch is STORE_INVALID.
    A ledger mismatch is LEDGER_INVALID. A failure-log mismatch is
    FAILURE_LOG_INVALID. Nothing is marked spent.
    """
    if _tainted(path, store, ledger, log):
        from taint import TAINT_NOT_AUTHORITY, TaintError
        raise TaintError(TAINT_NOT_AUTHORITY)
    invalid = _witness_invalid(store, ledger, log)
    if type(path) is not str or path == "":
        raise WitnessError(invalid)
    if store is None and ledger is None and log is None:
        raise WitnessError(STORE_INVALID)
    try:
        with open(path, encoding="utf-8") as handle:
            recorded = json.loads(handle.read())
    except (OSError, UnicodeError, ValueError):
        raise WitnessError(invalid)
    if type(recorded) is not dict:
        raise WitnessError(invalid)
    if store is not None:
        recorded_head = recorded.get("store")
        current = _component_head(store, STORE_INVALID)
        if not _hex64(recorded_head) or recorded_head != current:
            raise WitnessError(STORE_INVALID)
    if ledger is not None:
        recorded_head = recorded.get("ledger")
        current = _component_head(ledger, LEDGER_INVALID)
        if not _hex64(recorded_head) or recorded_head != current:
            raise WitnessError(LEDGER_INVALID)
    if log is not None:
        recorded_head = recorded.get("log")
        current = _component_head(log, FAILURE_LOG_INVALID)
        if not _hex64(recorded_head) or recorded_head != current:
            raise WitnessError(FAILURE_LOG_INVALID)
    return True
