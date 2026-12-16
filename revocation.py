"""Owner cut-off. Append-only, hash-chained revocation record.

Two operations: revoke one approval id, and revoke every approval issued
before a timestamp. Writing either one spends a human approval through
require_human_grant, the same grant a spend-policy raise and a taint-policy
change use. The scope is owner_cutoff. The binding is the canonical JSON of
that one operation. A miss does not spend the grant and does not append.

check_revocation does not spend the approval it is shown. A matching cut-off
is APPROVAL_REVOKED. There is no un-revoke. edit and delete raise. An
unreadable file or a broken chain is REVOCATION_RECORD_INVALID.

The chain matches the spend ledger: each line is canonical JSON, prev is the
previous hash or 64 zeroes, and hash is SHA-256 of the other fields. The
memory of the head is this object. A second object that opens the file later
does not share it. The lock is inside this process.
"""
import hashlib
import json
import os
import threading


GENESIS = "0" * 64
MIN_UNIX = 0
MAX_UNIX = 253402300799  # 9999-12-31T23:59:59Z

OWNER_CUTOFF_SCOPE = "owner_cutoff"
APPROVAL_REVOKED = "APPROVAL_REVOKED"
REVOCATION_RECORD_INVALID = "REVOCATION_RECORD_INVALID"
REVOCATION_RECORD_IS_APPEND_ONLY = "REVOCATION_RECORD_IS_APPEND_ONLY"
REVOCATION_TARGET_INVALID = "REVOCATION_TARGET_INVALID"


class RevocationError(Exception):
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


def _approval_id(value):
    if type(value) is not str or not 1 <= len(value) <= 128:
        return False
    if value != value.strip():
        return False
    return True


def _unix(value):
    return type(value) is int and MIN_UNIX <= value <= MAX_UNIX


def canonical_revoke(approval_id):
    """Binding text for revoking one approval id."""
    return json.dumps(
        {"approval": approval_id, "op": "revoke"},
        sort_keys=True,
        separators=(",", ":"),
    )


def canonical_revoke_before(before):
    """Binding text for revoking every approval issued before before."""
    return json.dumps(
        {"before": before, "op": "revoke_before"},
        sort_keys=True,
        separators=(",", ":"),
    )


def check_revocation(record, approval):
    """Raise RevocationError when the cut-off denies this approval.

    A record of None means no cut-off is configured. This does not spend
    the approval. An unreadable record or a broken chain is
    REVOCATION_RECORD_INVALID. A matching cut-off is APPROVAL_REVOKED.
    """
    if record is None:
        return
    if not isinstance(record, RevocationRecord):
        raise RevocationError(REVOCATION_RECORD_INVALID)
    try:
        reason = record.status(approval)
    except RevocationError:
        raise
    except Exception:
        raise RevocationError(REVOCATION_RECORD_INVALID)
    if reason is not None:
        raise RevocationError(reason)


class RevocationRecord:
    """Append-only cut-off file. No edit, delete, or un-revoke API."""

    def __init__(self, path):
        from taint import TAINT_NOT_AUTHORITY, TaintError, is_tainted
        if is_tainted(path):
            raise TaintError(TAINT_NOT_AUTHORITY)
        if type(path) is not str or path == "":
            raise RevocationError(REVOCATION_RECORD_INVALID)
        self._path = path
        self._lock = threading.RLock()
        self._seen = None
        if not os.path.exists(path):
            open(path, "x").close()

    @property
    def path(self):
        return self._path

    def _entries(self):
        with open(self._path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def _shape(self, entry):
        if type(entry) is not dict:
            return False
        kind = entry.get("kind")
        if kind == "revoke":
            allowed = {"seq", "kind", "approval", "at", "prev", "hash"}
            if set(entry) != allowed or not _approval_id(entry.get("approval")):
                return False
        elif kind == "revoke_before":
            allowed = {"seq", "kind", "before", "at", "prev", "hash"}
            if set(entry) != allowed or not _unix(entry.get("before")):
                return False
        else:
            return False
        if type(entry.get("seq")) is not int or entry.get("seq") < 0:
            return False
        if not _unix(entry.get("at")):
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
                return False, "RECORD_INVALID_AT_%d" % index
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

    def verify(self):
        """Return (ok, reason). Does not spend an approval."""
        with self._lock:
            return self._verify_holding()

    def entries(self):
        with self._lock:
            try:
                return list(self._entries())
            except (OSError, UnicodeError, ValueError):
                return []

    def edit(self, *args, **kwargs):
        raise RevocationError(REVOCATION_RECORD_IS_APPEND_ONLY)

    delete = edit

    def _status_holding(self, approval):
        """None, APPROVAL_REVOKED, or REVOCATION_RECORD_INVALID.

        Does not spend the approval. A revoke_before entry covers an
        approval when issued_at is missing or issued_at < before. The
        effective cut is the greatest such before. A later entry with a
        smaller before does not move the cut earlier.
        """
        ok, _reason = self._verify_holding()
        if not ok:
            return REVOCATION_RECORD_INVALID
        try:
            entries = self._entries()
        except (OSError, UnicodeError, ValueError):
            return REVOCATION_RECORD_INVALID
        approval_id = getattr(approval, "id", None)
        issued = getattr(approval, "issued_at", None)
        cut = None
        for entry in entries:
            if not self._shape(entry):
                return REVOCATION_RECORD_INVALID
            if entry["kind"] == "revoke" and entry["approval"] == approval_id:
                return APPROVAL_REVOKED
            if entry["kind"] == "revoke_before":
                if cut is None or entry["before"] > cut:
                    cut = entry["before"]
        if cut is not None and (type(issued) is not int or issued < cut):
            return APPROVAL_REVOKED
        return None

    def status(self, approval):
        """None if the approval is not cut off. A reason string otherwise."""
        with self._lock:
            return self._status_holding(approval)

    def _tainted(self, *values):
        from taint import contains_taint, is_tainted
        for value in values:
            if is_tainted(value) or contains_taint(value):
                return True
        return False

    def revoke(self, approval_id, grant, now):
        """Append a revoke of one approval id. Spends grant on success only."""
        if self._tainted(approval_id, grant, now):
            from taint import TAINT_NOT_AUTHORITY, TaintError
            raise TaintError(TAINT_NOT_AUTHORITY)
        if not _approval_id(approval_id) or not _unix(now):
            raise RevocationError(REVOCATION_TARGET_INVALID)
        self._append(grant, canonical_revoke(approval_id), {
            "kind": "revoke",
            "approval": approval_id,
            "at": now,
        })

    def revoke_before(self, before, grant, now):
        """Append a cut-off. Approvals issued before `before` are revoked.

        An approval whose issued_at equals `before` is not covered by this
        entry. Spends grant on success only.
        """
        if self._tainted(before, grant, now):
            from taint import TAINT_NOT_AUTHORITY, TaintError
            raise TaintError(TAINT_NOT_AUTHORITY)
        if not _unix(before) or not _unix(now):
            raise RevocationError(REVOCATION_TARGET_INVALID)
        self._append(grant, canonical_revoke_before(before), {
            "kind": "revoke_before",
            "before": before,
            "at": now,
        })

    def _append(self, grant, binding, fields):
        from taint import TaintError, require_human_grant
        with self._lock:
            ok, _reason = self._verify_holding()
            if not ok:
                raise RevocationError(REVOCATION_RECORD_INVALID)
            reason = self._status_holding(grant)
            if reason is not None:
                raise RevocationError(reason)
            try:
                entries = self._entries()
            except (OSError, UnicodeError, ValueError):
                raise RevocationError(REVOCATION_RECORD_INVALID)
            prev = entries[-1]["hash"] if entries else GENESIS
            body = {"seq": len(entries), "prev": prev}
            body.update(fields)
            body["hash"] = _digest(
                {key: value for key, value in body.items() if key != "hash"}
            )
            line = json.dumps(body, sort_keys=True) + "\n"
            try:
                require_human_grant(grant, binding, OWNER_CUTOFF_SCOPE)
            except TaintError:
                raise
            with open(self._path, "a", encoding="utf-8") as handle:
                handle.write(line)
            self._seen = body["hash"]
            return body
