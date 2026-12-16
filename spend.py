"""Cumulative spend cap. Reference check, standard library only.

A spend policy states one currency and three caps, in integer minor units.
There is no float and no conversion. A call in another currency, or a call
with no currency, is denied.

The amount is stored on the same approval the human granted, and one
summary line, `Spend: <amount> <currency>`, is part of that approval's
hash. That line uses the same character rule as the other summary fields.
A call whose amount differs from the approved amount is denied with
SPEND_AMOUNT_MISMATCH. A call that would pass a cap is denied with
SPEND_CAP_EXCEEDED. Neither denial spends the approval, and neither appends
to the ledger.

A controller with no spend policy denies an approval that already carries
a spend, with SPEND_POLICY_MISSING. A policy whose currency is not that
bound unit denies it with SPEND_UNIT_MISMATCH and does not compare the
amounts. Neither denial spends the approval. An approval with no spend
line is unchanged on a controller that has no spend policy.

The ledger is append-only and hash-chained. A commit is at-most-once per
approval. reserve and commit hold one exclusive OS file lock from the
balance read through the append, and the ledger is read again under that
lock. A second process sharing the file cannot commit a spend that would
exceed a cap. The lock is same-host. It is not a network-filesystem lock.
Two checks in this process still share that lock: the second sees the
first reservation.

Tainted content cannot raise a cap, reset the window, or change the
currency. Raising a cap uses the same human-approval grant as a taint
policy change. Lowering a cap does not need an approval. The window moves
only when the clock moves forward. There is no reset.
"""
import hashlib
import json
import os
import threading

from filelock import ExclusiveLock, LockTimeout
from tool_pin import MAX_SAFE_INT, MAX_UNIX, MIN_UNIX


MAX_WINDOW_SECONDS = 86400 * 366
GENESIS = "0" * 64

SPEND_CAP_EXCEEDED = "SPEND_CAP_EXCEEDED"
SPEND_AMOUNT_MISMATCH = "SPEND_AMOUNT_MISMATCH"
SPEND_AMOUNT_MISSING = "SPEND_AMOUNT_MISSING"
SPEND_AMOUNT_INVALID = "SPEND_AMOUNT_INVALID"
SPEND_CURRENCY_MISSING = "SPEND_CURRENCY_MISSING"
SPEND_CURRENCY_MISMATCH = "SPEND_CURRENCY_MISMATCH"
SPEND_CURRENCY_LOCKED = "SPEND_CURRENCY_LOCKED"
SPEND_CLOCK_REGRESSION = "SPEND_CLOCK_REGRESSION"
SPEND_LEDGER_BROKEN = "SPEND_LEDGER_BROKEN"
SPEND_LEDGER_INVALID = "SPEND_LEDGER_INVALID"
SPEND_LEDGER_MISSING = "SPEND_LEDGER_MISSING"
SPEND_POLICY_INVALID = "SPEND_POLICY_INVALID"
SPEND_POLICY_MISSING = "SPEND_POLICY_MISSING"
SPEND_UNIT_MISMATCH = "SPEND_UNIT_MISMATCH"
SPEND_WINDOW_RESET_DENIED = "SPEND_WINDOW_RESET_DENIED"
SPEND_LEDGER_IS_APPEND_ONLY = "SPEND_LEDGER_IS_APPEND_ONLY"


class SpendError(Exception):
    def __init__(self, reason, extra=None):
        super().__init__(reason)
        self.reason = reason
        self.extra = {} if extra is None else dict(extra)


def _tainted(value):
    from taint import contains_taint, is_tainted
    return is_tainted(value) or contains_taint(value)


def _plain(value):
    from taint import untaint
    if _tainted(value):
        return untaint(value)
    return value


def policy_has_taint(policy):
    """True when the policy, or a field a raise would read, is tainted."""
    if _tainted(policy):
        return True
    if not isinstance(policy, SpendPolicy):
        return False
    for field in (
        policy.currency, policy.per_approval, policy.window_cap,
        policy.total_cap, policy.window_seconds, policy.tools,
    ):
        if _tainted(field):
            return True
    return False


def _currency_text(value):
    """An explicit currency name. One leading letter, then letters or digits.

    Comparison is exact. `credits` is not `CREDITS`. Nothing is converted.
    """
    if type(value) is not str or not 1 <= len(value) <= 16:
        return False
    for index, ch in enumerate(value):
        if index == 0:
            if ch < "A" or ch > "Z":
                return False
        elif not (("A" <= ch <= "Z") or ("0" <= ch <= "9")):
            return False
    return True


def _minor(value, allow_zero):
    if type(value) is not int:
        raise SpendError(SPEND_POLICY_INVALID)
    if value > MAX_SAFE_INT or value < 0:
        raise SpendError(SPEND_POLICY_INVALID)
    if value == 0 and not allow_zero:
        raise SpendError(SPEND_POLICY_INVALID)
    return value


def _tool_names(tools):
    if _tainted(tools):
        from taint import TAINT_NOT_AUTHORITY, TaintError
        raise TaintError(TAINT_NOT_AUTHORITY)
    try:
        items = list(tools)
    except TypeError:
        raise SpendError(SPEND_POLICY_INVALID)
    names = []
    for item in items:
        if _tainted(item):
            from taint import TAINT_NOT_AUTHORITY, TaintError
            raise TaintError(TAINT_NOT_AUTHORITY)
        if type(item) is not str or item == "" or len(item) > 128:
            raise SpendError(SPEND_POLICY_INVALID)
        if item != item.strip():
            raise SpendError(SPEND_POLICY_INVALID)
        for ch in item:
            code = ord(ch)
            if code < 32 or code == 127 or code in (0x2028, 0x2029):
                raise SpendError(SPEND_POLICY_INVALID)
        names.append(item)
    return frozenset(names)


class SpendPolicy:
    """Caps for one currency. Construction is owner setup.

    per_approval  the most one call may declare
    window_cap    the most that may be committed inside the rolling window
    window_seconds  the window length. 86400 is one day
    total_cap     the most that may be committed, including aged-out entries
    tools         names of tools whose calls must declare a spend

    Amounts are integers in minor units. Zero is a closed cap. A boolean is
    not an amount. A float is not an amount.
    """

    __slots__ = (
        "_currency", "_per_approval", "_window_cap", "_total_cap",
        "_window_seconds", "_tools",
    )

    def __init__(self, currency, per_approval, window_cap, total_cap,
                 window_seconds=86400, tools=()):
        if _tainted(currency) or _tainted(per_approval) or _tainted(window_cap):
            from taint import TAINT_NOT_AUTHORITY, TaintError
            raise TaintError(TAINT_NOT_AUTHORITY)
        if _tainted(total_cap) or _tainted(window_seconds):
            from taint import TAINT_NOT_AUTHORITY, TaintError
            raise TaintError(TAINT_NOT_AUTHORITY)
        plain_currency = _plain(currency)
        if not _currency_text(plain_currency):
            raise SpendError(SPEND_POLICY_INVALID)
        self._currency = plain_currency
        self._per_approval = _minor(_plain(per_approval), True)
        self._window_cap = _minor(_plain(window_cap), True)
        self._total_cap = _minor(_plain(total_cap), True)
        seconds = _plain(window_seconds)
        if type(seconds) is not int or seconds < 1 or seconds > MAX_WINDOW_SECONDS:
            raise SpendError(SPEND_POLICY_INVALID)
        self._window_seconds = seconds
        self._tools = _tool_names(tools)

    @property
    def currency(self):
        return self._currency

    @property
    def per_approval(self):
        return self._per_approval

    @property
    def window_cap(self):
        return self._window_cap

    @property
    def total_cap(self):
        return self._total_cap

    @property
    def window_seconds(self):
        return self._window_seconds

    @property
    def tools(self):
        return self._tools

    def canonical(self):
        """The binding text for a human approval of this policy."""
        return json.dumps(
            {
                "currency": self._currency,
                "per_approval": self._per_approval,
                "tools": sorted(self._tools),
                "total_cap": self._total_cap,
                "window_cap": self._window_cap,
                "window_seconds": self._window_seconds,
            },
            sort_keys=True,
            separators=(",", ":"),
        )


def same_policy(old, new):
    return old.canonical() == new.canonical()


def loosens(old, new):
    """True when new allows something old does not.

    A higher cap, a shorter window, a removed tool, or a different currency
    loosens. A lower cap, a longer window, or an added tool does not.
    """
    if new.currency != old.currency:
        return True
    if new.per_approval > old.per_approval:
        return True
    if new.window_cap > old.window_cap:
        return True
    if new.total_cap > old.total_cap:
        return True
    if new.window_seconds < old.window_seconds:
        return True
    if not new.tools.issuperset(old.tools):
        return True
    return False


def approval_binds_spend(approval):
    """True when the approval stored a spend amount or a spend unit."""
    amount = getattr(approval, "spend_amount", None)
    currency = getattr(approval, "spend_currency", None)
    return amount is not None or currency is not None


def _require_policy(policy):
    """The controller's spend policy. None is missing, not invalid."""
    if policy is None:
        raise SpendError(SPEND_POLICY_MISSING)
    if not isinstance(policy, SpendPolicy):
        raise SpendError(SPEND_POLICY_INVALID)
    return policy


def _require_bound_unit(approval, policy):
    """Deny before any numeric comparison when the bound unit differs.

    An approval with no bound spend is left to the caller. A bound spend
    whose unit is not this policy's currency is SPEND_UNIT_MISMATCH.
    """
    if not approval_binds_spend(approval):
        return
    unit = getattr(approval, "spend_currency", None)
    if type(unit) is not str or unit != policy.currency:
        raise SpendError(SPEND_UNIT_MISMATCH)


def parse_spend(arguments, policy):
    """The declared amount and currency. Does not spend anything.

    No policy is SPEND_POLICY_MISSING. Missing amount, then an amount that
    is not a positive minor-unit integer, then a missing currency, then a
    currency that is not the policy currency. A float, a boolean, zero, a
    negative, and an integer past the safe maximum are SPEND_AMOUNT_INVALID.
    Another currency is not converted.
    """
    _require_policy(policy)
    plain = _plain(arguments)
    if type(plain) is not dict:
        raise SpendError(SPEND_AMOUNT_MISSING)
    if "amount" not in plain:
        raise SpendError(SPEND_AMOUNT_MISSING)
    amount = _plain(plain["amount"])
    if type(amount) is not int or amount < 1 or amount > MAX_SAFE_INT:
        raise SpendError(SPEND_AMOUNT_INVALID)
    if "currency" not in plain:
        raise SpendError(SPEND_CURRENCY_MISSING)
    currency = _plain(plain["currency"])
    if type(currency) is not str or currency != policy.currency:
        raise SpendError(SPEND_CURRENCY_MISMATCH)
    return amount, currency


def bound_spend(approval, arguments, policy):
    """Require the call to declare the amount stored on the approval.

    Does not spend the approval and does not compare amounts across units.
    No policy is SPEND_POLICY_MISSING. A policy currency that is not the
    bound unit is SPEND_UNIT_MISMATCH. A call that never bound a spend is
    SPEND_AMOUNT_MISSING. A different integer is SPEND_AMOUNT_MISMATCH.
    """
    _require_policy(policy)
    _require_bound_unit(approval, policy)
    amount, currency = parse_spend(arguments, policy)
    stored_amount = getattr(approval, "spend_amount", None)
    stored_currency = getattr(approval, "spend_currency", None)
    if type(stored_amount) is not int or type(stored_currency) is not str:
        raise SpendError(SPEND_AMOUNT_MISSING)
    if stored_currency != currency:
        raise SpendError(SPEND_CURRENCY_MISMATCH)
    if stored_amount != amount:
        raise SpendError(SPEND_AMOUNT_MISMATCH)
    return amount, currency


def _add(total, value):
    if type(value) is not int or value < 1 or value > MAX_SAFE_INT:
        return None
    if total > MAX_SAFE_INT - value:
        return None
    return total + value


def assess_spend(policy, entries, held, amount, now):
    """(reason, cap) or (None, None). Does not write.

    An entry counts toward the window when its time is greater than
    now - window_seconds. An entry exactly that old has rolled off. It still
    counts toward the total. now earlier than the newest entry is
    SPEND_CLOCK_REGRESSION: the window is not reopened.
    held amounts are reservations already taken by this process. They count
    toward the window and the total.
    A sum that would pass the safe integer maximum is SPEND_AMOUNT_INVALID.
    """
    if not isinstance(policy, SpendPolicy):
        return SPEND_POLICY_INVALID, None
    if type(now) is not int or now < MIN_UNIX or now > MAX_UNIX:
        return "CLOCK_ERROR", None
    if type(amount) is not int or amount < 1 or amount > MAX_SAFE_INT:
        return SPEND_AMOUNT_INVALID, None
    window = 0
    total = 0
    latest = None
    cutoff = now - policy.window_seconds
    for entry in entries:
        if type(entry) is not dict:
            return SPEND_LEDGER_BROKEN, None
        at = entry.get("at")
        value = entry.get("amount")
        currency = entry.get("currency")
        if type(at) is not int or at < MIN_UNIX or at > MAX_UNIX:
            return SPEND_LEDGER_BROKEN, None
        if type(value) is not int or value < 1 or value > MAX_SAFE_INT:
            return SPEND_LEDGER_BROKEN, None
        if currency != policy.currency:
            return SPEND_LEDGER_BROKEN, None
        if latest is None or at > latest:
            latest = at
        total = _add(total, value)
        if total is None:
            return SPEND_AMOUNT_INVALID, None
        if at > cutoff:
            window = _add(window, value)
            if window is None:
                return SPEND_AMOUNT_INVALID, None
    if latest is not None and now < latest:
        return SPEND_CLOCK_REGRESSION, None
    for value in held:
        added_window = _add(window, value)
        added_total = _add(total, value)
        if added_window is None or added_total is None:
            return SPEND_AMOUNT_INVALID, None
        window = added_window
        total = added_total
    if amount > policy.per_approval:
        return SPEND_CAP_EXCEEDED, "per_approval"
    next_window = _add(window, amount)
    next_total = _add(total, amount)
    if next_window is None or next_total is None:
        return SPEND_AMOUNT_INVALID, None
    if next_window > policy.window_cap:
        return SPEND_CAP_EXCEEDED, "window"
    if next_total > policy.total_cap:
        return SPEND_CAP_EXCEEDED, "total"
    return None, None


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


class SpendLedger:
    """Append-only, hash-chained ledger of committed spends.

    No edit or delete API. verify() detects an edited, removed, or reordered
    line, and a line whose hash was rebuilt after this process had already
    read the chain. A second object that opens the file later does not share
    that memory of the head. head_hash() is that head. A witness compares a
    recorded head so truncation or rollback fails closed with LEDGER_INVALID.

    reserve holds an exclusive OS file lock until commit or release. The
    lock is on this data file, so a symlink or a hardlink waits too. The
    balance is read again under that lock. Reservations live in this
    process. Another process blocks on the lock, then reads the appended
    lines. The lock is same-host, not a network filesystem. Two ledgers
    opened on the same path in one thread block each other until the
    first releases. lock_timeout, in seconds, gives up with LOCK_TIMEOUT
    instead of waiting. The default is to wait.

    used_store, when set, is checked and appended by commit before the
    ledger line. A denial does not append and does not mark the approval
    spent. No store means that file is not consulted.
    """

    def __init__(self, path, revocation=None, used_store=None, lock_timeout=None):
        if (_tainted(path) or _tainted(revocation) or _tainted(used_store)
                or _tainted(lock_timeout)):
            from taint import TAINT_NOT_AUTHORITY, TaintError
            raise TaintError(TAINT_NOT_AUTHORITY)
        if type(path) is not str or path == "":
            raise SpendError(SPEND_LEDGER_INVALID)
        if revocation is not None:
            from revocation import RevocationRecord
            if not isinstance(revocation, RevocationRecord):
                raise SpendError("REVOCATION_RECORD_INVALID")
        if used_store is not None:
            from single_use import UsedApprovalStore
            if not isinstance(used_store, UsedApprovalStore):
                from single_use import STORE_INVALID
                raise SpendError(STORE_INVALID)
        self._path = path
        self._revocation = revocation
        self._used_store = used_store
        self._lock = threading.RLock()
        self._os = ExclusiveLock(path, timeout=lock_timeout)
        self._held = {}
        self._seen = None
        self._os_depth = 0
        self._os_locked = False
        if not os.path.exists(path):
            try:
                open(path, "x").close()
            except FileExistsError:
                pass

    def _begin(self):
        """Thread lock, then the OS lock when this process does not hold it."""
        self._lock.acquire()
        try:
            if self._os_depth == 0 and not self._os_locked:
                try:
                    held = self._os.acquire()
                except LockTimeout:
                    raise SpendError("LOCK_TIMEOUT")
                if not held:
                    raise SpendError(SPEND_LEDGER_BROKEN)
                self._os_locked = True
            self._os_depth += 1
        except BaseException:
            self._lock.release()
            raise

    def _end(self):
        """Drop one thread-lock level. Drop the OS lock when nothing is held."""
        self._os_depth -= 1
        try:
            if self._os_depth == 0 and not self._held and self._os_locked:
                self._os.release()
                self._os_locked = False
        finally:
            self._lock.release()

    @property
    def path(self):
        return self._path

    def _text(self):
        """The file this lock still guards. A replaced path is a broken ledger."""
        if not self._os.still_current():
            raise SpendError(SPEND_LEDGER_BROKEN)
        data = self._os.read_bytes()
        if data is None:
            if self._os.locks_data_file():
                raise SpendError(SPEND_LEDGER_BROKEN)
            with open(self._path, encoding="utf-8") as handle:
                return handle.read()
        return data.decode("utf-8")

    def _entries(self):
        text = self._text()
        return [json.loads(line) for line in text.splitlines() if line.strip()]

    def _append_line(self, line):
        """Append through the locked descriptor. A replaced path writes nothing."""
        if not self._os.still_current():
            raise SpendError(SPEND_LEDGER_BROKEN)
        if self._os.append_bytes(line.encode("utf-8")):
            return
        if self._os.locks_data_file() or not self._os.still_current():
            raise SpendError(SPEND_LEDGER_BROKEN)
        with open(self._path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

    def _verify_holding(self):
        prev = GENESIS
        try:
            entries = self._entries()
        except (OSError, UnicodeError, ValueError):
            return False, "UNPARSEABLE"
        for index, entry in enumerate(entries):
            if not self._shape(entry):
                return False, "LEDGER_INVALID_AT_%d" % index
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

    def _shape(self, entry):
        if type(entry) is not dict:
            return False
        if entry.get("kind") != "spend":
            return False
        amount = entry.get("amount")
        if type(amount) is not int or amount < 1 or amount > MAX_SAFE_INT:
            return False
        if not _currency_text(entry.get("currency")):
            return False
        at = entry.get("at")
        if type(at) is not int or at < MIN_UNIX or at > MAX_UNIX:
            return False
        approval = entry.get("approval")
        if type(approval) is not str or not 1 <= len(approval) <= 128:
            return False
        if approval != approval.strip():
            return False
        if type(entry.get("seq")) is not int:
            return False
        if not _hex64(entry.get("prev")) or not _hex64(entry.get("hash")):
            return False
        return True

    def verify(self):
        """Return (ok, reason)."""
        self._begin()
        try:
            return self._verify_holding()
        finally:
            self._end()

    def entries(self):
        self._begin()
        try:
            try:
                return list(self._entries())
            except (OSError, UnicodeError, ValueError):
                return []
        finally:
            self._end()

    def committed_count(self):
        self._begin()
        try:
            try:
                return len(self._entries())
            except (OSError, UnicodeError, ValueError):
                return 0
        finally:
            self._end()

    def pending_count(self):
        self._begin()
        try:
            return len(self._held)
        finally:
            self._end()

    def head_hash(self):
        """The chain head, or 64 zeroes when the file has no lines.

        A chain that does not verify raises LEDGER_INVALID. reserve and
        commit still report SPEND_LEDGER_BROKEN for that file, which is
        the reason those paths already used.
        """
        from single_use import LEDGER_INVALID
        self._begin()
        try:
            ok, _reason = self._verify_holding()
            if not ok:
                raise SpendError(LEDGER_INVALID)
            try:
                committed = self._entries()
            except (OSError, UnicodeError, ValueError):
                raise SpendError(LEDGER_INVALID)
            if not committed:
                return GENESIS
            digest = committed[-1].get("hash")
            if type(digest) is not str or len(digest) != 64:
                raise SpendError(LEDGER_INVALID)
            return digest
        finally:
            self._end()

    def edit(self, *args, **kwargs):
        raise SpendError(SPEND_LEDGER_IS_APPEND_ONLY)

    delete = edit

    def _already_committed(self, entries, approval_id):
        for entry in entries:
            if type(entry) is dict and entry.get("approval") == approval_id:
                return True
        return False

    def reserve(self, approval, amount, currency, now, policy):
        """Hold amount against the caps. A denial writes nothing.

        The OS file lock is taken before the ledger is read and is held
        until commit or release. The hold is visible to the next caller
        in this process. Another process waits, then reads the file again.
        The same approval cannot be held twice, and an approval id that is
        already in the chain cannot be held again.
        """
        self._begin()
        try:
            ok, _reason = self._verify_holding()
            if not ok:
                raise SpendError(SPEND_LEDGER_BROKEN)
            self._check_revocation(approval)
            approval_id = getattr(approval, "id", None)
            if type(approval_id) is not str:
                raise SpendError(SPEND_LEDGER_INVALID)
            try:
                committed = self._entries()
            except (OSError, UnicodeError, ValueError):
                raise SpendError(SPEND_LEDGER_BROKEN)
            if (getattr(approval, "spent", True) is not False
                    or approval_id in self._held
                    or self._already_committed(committed, approval_id)):
                raise SpendError("APPROVAL_ALREADY_USED")
            _require_policy(policy)
            _require_bound_unit(approval, policy)
            if type(currency) is not str or currency != policy.currency:
                raise SpendError(SPEND_CURRENCY_MISMATCH)
            reason, cap = assess_spend(
                policy, committed, list(self._held.values()), amount, now,
            )
            if reason is not None:
                extra = {"cap": cap} if cap else None
                raise SpendError(reason, extra)
            self._held[approval_id] = amount
            return approval_id
        finally:
            self._end()

    def _check_revocation(self, approval):
        """A cut-off writes nothing and does not spend the approval."""
        if self._revocation is None:
            return
        from revocation import RevocationError, check_revocation
        try:
            check_revocation(self._revocation, approval)
        except RevocationError as exc:
            raise SpendError(exc.reason)

    def _consume_stores(self, approval, extra):
        """Record the approval before the ledger line. A miss does not append."""
        from single_use import UsedStoreError
        from taint import TaintError
        chosen = []
        seen = set()
        for store in (self._used_store, extra):
            if store is None:
                continue
            try:
                key = os.path.realpath(store.path)
            except OSError:
                key = getattr(store, "path", id(store))
            if key in seen:
                continue
            seen.add(key)
            chosen.append(store)
        for store in chosen:
            try:
                store.consume(approval)
            except UsedStoreError as exc:
                raise SpendError(exc.reason)
            except TaintError as exc:
                raise SpendError(exc.reason)

    def release(self, approval_id):
        """Drop a hold that was not committed. A missing hold is a no-op.

        The last hold releases the OS file lock.
        """
        self._begin()
        try:
            self._held.pop(approval_id, None)
        finally:
            self._end()

    def commit(self, approval, amount, currency, now, policy, used_store=None):
        """Append the held spend and mark the approval spent.

        The ledger is read again under the OS file lock taken by reserve.
        used_store, or the store passed to this ledger, is recorded before
        the append. A failure before the append leaves the approval unspent.
        The caller releases the hold. This does not clear a spend that was
        appended.
        """
        self._begin()
        try:
            approval_id = getattr(approval, "id", None)
            if self._held.get(approval_id) != amount:
                raise SpendError(SPEND_LEDGER_BROKEN)
            ok, _reason = self._verify_holding()
            if not ok:
                raise SpendError(SPEND_LEDGER_BROKEN)
            self._check_revocation(approval)
            try:
                committed = self._entries()
            except (OSError, UnicodeError, ValueError):
                raise SpendError(SPEND_LEDGER_BROKEN)
            if self._already_committed(committed, approval_id):
                raise SpendError("APPROVAL_ALREADY_USED")
            _require_policy(policy)
            _require_bound_unit(approval, policy)
            if type(currency) is not str or currency != policy.currency:
                raise SpendError(SPEND_CURRENCY_MISMATCH)
            others = [
                value for key, value in self._held.items() if key != approval_id
            ]
            reason, cap = assess_spend(policy, committed, others, amount, now)
            if reason is not None:
                extra = {"cap": cap} if cap else None
                raise SpendError(reason, extra)
            self._consume_stores(approval, used_store)
            entries = committed
            prev = entries[-1]["hash"] if entries else GENESIS
            body = {
                "seq": len(entries),
                "kind": "spend",
                "amount": amount,
                "currency": currency,
                "approval": approval_id,
                "at": now,
                "prev": prev,
            }
            body["hash"] = _digest(body)
            line = json.dumps(body, sort_keys=True) + "\n"
            self._append_line(line)
            self._seen = body["hash"]
            del self._held[approval_id]
            approval.spent = True
            return body
        finally:
            self._end()
