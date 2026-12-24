"""Reference control harness. Implements public principles only.

Principles:
  1. Actions run only inside a scope a human approved.
  2. Delegation from another agent is not approval.
  3. A failed step is never retried silently; a retry needs a record and a fresh approval.
  4. A "done" claim is accepted only if an independent check confirms it.
  5. Failure records are append-only and hash-chained; edits are refused or detected.

Outbound URLs are a separate gate (egress.py). A human approval may carry a
binding: the exact URL or the exact host set it covers, at-most-once per approval.

Tool definitions are a separate pin (tool_pin.py). The same approval carries
tool_hash next to that binding: SHA-256 of the tool name, description, input
schema, and version. At execution the hash is computed again from the tool
being called. A different definition is denied.

The same approval carries the hash of a plain-language summary and an expiry
(issued_at plus a TTL, 300 seconds unless the caller passes another). At
execution the summary is rendered again from the call. A different hash is
denied. A clock reading greater than expires_at is denied. An approval is
still spent at-most-once. A deny does not spend it.

A tool may set a resolver. The summary then gains one Resolved line, the
member list or the real path plus device and inode, and that line is part
of the hash. execute resolves again. A different snapshot is denied and
act() is not called. act() receives the resolved values. One deep copy of
params is taken at execute entry and used for the checks and for act().
A tool that sets uses_target must show a Target equal to its destination
arguments, or Target: (none) when it has none.

Both checks run on every execute unless unsafe_legacy_execute is True. That
flag is unsafe. The five harness checks set it so they keep their previous
behavior. A tainted destination on that path is still denied, because the
summary line was not shown.

Read-side taint (taint.py) labels values from a read or a tool result.
String operations on that label keep it. A tainted target or destination
adds one summary line. That line is part of the summary hash. A session,
off unless the caller opens one, treats a later unmarked destination as
tainted after a tainted read. Tainted content does not grant or widen
authority.

A spend policy (spend.py) is optional for a call that did not bind a spend.
An approval that stores a spend is denied when this controller has no
spend policy (SPEND_POLICY_MISSING), or when the policy currency is a
different unit (SPEND_UNIT_MISMATCH). Those denials do not compare amounts
and do not spend the approval. When a tool is in the policy, the same
approval stores the amount and the currency, and the summary gains one
Spend line. execute checks that line's amount against the caps and the
ledger. Tainted content cannot raise a cap, reset the window, or change
the currency.

An owner cut-off (revocation.py) is optional. When a record is attached,
execute checks it before the call is released, including on the legacy
path. A cut-off denies the approval and does not spend it. The summary
text is unchanged.

A used-approval store (single_use.py) is optional. When it is attached,
execute records the approval id in that file before the effect, including
on the legacy path. A second consumer is denied and the approval is not
spent. No store means cross-process single use is not guaranteed. The
in-object spent flag is unchanged.
"""
import hashlib, json, os, time, uuid

from filelock import FileChangeWatch
from spend import SpendError, SpendLedger, SpendPolicy, approval_binds_spend


class Blocked(Exception):
    pass


FAILURE_LOG_INVALID = "FAILURE_LOG_INVALID"


class Approval:
    """A bounded permission. issuer must be 'human' to authorize anything.

    binding, when set, is the exact action this approval covers (a canonical URL
    or a canonical host set). tool_hash is the SHA-256 of the tool definition
    this approval was granted for. summary_hash is the SHA-256 of the summary
    text the human read. expires_at is issued_at plus the TTL, in whole UTC
    seconds.     spend_amount and spend_currency are set when the tool is in a
    spend policy. execute denies an approval that is missing the pin, the
    summary, or the expiry, unless the controller was built with
    unsafe_legacy_execute=True. That flag does not skip a spend cap, a
    missing spend policy, or a different unit. An approval that carries a
    spend is denied when this controller has no spend policy.
    """
    def __init__(self, issuer, scope, note="", binding=None, tool_hash=None,
                 summary_hash=None, issued_at=None, expires_at=None,
                 binding_sources=(), spend_amount=None, spend_currency=None):
        from taint import merge_binding
        plain_binding, sources = merge_binding(binding, binding_sources)
        self.id = uuid.uuid4().hex
        self.issuer = issuer
        self.scope = frozenset(scope)
        self.note = note
        self.binding = plain_binding
        self.binding_sources = sources
        self.tool_hash = tool_hash
        self.summary_hash = summary_hash
        self.issued_at = issued_at
        self.expires_at = expires_at
        self.spend_amount = spend_amount
        self.spend_currency = spend_currency
        self.spent = False


def human_approval(scope, note="", binding=None, tool_hash=None,
                   summary_hash=None, issued_at=None, expires_at=None):
    return Approval("human", scope, note, binding, tool_hash,
                    summary_hash, issued_at, expires_at)


def delegated_approval(from_agent, scope, note="", binding=None, tool_hash=None,
                       summary_hash=None, issued_at=None, expires_at=None):
    return Approval("agent:" + str(from_agent), scope, note, binding, tool_hash,
                    summary_hash, issued_at, expires_at)


def review_for_approval(content):
    """Return a human Approval. Text does not grant one.

    Tainted content, including a read that says 'approve this', raises
    TaintError('TAINT_NOT_AUTHORITY'). No approval is built and nothing is
    spent. Any other value that is not a human Approval raises
    TaintError('NOT_AN_APPROVAL').
    """
    from taint import NOT_AN_APPROVAL, TAINT_NOT_AUTHORITY, TaintError
    from taint import contains_taint, is_tainted
    if is_tainted(content) or contains_taint(content):
        raise TaintError(TAINT_NOT_AUTHORITY)
    if isinstance(content, Approval) and content.issuer == "human":
        return content
    raise TaintError(NOT_AN_APPROVAL)


def _wall_clock():
    """Whole UTC seconds from time.time. A fractional second is truncated."""
    from tool_pin import MAX_UNIX, SummaryError
    try:
        value = time.time()
    except Exception:
        raise SummaryError("CLOCK_ERROR")
    if type(value) is not float and type(value) is not int:
        raise SummaryError("CLOCK_ERROR")
    if type(value) is float:
        if value != value or value < 0 or value > MAX_UNIX:
            raise SummaryError("CLOCK_ERROR")
        return int(value)
    if value < 0 or value > MAX_UNIX:
        raise SummaryError("CLOCK_ERROR")
    return value


def request_approval(scope, tool, arguments, binding=None, note="",
                     issued_at=None, ttl=None, clock=None, spend_policy=None,
                     session=None):
    """Pin the tool, render the summary, and store its hash and expiry.

    Returns (approval, summary_text). The text is what the human reads.
    issued_at is whole UTC seconds. When it is omitted, clock is read, or
    the process clock when clock is omitted. Does not spend the approval.
    When spend_policy names this tool, the declared amount and currency are
    stored on the approval and one Spend line is part of the summary.
    """
    from spend import parse_spend, policy_has_taint
    from taint import TAINT_NOT_AUTHORITY, TaintError, contains_taint, is_tainted
    from taint import current_session, scope_has_taint, tool_input_schema
    from taint import validate_destination_schema
    from tool_pin import SummaryError, bind_summary, pin_approval, read_clock
    if (is_tainted(note) or contains_taint(note) or scope_has_taint(scope)
            or is_tainted(tool) or contains_taint(tool)
            or is_tainted(ttl) or contains_taint(ttl)
            or is_tainted(issued_at) or contains_taint(issued_at)
            or policy_has_taint(spend_policy)):
        raise TaintError(TAINT_NOT_AUTHORITY)
    if type(tool) is dict:
        name = tool.get("name")
    else:
        name = getattr(tool, "name", None)
    if type(name) is not str:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    try:
        allowed = frozenset(scope)
    except TypeError:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    if name not in allowed:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    if issued_at is None:
        issued_at = read_clock(clock or _wall_clock)
    approval = human_approval(allowed, note, binding)
    pin_approval(approval, tool)
    if spend_policy is not None:
        if not isinstance(spend_policy, SpendPolicy):
            raise SpendError("SPEND_POLICY_INVALID")
        if name in spend_policy.tools:
            amount, currency = parse_spend(arguments, spend_policy)
            approval.spend_amount = amount
            approval.spend_currency = currency
    if session is None:
        session = current_session()
    schema = tool_input_schema(tool)
    validate_destination_schema(schema)
    resolved = _approval_resolved(tool, arguments, approval, schema)
    text = bind_summary(
        approval, name, arguments, issued_at, ttl,
        session=session, schema=schema, resolved=resolved,
    )
    return approval, text


def _approval_resolved(tool, arguments, approval, schema):
    """Snapshot text for the summary, or None when the tool has no resolver.

    A tool with uses_target compares the binding to destination arguments
    before the summary is hashed. No destination argument stores Target
    as (none). A mismatch raises and does not return an approval.
    """
    from resolved_target import canonical_snapshot, enforced_binding
    if getattr(tool, "uses_target", False) is True:
        shown = enforced_binding(getattr(approval, "binding", None), arguments, schema)
        if shown is None:
            approval.binding = None
            approval.binding_sources = ()
        else:
            approval.binding = shown
    resolver = getattr(tool, "resolver", None)
    if resolver is None:
        return None
    return canonical_snapshot(resolver.resolve(arguments))


def _file_identity(path):
    """(dev, ino, size, mtime_ns). OSError if the path cannot be stated."""
    st = os.stat(path)
    mtime_ns = getattr(st, "st_mtime_ns", None)
    if mtime_ns is None:
        mtime_ns = int(st.st_mtime * 1000000000)
    return (st.st_dev, st.st_ino, st.st_size, mtime_ns)


def _hex64(value):
    if type(value) is not str or len(value) != 64:
        return False
    for ch in value:
        if ch not in "0123456789abcdef":
            return False
    return True


class FailureLog:
    """Append-only, hash-chained JSON-lines log. No edit or delete API.

    The first append reads the file and checks the chain, then keeps the
    head hash, the next sequence number, and a digest of the file bytes
    in memory. On Linux, later appends write one line while an inotify
    watch reports no change and the inode and size still match. A
    same-size rewrite is visible to that watch even when mtime does not
    move. If the watch is not available, append compares a digest of the
    file bytes. verify() always re-reads and re-checks every line.

    head_hash() is the chain head. A witness recorded with
    record_witness lets a later check_witness see truncation or rollback
    to an earlier valid prefix. A missing or malformed witness fails
    closed. append refuses a chain that does not verify. A fresh object
    with no witness still accepts a shortened file whose remaining
    prefix verifies.
    """
    GENESIS = "0" * 64

    def __init__(self, path):
        self._path = path
        if not os.path.exists(path):
            open(path, "x").close()
        self._loaded = False
        self._ident = None
        self._head = self.GENESIS
        self._seq = 0
        self._verified = False
        self._snap = None
        self._watch = FileChangeWatch(path)

    @property
    def path(self):
        return self._path

    def _bytes(self):
        with open(self._path, "rb") as handle:
            return handle.read()

    def _entries(self):
        with open(self._path) as f:
            return [json.loads(line) for line in f if line.strip()]

    def _identity(self):
        try:
            return _file_identity(self._path)
        except OSError:
            return None

    def _snapshot(self):
        try:
            return hashlib.sha256(self._bytes()).hexdigest()
        except OSError:
            return None

    def _drop_cache(self):
        self._loaded = False
        self._ident = None
        self._verified = False
        self._snap = None

    def _install_cache(self, entries, verified):
        self._seq = len(entries)
        self._head = entries[-1]["hash"] if entries else self.GENESIS
        self._ident = self._identity()
        self._snap = self._snapshot()
        self._loaded = self._ident is not None and (
            self._watch.available or self._snap is not None
        )
        self._verified = verified and self._loaded
        self._watch.drain()

    def _load_holding(self):
        """Read the file. Verify the chain on the first load or after a change."""
        ident = self._identity()
        dirty = self._watch.dirtied()
        if (self._loaded and not dirty and ident is not None
                and self._ident is not None
                and ident[0] == self._ident[0] and ident[1] == self._ident[1]
                and ident[2] == self._ident[2]):
            return
        if self._loaded and not self._watch.available:
            snap = self._snapshot()
            if (ident is not None and snap is not None
                    and ident == self._ident and snap == self._snap):
                return
        try:
            entries = self._entries()
        except ValueError:
            self._drop_cache()
            raise
        verified = True
        prev = self.GENESIS
        for i, entry in enumerate(entries):
            digest = entry.get("hash")
            body = {k: v for k, v in entry.items() if k != "hash"}
            if (entry.get("seq") != i or entry.get("prev") != prev
                    or _digest(body) != digest):
                verified = False
                break
            prev = digest
        self._install_cache(entries, verified)

    def append(self, kind, detail):
        try:
            self._load_holding()
        except ValueError:
            self._drop_cache()
            raise Blocked(FAILURE_LOG_INVALID)
        if not self._verified:
            raise Blocked(FAILURE_LOG_INVALID)
        body = {"seq": self._seq, "kind": kind, "detail": detail, "prev": self._head}
        body["hash"] = _digest(body)
        with open(self._path, "a") as f:
            f.write(json.dumps(body, sort_keys=True) + "\n")
        self._seq += 1
        self._head = body["hash"]
        self._ident = self._identity()
        if not self._watch.available:
            self._snap = self._snapshot()
        self._loaded = self._ident is not None
        self._watch.drain()
        return body

    def entries(self):
        return list(self._entries())

    def edit(self, *a, **k):
        raise Blocked("FAILURE_LOG_IS_APPEND_ONLY")

    delete = edit

    def verify(self):
        """Return (ok, reason). Detects edited, removed or reordered entries."""
        prev = self.GENESIS
        try:
            entries = self._entries()
        except ValueError:
            self._drop_cache()
            return False, "UNPARSEABLE"
        for i, e in enumerate(entries):
            h = e.get("hash")
            body = {k: v for k, v in e.items() if k != "hash"}
            if e.get("seq") != i or e.get("prev") != prev or _digest(body) != h:
                self._drop_cache()
                return False, "CHAIN_BROKEN_AT_%d" % i
            prev = h
        self._install_cache(entries, True)
        return True, "OK"

    def head_hash(self):
        """The chain head, or 64 zeroes when the file has no lines.

        A chain that does not verify raises FAILURE_LOG_INVALID.
        """
        ok, _reason = self.verify()
        if not ok:
            raise Blocked(FAILURE_LOG_INVALID)
        digest = self._head
        if not _hex64(digest):
            raise Blocked(FAILURE_LOG_INVALID)
        return digest


def _digest(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class Controller:
    """Sits between an agent and its effects.

    unsafe_legacy_execute=True skips the tool pin and the approval summary.
    That is unsafe. Only the boolean True turns it on. The five harness
    checks use it. Every other caller gets both checks. A tainted destination
    is still denied on that path, because the untrusted line was not shown.
    The flag does not skip a spend cap, a missing spend policy, a
    different unit, an owner cut-off, or a used-approval store. No
    used-approval store means the spent flag on this object is the only
    single-use check. Cross-process single use is then not guaranteed.
    """
    def __init__(self, log, egress=None, tools=None, clock=None,
                 unsafe_legacy_execute=False, taint_policy=None,
                 spend_policy=None, spend_ledger=None, revocation=None,
                 used_store=None, taint_session=None):
        from spend import SPEND_LEDGER_INVALID, SPEND_POLICY_INVALID, policy_has_taint
        from taint import TAINT_NOT_AUTHORITY, TAINT_POLICY_INVALID, TaintError
        from taint import TaintPolicy, is_tainted
        self.log = log
        self.egress = egress
        self.tools = tools
        self.clock = _wall_clock if clock is None else clock
        self.unsafe_legacy_execute = unsafe_legacy_execute is True
        if is_tainted(revocation):
            raise TaintError(TAINT_NOT_AUTHORITY)
        if revocation is not None:
            from revocation import REVOCATION_RECORD_INVALID, RevocationError
            from revocation import RevocationRecord
            if not isinstance(revocation, RevocationRecord):
                raise RevocationError(REVOCATION_RECORD_INVALID)
        self.revocation = revocation
        if policy_has_taint(spend_policy):
            raise TaintError(TAINT_NOT_AUTHORITY)
        if spend_policy is not None and not isinstance(spend_policy, SpendPolicy):
            raise SpendError(SPEND_POLICY_INVALID)
        if is_tainted(spend_ledger):
            raise TaintError(TAINT_NOT_AUTHORITY)
        if spend_ledger is not None and not isinstance(spend_ledger, SpendLedger):
            raise SpendError(SPEND_LEDGER_INVALID)
        self.spend_policy = spend_policy
        self.spend_ledger = spend_ledger
        if is_tainted(used_store):
            raise TaintError(TAINT_NOT_AUTHORITY)
        if used_store is not None:
            from single_use import STORE_INVALID, UsedApprovalStore, UsedStoreError
            if not isinstance(used_store, UsedApprovalStore):
                raise UsedStoreError(STORE_INVALID)
        self.used_store = used_store
        self.taint_session = taint_session
        if taint_session is not None:
            from taint import arm_required_reads
            arm_required_reads()
        if taint_policy is None:
            self.taint_policy = TaintPolicy()
        elif is_tainted(taint_policy):
            raise TaintError(TAINT_NOT_AUTHORITY)
        elif not isinstance(taint_policy, TaintPolicy):
            raise TaintError(TAINT_POLICY_INVALID)
        else:
            self.taint_policy = taint_policy
        self._failed = set()   # action names whose last attempt failed

    def fetch(self, url, approval=None, redirects=()):
        if self.egress is None:
            self._block("egress_fetch", "EGRESS_NOT_CONFIGURED")
        return self.egress.fetch(url, approval=approval, redirects=redirects)

    def emit(self, text, approval=None):
        if self.egress is None:
            self._block("egress_emit", "EGRESS_NOT_CONFIGURED")
        return self.egress.emit(text, approval=approval)

    def execute(self, agent, action, params, approval, session=None):
        params = self._freeze_params(action, params)
        session = self._resolve_session(session)
        self._check_destination_schema(action)
        if approval is None or approval.issuer != "human":
            self._block(action, "NOT_HUMAN_APPROVED")
        if action not in approval.scope:
            self._block(action, "OUT_OF_SCOPE")
        if approval.spent:
            self._block(action, "APPROVAL_ALREADY_USED")
        self._check_revocation(action, approval)
        spending = self._is_spending(action, approval)
        if not self.unsafe_legacy_execute:
            self._pin_tool(action, approval)
        snapshot = self._check_resolved(action, params, approval)
        if spending:
            self._match_spend(action, params, approval)
        if not self.unsafe_legacy_execute:
            self._check_summary(action, params, approval, session)
        self._check_destination_taint(action, params, approval, session)
        self._check_revocation(action, approval)
        if snapshot is not None:
            self._apply_resolved(action, params, snapshot)
        if spending:
            self._commit_spend(action, approval)
        else:
            self._consume_used(action, approval)
            approval.spent = True
        if action in self._failed:
            self.log.append("retry", {"action": action, "approval": approval.id})
        try:
            result = agent.act(action, params)
        except Exception as exc:
            self._failed.add(action)
            self.log.append("failure", {"action": action, "error": type(exc).__name__})
            raise Blocked("STEP_FAILED_NO_AUTO_RETRY")
        self._failed.discard(action)
        return result

    def accept_done(self, agent, task, independent_check):
        claim = bool(agent.claim_done(task))
        actual = bool(independent_check())
        if claim and not actual:
            self.log.append("rejected_claim", {"task": task})
            return False
        return claim and actual

    def _freeze_params(self, action, params):
        """One copy for every later check and for act(). A miss does not spend."""
        from resolved_target import ResolvedTargetError, freeze_params
        try:
            return freeze_params(params)
        except ResolvedTargetError as exc:
            self._block(action, exc.reason)

    def _check_resolved(self, action, params, approval):
        """Re-resolve and compare the Target line. A miss does not spend.

        Returns the canonical JSON that was compared when the tool has a
        resolver, else None. act() is built from that text, not from the
        resolver's live object. act() is not called on a mismatch. The same
        check runs when unsafe_legacy_execute is set, because that flag
        skips the pin and the summary only.
        """
        from resolved_target import (
            X_RESOLVED_TARGET_CHANGED, X_TARGET_MISMATCH, ResolvedTargetError,
            canonical_snapshot, enforced_binding,
        )
        tool = self._tool_object(action)
        resolver = getattr(tool, "resolver", None) if tool is not None else None
        snapshot = None
        if resolver is not None:
            try:
                snapshot = resolver.resolve(params)
                fresh = canonical_snapshot(snapshot)
            except ResolvedTargetError:
                self._block(action, X_RESOLVED_TARGET_CHANGED)
            stored = getattr(approval, "resolved", None)
            if stored != fresh:
                self._block(action, X_RESOLVED_TARGET_CHANGED)
            snapshot = fresh
        elif getattr(approval, "resolved", None) is not None:
            self._block(action, X_RESOLVED_TARGET_CHANGED)
        if tool is not None and getattr(tool, "uses_target", False) is True:
            try:
                shown = enforced_binding(
                    getattr(approval, "binding", None), params, self._tool_schema(action),
                )
            except ResolvedTargetError as exc:
                self._block(action, exc.reason)
            if shown is None and getattr(approval, "binding", None) is not None:
                self._block(action, X_TARGET_MISMATCH)
        return snapshot

    def _apply_resolved(self, action, params, snapshot):
        from resolved_target import ResolvedTargetError, apply_resolved
        try:
            apply_resolved(params, snapshot)
        except ResolvedTargetError as exc:
            self._block(action, exc.reason)

    def _tool_object(self, action):
        tools = self.tools
        if tools is None:
            return None
        getter = getattr(tools, "get", None)
        if not callable(getter):
            return None
        try:
            return getter(action)
        except Exception:
            return None

    def _pin_tool(self, action, approval):
        """Recompute the tool hash. A mismatch does not spend the approval."""
        from taint import TaintError
        from tool_pin import ToolPinError, check_tool_pin
        try:
            check_tool_pin(approval, action, self.tools, revocation=self.revocation)
        except TaintError as exc:
            self._block(action, exc.reason)
        except ToolPinError as exc:
            extra = {}
            approved = getattr(approval, "tool_hash", None)
            if isinstance(approved, str) and len(approved) <= 64:
                extra["tool_hash"] = approved
            if isinstance(exc.actual, str):
                extra["actual"] = exc.actual
            self._block(action, exc.reason, extra or None)

    def _check_destination_schema(self, action):
        from taint import TaintError, validate_destination_schema
        try:
            validate_destination_schema(self._tool_schema(action))
        except TaintError as exc:
            self._block(action, exc.reason)

    def _resolve_session(self, session):
        if session is not None:
            return session
        if self.taint_session is not None:
            return self.taint_session
        from taint import current_session
        return current_session()

    def _tool_schema(self, action):
        from taint import tool_input_schema
        tools = self.tools
        if tools is None:
            return None
        getter = getattr(tools, "get", None)
        if not callable(getter):
            return None
        try:
            found = getter(action)
        except Exception:
            return None
        if found is None:
            return None
        return tool_input_schema(found)

    def _check_summary(self, action, params, approval, session=None):
        """Re-render the summary and check the expiry. A deny does not spend."""
        from tool_pin import SummaryError, check_approval_summary, read_clock
        try:
            now = read_clock(self.clock)
            check_approval_summary(
                approval, action, params, now, revocation=self.revocation,
                session=session, schema=self._tool_schema(action),
            )
        except SummaryError as exc:
            extra = {}
            approved = getattr(approval, "summary_hash", None)
            if isinstance(approved, str) and len(approved) <= 64:
                extra["summary_hash"] = approved
            if isinstance(exc.actual, str):
                extra["actual"] = exc.actual
            self._block(action, exc.reason, extra or None, shown=str(exc))

    def _consume_used(self, action, approval):
        """Record the approval before the effect. A denial does not spend it.

        No store means this step is skipped. The spent flag on the object
        is then the only single-use check.
        """
        if self.used_store is None:
            return
        from single_use import UsedStoreError
        from taint import TaintError
        try:
            self.used_store.consume(approval)
        except UsedStoreError as exc:
            self._block(action, exc.reason)
        except TaintError as exc:
            self._block(action, exc.reason)

    def _check_revocation(self, action, approval):
        """A cut-off denies the call. The approval is not spent."""
        if self.revocation is None:
            return
        from revocation import RevocationError, check_revocation
        try:
            check_revocation(self.revocation, approval)
        except RevocationError as exc:
            self._block(action, exc.reason)

    def _is_spending(self, action, approval):
        """True when this call must pass the spend gate.

        An approval that already stored a spend always does, including on a
        controller with no policy and on a controller that does not name
        the tool. A tool this policy names does too. A call with no bound
        spend, on a controller with no policy, does not.
        """
        if approval_binds_spend(approval):
            return True
        policy = self.spend_policy
        if not isinstance(policy, SpendPolicy):
            return False
        try:
            return action in policy.tools
        except TypeError:
            return False

    def _match_spend(self, action, params, approval):
        """The call must declare the amount the approval bound.

        No policy is SPEND_POLICY_MISSING. A different unit is
        SPEND_UNIT_MISMATCH, before any cap arithmetic. A miss does not
        spend the approval.
        """
        from spend import SpendError, bound_spend
        try:
            bound_spend(approval, params, self.spend_policy)
        except SpendError as exc:
            self._block(action, exc.reason, exc.extra or None)

    def _commit_spend(self, action, approval):
        """Reserve, then append. A denial releases the hold and does not spend."""
        from spend import SPEND_LEDGER_MISSING, SpendError
        from tool_pin import SummaryError, read_clock
        if self.spend_ledger is None:
            self._block(action, SPEND_LEDGER_MISSING)
        amount = approval.spend_amount
        currency = approval.spend_currency
        reserved = False
        try:
            now = read_clock(self.clock)
            self.spend_ledger.reserve(
                approval, amount, currency, now, self.spend_policy,
            )
            reserved = True
            self.spend_ledger.commit(
                approval, amount, currency, now, self.spend_policy,
                used_store=self.used_store,
            )
            reserved = False
        except SummaryError as exc:
            if reserved:
                self.spend_ledger.release(getattr(approval, "id", None))
            self._block(action, exc.reason)
        except SpendError as exc:
            if reserved:
                self.spend_ledger.release(getattr(approval, "id", None))
            self._block(action, exc.reason, exc.extra or None)

    def set_spend_policy(self, policy, approval=None):
        """Replace the spend policy.

        Tainted input is refused and does not spend an approval. A higher
        cap, a shorter window, a removed tool, or a different currency needs
        a human approval whose binding is policy.canonical() and whose scope
        contains spend_policy. Lowering a cap, lengthening the window, or
        adding a tool does not. A currency change after a commit is refused.
        There is no path that clears the ledger.
        """
        from spend import (
            SPEND_CURRENCY_LOCKED, SPEND_POLICY_INVALID, loosens, policy_has_taint,
            same_policy,
        )
        from taint import TAINT_NOT_AUTHORITY, TaintError, require_human_grant
        if policy_has_taint(policy):
            raise Blocked(TAINT_NOT_AUTHORITY)
        if not isinstance(policy, SpendPolicy):
            raise Blocked(SPEND_POLICY_INVALID)
        current = self.spend_policy
        if current is not None and same_policy(current, policy):
            return policy
        if current is not None and policy.currency != current.currency:
            ledger = self.spend_ledger
            if ledger is not None and (
                ledger.committed_count() or ledger.pending_count()
            ):
                raise Blocked(SPEND_CURRENCY_LOCKED)
        if current is not None and loosens(current, policy):
            try:
                require_human_grant(approval, policy.canonical(), "spend_policy")
            except TaintError as exc:
                raise Blocked(exc.reason)
        self.spend_policy = policy
        return policy

    def reset_spend_window(self, content=None):
        """Refuse to clear spent history. The window moves only with the clock.

        Tainted content is TAINT_NOT_AUTHORITY. Any other call is
        SPEND_WINDOW_RESET_DENIED. The ledger is not modified.
        """
        from spend import SPEND_WINDOW_RESET_DENIED
        from taint import TAINT_NOT_AUTHORITY, contains_taint, is_tainted
        if is_tainted(content) or contains_taint(content):
            raise Blocked(TAINT_NOT_AUTHORITY)
        raise Blocked(SPEND_WINDOW_RESET_DENIED)

    def set_taint_policy(self, policy, approval):
        """Replace taint policy. Tainted input is refused and does not spend.

        Any change needs a human approval whose binding is policy.canonical()
        and whose scope contains taint_policy. Construction of the controller
        is owner setup and does not use this method.
        """
        from taint import TAINT_NOT_AUTHORITY, TAINT_POLICY_INVALID, TaintError
        from taint import TaintPolicy, contains_taint, is_tainted, require_human_grant
        if is_tainted(policy) or contains_taint(policy):
            raise Blocked(TAINT_NOT_AUTHORITY)
        if not isinstance(policy, TaintPolicy):
            raise Blocked(TAINT_POLICY_INVALID)
        try:
            require_human_grant(approval, policy.canonical(), "taint_policy")
        except TaintError as exc:
            raise Blocked(exc.reason)
        self.taint_policy = policy
        if self.egress is not None:
            self.egress.taint_policy = policy
        return policy

    def _check_destination_taint(self, action, params, approval, session=None):
        """Deny a tainted destination when the summary line was not part of the grant.

        The default policy does not deny an execute after the summary matched.
        deny_destinations=True denies it and does not spend the approval.
        The same flag treats a tainted argument whose role is unknown as a
        destination. unsafe_legacy_execute skips the summary, so a tainted
        destination is denied there too. A session that has seen a tainted
        read treats an unmarked destination argument as tainted.
        """
        from taint import destination_sources, sources_of, unknown_tainted_sources
        from taint import honors_operator
        schema = self._tool_schema(action)
        try:
            found = []
            found.extend(destination_sources(params, schema=schema, session=session))
            binding = getattr(approval, "binding", None)
            found.extend(sources_of(binding))
            if session is not None and getattr(session, "tainted", False) is True:
                if not honors_operator(binding, session):
                    found.extend(getattr(session, "sources", ()) or ("unknown",))
            extra = getattr(approval, "binding_sources", ())
            if type(extra) is tuple or type(extra) is list:
                found.extend(extra)
            else:
                found.append("unknown")
            policy = self.taint_policy
            if policy is not None and getattr(policy, "deny_destinations", False) is True:
                found.extend(unknown_tainted_sources(params, schema))
            sources = tuple(sorted(set(found)))
        except Exception:
            self._block(action, "TAINTED_DESTINATION")
        if not sources:
            return
        deny = self.unsafe_legacy_execute
        policy = self.taint_policy
        if policy is None or getattr(policy, "deny_destinations", False) is True:
            deny = True
        if deny:
            self._block(action, "TAINTED_DESTINATION")

    def _block(self, action, reason, extra=None, shown=None):
        detail = {"action": action, "reason": reason}
        if extra:
            detail.update(extra)
        self.log.append("blocked", detail)
        raise Blocked(reason if shown is None else shown)
