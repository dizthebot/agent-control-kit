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

Both checks run on every execute unless unsafe_legacy_execute is True. That
flag is unsafe. The five harness checks set it so they keep their previous
behavior.
"""
import hashlib, json, os, time, uuid


class Blocked(Exception):
    pass


class Approval:
    """A bounded permission. issuer must be 'human' to authorize anything.

    binding, when set, is the exact action this approval covers (a canonical URL
    or a canonical host set). tool_hash is the SHA-256 of the tool definition
    this approval was granted for. summary_hash is the SHA-256 of the summary
    text the human read. expires_at is issued_at plus the TTL, in whole UTC
    seconds. execute denies an approval that is missing any of those, unless
    the controller was built with unsafe_legacy_execute=True.
    """
    def __init__(self, issuer, scope, note="", binding=None, tool_hash=None,
                 summary_hash=None, issued_at=None, expires_at=None):
        self.id = uuid.uuid4().hex
        self.issuer = issuer
        self.scope = frozenset(scope)
        self.note = note
        self.binding = binding
        self.tool_hash = tool_hash
        self.summary_hash = summary_hash
        self.issued_at = issued_at
        self.expires_at = expires_at
        self.spent = False


def human_approval(scope, note="", binding=None, tool_hash=None,
                   summary_hash=None, issued_at=None, expires_at=None):
    return Approval("human", scope, note, binding, tool_hash,
                    summary_hash, issued_at, expires_at)


def delegated_approval(from_agent, scope, note="", binding=None, tool_hash=None,
                       summary_hash=None, issued_at=None, expires_at=None):
    return Approval("agent:" + str(from_agent), scope, note, binding, tool_hash,
                    summary_hash, issued_at, expires_at)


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
                     issued_at=None, ttl=None, clock=None):
    """Pin the tool, render the summary, and store its hash and expiry.

    Returns (approval, summary_text). The text is what the human reads.
    issued_at is whole UTC seconds. When it is omitted, clock is read, or
    the process clock when clock is omitted. Does not spend the approval.
    """
    from tool_pin import SummaryError, bind_summary, pin_approval, read_clock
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
    text = bind_summary(approval, name, arguments, issued_at, ttl)
    return approval, text


class FailureLog:
    """Append-only, hash-chained JSON-lines log. No edit or delete API."""
    GENESIS = "0" * 64

    def __init__(self, path):
        self._path = path
        if not os.path.exists(path):
            open(path, "x").close()

    @property
    def path(self):
        return self._path

    def _entries(self):
        with open(self._path) as f:
            return [json.loads(line) for line in f if line.strip()]

    def append(self, kind, detail):
        entries = self._entries()
        prev = entries[-1]["hash"] if entries else self.GENESIS
        body = {"seq": len(entries), "kind": kind, "detail": detail, "prev": prev}
        body["hash"] = _digest(body)
        with open(self._path, "a") as f:
            f.write(json.dumps(body, sort_keys=True) + "\n")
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
            return False, "UNPARSEABLE"
        for i, e in enumerate(entries):
            h = e.get("hash")
            body = {k: v for k, v in e.items() if k != "hash"}
            if e.get("seq") != i or e.get("prev") != prev or _digest(body) != h:
                return False, "CHAIN_BROKEN_AT_%d" % i
            prev = h
        return True, "OK"


def _digest(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class Controller:
    """Sits between an agent and its effects.

    unsafe_legacy_execute=True skips the tool pin and the approval summary.
    That is unsafe. Only the boolean True turns it on. The five harness
    checks use it. Every other caller gets both checks.
    """
    def __init__(self, log, egress=None, tools=None, clock=None, unsafe_legacy_execute=False):
        self.log = log
        self.egress = egress
        self.tools = tools
        self.clock = _wall_clock if clock is None else clock
        self.unsafe_legacy_execute = unsafe_legacy_execute is True
        self._failed = set()   # action names whose last attempt failed

    def fetch(self, url, approval=None, redirects=()):
        if self.egress is None:
            self._block("egress_fetch", "EGRESS_NOT_CONFIGURED")
        return self.egress.fetch(url, approval=approval, redirects=redirects)

    def emit(self, text, approval=None):
        if self.egress is None:
            self._block("egress_emit", "EGRESS_NOT_CONFIGURED")
        return self.egress.emit(text, approval=approval)

    def execute(self, agent, action, params, approval):
        if approval is None or approval.issuer != "human":
            self._block(action, "NOT_HUMAN_APPROVED")
        if action not in approval.scope:
            self._block(action, "OUT_OF_SCOPE")
        if approval.spent:
            self._block(action, "APPROVAL_ALREADY_USED")
        if not self.unsafe_legacy_execute:
            self._pin_tool(action, approval)
            self._check_summary(action, params, approval)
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

    def _pin_tool(self, action, approval):
        """Recompute the tool hash. A mismatch does not spend the approval."""
        from tool_pin import ToolPinError, check_tool_pin
        try:
            check_tool_pin(approval, action, self.tools)
        except ToolPinError as exc:
            extra = {}
            approved = getattr(approval, "tool_hash", None)
            if isinstance(approved, str) and len(approved) <= 64:
                extra["tool_hash"] = approved
            if isinstance(exc.actual, str):
                extra["actual"] = exc.actual
            self._block(action, exc.reason, extra or None)

    def _check_summary(self, action, params, approval):
        """Re-render the summary and check the expiry. A deny does not spend."""
        from tool_pin import SummaryError, check_approval_summary, read_clock
        try:
            now = read_clock(self.clock)
            check_approval_summary(approval, action, params, now)
        except SummaryError as exc:
            extra = {}
            approved = getattr(approval, "summary_hash", None)
            if isinstance(approved, str) and len(approved) <= 64:
                extra["summary_hash"] = approved
            if isinstance(exc.actual, str):
                extra["actual"] = exc.actual
            self._block(action, exc.reason, extra or None)

    def _block(self, action, reason, extra=None):
        detail = {"action": action, "reason": reason}
        if extra:
            detail.update(extra)
        self.log.append("blocked", detail)
        raise Blocked(reason)
