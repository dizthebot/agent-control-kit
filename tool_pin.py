"""Tool pinning and the approval summary. Reference check, standard library only.

An approval may carry tool_hash next to its action binding. The hash is
SHA-256 of the tool name, description, input schema, and version, as
canonical JSON: object keys sorted by Unicode code point, no extra
whitespace, UTF-8. A property inside that schema may set "x-destination"
to true. The flag is a schema key, so it is already in this hash. The
canonical object does not gain another field. A schema with no
x-destination key is byte-identical to the hash this profile published
before that flag existed. Changing the flag after pinning is a different
schema, and execute denies it with TOOL_HASH_MISMATCH.

At execution the hash is computed again from the tool definition the
registry returns for that action. A different definition, a missing tool,
or any hashing error is denied. The approval is not spent on that deny.
A spent approval stays spent: at-most-once per approval.

The same approval carries a summary hash and an expiry. The summary is
plain text rendered from the tool name, the tool hash, the action binding,
the arguments, and the expiry. A tainted target or destination adds one
line, `from untrusted source: <source>`. A bound spend adds one line,
`Spend: <amount> <currency>`, and that line is omitted when the approval
has no spend. Every one of those fields uses the character rule in
text_rules.py. A rejected character or a value that is not already NFC
is denied, and the value is not rewritten. The hash of that text is what
the human approved. At execution the text is rendered again from the
call. A different hash is denied. now greater than expires_at is denied.
now earlier than issued_at by more than ISSUED_CLOCK_TOLERANCE_SECONDS
is denied. A missing field, a value this profile cannot render, or a
clock error is denied. None of those denies spends the approval.

execute() runs both checks unless the controller was built with
unsafe_legacy_execute=True. That flag is unsafe: it skips the pin and the
summary.
"""
import hashlib
import hmac
import json

from text_rules import TextRuleError, check_summary_text


# Profile tool-pin/1. Other implementations match these limits.
MAX_NAME_CHARS = 128
MAX_DESCRIPTION_CHARS = 8192
MAX_VERSION_CHARS = 64
MAX_STRING_CHARS = 8192
MAX_DEPTH = 32
MAX_CANONICAL_BYTES = 65536
MAX_SAFE_INT = 9007199254740991


class ToolPinError(Exception):
    def __init__(self, reason, actual=None):
        super().__init__(reason)
        self.reason = reason
        self.actual = actual


class Tool:
    """One tool definition. Only the four hashed fields are part of the pin."""

    def __init__(self, name, description, input_schema, version):
        self.name = name
        self.description = description
        self.input_schema = input_schema
        self.version = version


class ToolRegistry:
    """The definitions execute() will actually call, keyed by name at add()."""

    def __init__(self, tools=()):
        self._tools = {}
        for tool in tools:
            self.add(tool)

    def add(self, tool):
        from taint import TAINT_NOT_AUTHORITY, TaintError, contains_taint
        if contains_taint(tool):
            raise TaintError(TAINT_NOT_AUTHORITY)
        name = _key_name(tool)
        if type(name) is not str or name == "":
            raise ToolPinError("TOOL_PIN_INVALID")
        self._tools[name] = tool
        return tool

    def get(self, name):
        if type(name) is not str:
            return None
        return self._tools.get(name)

    def remove(self, name):
        self._tools.pop(name, None)


def _key_name(tool):
    if type(tool) is dict:
        return tool.get("name")
    return getattr(tool, "name", None)


def _components(tool):
    if type(tool) is dict:
        for key in ("name", "description", "input_schema", "version"):
            if key not in tool:
                raise ToolPinError("TOOL_PIN_INVALID")
        return tool["name"], tool["description"], tool["input_schema"], tool["version"]
    try:
        return tool.name, tool.description, tool.input_schema, tool.version
    except AttributeError:
        raise ToolPinError("TOOL_PIN_INVALID")


def _utf8(value):
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ToolPinError("TOOL_PIN_INVALID")


def _token(value, limit):
    if type(value) is not str or not value or len(value) > limit:
        raise ToolPinError("TOOL_PIN_INVALID")
    if value != value.strip():
        raise ToolPinError("TOOL_PIN_INVALID")
    for ch in value:
        if ord(ch) < 32 or ord(ch) == 127:
            raise ToolPinError("TOOL_PIN_INVALID")
    _utf8(value)


def _check(value, depth):
    if depth > MAX_DEPTH:
        raise ToolPinError("TOOL_PIN_INVALID")
    kind = type(value)
    if kind is type(None) or kind is bool:
        return
    if kind is str:
        if len(value) > MAX_STRING_CHARS:
            raise ToolPinError("TOOL_PIN_INVALID")
        _utf8(value)
        return
    if kind is int:
        if value < -MAX_SAFE_INT or value > MAX_SAFE_INT:
            raise ToolPinError("TOOL_PIN_INVALID")
        return
    if kind is list:
        for item in value:
            _check(item, depth + 1)
        return
    if kind is dict:
        for key, item in value.items():
            if type(key) is not str or len(key) > MAX_STRING_CHARS:
                raise ToolPinError("TOOL_PIN_INVALID")
            _utf8(key)
            _check(item, depth + 1)
        return
    raise ToolPinError("TOOL_PIN_INVALID")


def _record(tool):
    name, description, schema, version = _components(tool)
    _token(name, MAX_NAME_CHARS)
    if type(description) is not str or len(description) > MAX_DESCRIPTION_CHARS:
        raise ToolPinError("TOOL_PIN_INVALID")
    _utf8(description)
    _token(version, MAX_VERSION_CHARS)
    if type(schema) is not dict:
        raise ToolPinError("TOOL_PIN_INVALID")
    record = {
        "name": name,
        "description": description,
        "input_schema": schema,
        "version": version,
    }
    _check(record, 0)
    return record


def _canonical_bytes(tool):
    record = _record(tool)
    try:
        text = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError):
        raise ToolPinError("TOOL_PIN_INVALID")
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError:
        raise ToolPinError("TOOL_PIN_INVALID")
    if len(raw) > MAX_CANONICAL_BYTES:
        raise ToolPinError("TOOL_PIN_INVALID")
    return raw


def canonical_text(tool):
    """Canonical JSON text of the four tool fields. Raises ToolPinError."""
    try:
        return _canonical_bytes(tool).decode("utf-8")
    except ToolPinError:
        raise
    except Exception:
        raise ToolPinError("TOOL_PIN_INVALID")


def tool_digest(tool):
    """Lowercase SHA-256 hex of canonical_text(tool). Raises ToolPinError."""
    try:
        raw = _canonical_bytes(tool)
    except ToolPinError:
        raise
    except Exception:
        raise ToolPinError("TOOL_PIN_INVALID")
    return hashlib.sha256(raw).hexdigest()


def pin_approval(approval, tool):
    """Store the tool hash on an existing approval. Does not spend it.

    A tool definition that carries taint is refused. Tainted content does
    not change a pin.
    """
    from taint import TAINT_NOT_AUTHORITY, TaintError, contains_taint
    if contains_taint(tool):
        raise TaintError(TAINT_NOT_AUTHORITY)
    approval.tool_hash = tool_digest(tool)
    return approval


def _hex64(value):
    if type(value) is not str or len(value) != 64:
        return False
    for ch in value:
        if ch not in "0123456789abcdef":
            return False
    return True


def _lookup(tools, action):
    if tools is None or type(action) is not str:
        raise ToolPinError("TOOL_NOT_FOUND")
    getter = getattr(tools, "get", None)
    if not callable(getter):
        raise ToolPinError("TOOL_PIN_INVALID")
    try:
        found = getter(action)
    except ToolPinError:
        raise
    except Exception:
        raise ToolPinError("TOOL_PIN_INVALID")
    if found is None:
        raise ToolPinError("TOOL_NOT_FOUND")
    return found


def _deny_revoked(revocation, approval, error_type):
    """A configured cut-off denies the call. The approval is not spent."""
    if revocation is None:
        return
    from revocation import RevocationError, check_revocation
    try:
        check_revocation(revocation, approval)
    except RevocationError as exc:
        raise error_type(exc.reason)


def check_tool_pin(approval, action, tools, revocation=None):
    """Raise ToolPinError if the live tool is not the approved definition.

    Does not spend the approval. A missing field, a value this profile
    cannot hash, an unknown tool, or any other hashing error is
    TOOL_PIN_INVALID or TOOL_NOT_FOUND. When revocation is set, a cut-off
    is APPROVAL_REVOKED and an unreadable record is
    REVOCATION_RECORD_INVALID. Neither spends the approval.
    """
    _deny_revoked(revocation, approval, ToolPinError)
    from taint import TaintError
    try:
        _check_pin(approval, action, tools)
    except ToolPinError:
        raise
    except TaintError:
        raise
    except Exception:
        raise ToolPinError("TOOL_PIN_INVALID")


def _check_pin(approval, action, tools):
    if approval is None:
        raise ToolPinError("TOOL_PIN_INVALID")
    expected = getattr(approval, "tool_hash", None)
    if not _hex64(expected):
        raise ToolPinError("TOOL_PIN_INVALID")
    tool = _lookup(tools, action)
    actual = tool_digest(tool)
    if not hmac.compare_digest(actual, expected):
        raise ToolPinError("TOOL_HASH_MISMATCH", actual)


# Profile approval-summary/1. The summary a human reads, and its expiry.
SUMMARY_PROFILE = "approval-summary/1"
DEFAULT_TTL_SECONDS = 300
MAX_TTL_SECONDS = 86400
# now < issued_at - ISSUED_CLOCK_TOLERANCE_SECONDS is denied.
# now equal to issued_at minus this many seconds is still inside the window.
ISSUED_CLOCK_TOLERANCE_SECONDS = 5
MAX_SUMMARY_BYTES = 8192
MAX_ARGUMENT_BYTES = 2048
MAX_BINDING_CHARS = 4096
MIN_UNIX = 0
MAX_UNIX = 253402300799  # 9999-12-31T23:59:59Z


class SummaryError(Exception):
    def __init__(self, reason, actual=None):
        super().__init__(reason)
        self.reason = reason
        self.actual = actual


def _civil_from_days(days):
    """Gregorian year, month, day from days since 1970-01-01. days >= 0."""
    z = days + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    year = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + 3 if mp < 10 else mp - 9
    if month <= 2:
        year += 1
    return year, month, day


def format_unix(ts):
    """UTC timestamp as YYYY-MM-DDTHH:MM:SSZ. Whole seconds. No leap seconds."""
    if type(ts) is not int or ts < MIN_UNIX or ts > MAX_UNIX:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    days, rem = divmod(ts, 86400)
    hour, rem = divmod(rem, 3600)
    minute, second = divmod(rem, 60)
    year, month, day = _civil_from_days(days)
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % (year, month, day, hour, minute, second)


def _from_text_rule(exc):
    """SummaryError with the same code. The message keeps the code point."""
    err = SummaryError(exc.reason, exc.codepoint)
    err.args = exc.args
    return err


def _line_text(value, limit):
    if type(value) is not str or value == "" or len(value) > limit:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    _no_break(value)
    if value != value.strip():
        raise SummaryError("APPROVAL_SUMMARY_INVALID")


def _no_break(value):
    """The shared summary character rule. The value is not rewritten."""
    try:
        check_summary_text(value)
    except TextRuleError as exc:
        raise _from_text_rule(exc)


def _walk_text(value):
    kind = type(value)
    if kind is str:
        _no_break(value)
        return
    if kind is list:
        for item in value:
            _walk_text(item)
        return
    if kind is dict:
        for key, item in value.items():
            _walk_text(key)
            _walk_text(item)


def _check_arguments(arguments):
    if type(arguments) is not dict:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    try:
        _walk_text(arguments)
    except SummaryError:
        raise
    except Exception:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    try:
        _check(arguments, 0)
    except ToolPinError:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")


def _dump(value):
    try:
        text = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError):
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    return text, raw


def _labeled(arguments, key):
    if key not in arguments:
        return "(none)"
    text, _raw = _dump(arguments[key])
    return text


def _target(binding):
    if binding is None:
        return "(none)"
    _line_text(binding, MAX_BINDING_CHARS)
    return binding


def _argument_line(arguments):
    _check_arguments(arguments)
    if arguments == {}:
        return "(none)"
    text, raw = _dump(arguments)
    if len(raw) > MAX_ARGUMENT_BYTES:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    return text


def _resolved_line(resolved):
    """The Resolved line. Absent when resolved is None, so nine lines stay."""
    if type(resolved) is not str or resolved == "":
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    line = "Resolved: %s" % resolved
    _line_text(line, MAX_SUMMARY_BYTES)
    return line


def render_summary(tool_name, tool_hash, binding, arguments, issued_at, expires_at,
                   binding_sources=(), spend=None, session=None, schema=None,
                   resolved=None):
    """Plain-language summary. The hash of this text is what the human approved.

    The text is nine lines and a trailing newline. A resolved snapshot adds
    one line, `Resolved: <json>`, after Expires. A bound spend adds one
    line, `Spend: <amount> <currency>`, after that. A tainted target or
    destination adds one line, `from untrusted source: <source>`, after
    that. Those lines are part of the hash. resolved and spend are omitted
    when the approval did not bind them, and the nine lines are then
    unchanged. Object keys inside Arguments, Amount, and Count are sorted
    by Unicode code point. An empty argument object is the line
    Arguments: (none). A missing amount or count is (none). A binding of
    None is Target: (none).
    """
    from taint import TaintError, summary_line, summary_sources, untaint
    try:
        try:
            sources = summary_sources(
                binding, arguments, binding_sources, session=session, schema=schema,
            )
            line = summary_line(sources)
            plain_binding = untaint(binding)
            plain_arguments = untaint(arguments)
        except TaintError:
            raise SummaryError("APPROVAL_SUMMARY_INVALID")
        except TextRuleError as exc:
            raise _from_text_rule(exc)
        return _render(
            tool_name, tool_hash, plain_binding, plain_arguments,
            issued_at, expires_at, line, spend, resolved,
        )
    except SummaryError:
        raise
    except TextRuleError as exc:
        raise _from_text_rule(exc)
    except Exception:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")


def _bound_spend(approval):
    """(amount, currency) stored on the approval, or None when it has no spend."""
    amount = getattr(approval, "spend_amount", None)
    currency = getattr(approval, "spend_currency", None)
    if amount is None and currency is None:
        return None
    return (amount, currency)


def _spend_line(spend):
    """The Spend line. The currency and the line use the summary character rule."""
    if type(spend) is not tuple or len(spend) != 2:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    amount, currency = spend
    if type(amount) is not int or type(currency) is not str:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    try:
        check_summary_text(currency)
    except TextRuleError as exc:
        raise _from_text_rule(exc)
    line = "Spend: %d %s" % (amount, currency)
    _line_text(line, MAX_BINDING_CHARS)
    return line


def _render(tool_name, tool_hash, binding, arguments, issued_at, expires_at,
            taint_line=None, spend=None, resolved=None):
    _line_text(tool_name, MAX_NAME_CHARS)
    if not _hex64(tool_hash):
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    if type(issued_at) is not int or type(expires_at) is not int:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    if expires_at <= issued_at or expires_at - issued_at > MAX_TTL_SECONDS:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    issued = format_unix(issued_at)
    expires = format_unix(expires_at)
    lines = [
        "Approve one call.",
        "Tool: %s" % tool_name,
        "Tool hash: %s" % tool_hash,
        "Target: %s" % _target(binding),
        "Arguments: %s" % _argument_line(arguments),
        "Amount: %s" % _labeled(arguments, "amount"),
        "Count: %s" % _labeled(arguments, "count"),
        "Issued: %s" % issued,
        "Expires: %s" % expires,
    ]
    if resolved is not None:
        lines.append(_resolved_line(resolved))
    if spend is not None:
        lines.append(_spend_line(spend))
    if taint_line is not None:
        _line_text(taint_line, MAX_BINDING_CHARS)
        lines.append(taint_line)
    text = "\n".join(lines) + "\n"
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    if size > MAX_SUMMARY_BYTES:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    return text


def summary_digest(text):
    """Lowercase SHA-256 hex of the summary text, including its final newline."""
    if type(text) is not str:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    return hashlib.sha256(raw).hexdigest()


def bind_summary(approval, tool_name, arguments, issued_at, ttl=None,
                 session=None, schema=None, resolved=None):
    """Store issued_at, expires_at, and the summary hash. Does not spend the approval.

    expires_at is issued_at plus ttl. The default ttl is 300 seconds. The
    maximum is 86400 seconds. tool_hash and binding are read from the approval.
    A tainted ttl or issued_at is refused. It does not choose the window.
    """
    from taint import TaintError
    try:
        return _bind(
            approval, tool_name, arguments, issued_at, ttl, session, schema, resolved,
        )
    except TaintError:
        raise
    except SummaryError:
        raise
    except Exception:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")


def _bind(approval, tool_name, arguments, issued_at, ttl, session=None, schema=None,
          resolved=None):
    from taint import TAINT_NOT_AUTHORITY, TaintError, contains_taint, is_tainted
    if approval is None:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    if (is_tainted(ttl) or contains_taint(ttl)
            or is_tainted(issued_at) or contains_taint(issued_at)):
        raise TaintError(TAINT_NOT_AUTHORITY)
    if ttl is None:
        ttl = DEFAULT_TTL_SECONDS
    if type(ttl) is not int or ttl < 1 or ttl > MAX_TTL_SECONDS:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    if type(issued_at) is not int:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    expires_at = issued_at + ttl
    text = render_summary(
        tool_name,
        getattr(approval, "tool_hash", None),
        getattr(approval, "binding", None),
        arguments,
        issued_at,
        expires_at,
        getattr(approval, "binding_sources", ()),
        _bound_spend(approval),
        session=session,
        schema=schema,
        resolved=resolved,
    )
    digest = summary_digest(text)
    approval.issued_at = issued_at
    approval.expires_at = expires_at
    approval.summary_hash = digest
    if resolved is not None:
        approval.resolved = resolved
    return text


def read_clock(clock):
    """Return whole UTC seconds. Any failure is CLOCK_ERROR."""
    try:
        value = clock()
    except SummaryError:
        raise
    except Exception:
        raise SummaryError("CLOCK_ERROR")
    if type(value) is not int or value < MIN_UNIX or value > MAX_UNIX:
        raise SummaryError("CLOCK_ERROR")
    return value


def check_approval_summary(approval, action, arguments, now, revocation=None,
                           session=None, schema=None):
    """Re-render the summary from this call. Raise SummaryError on any problem.

    Does not spend the approval. A missing expires_at is
    APPROVAL_EXPIRY_MISSING. A hash that differs from the stored summary is
    APPROVAL_SUMMARY_MISMATCH. now greater than expires_at is
    APPROVAL_EXPIRED. now equal to expires_at is still inside the window.
    now equal to issued_at minus ISSUED_CLOCK_TOLERANCE_SECONDS is inside
    the window. now earlier than that is APPROVAL_NOT_YET_VALID. When
    revocation is set, a cut-off is APPROVAL_REVOKED and an unreadable
    record is REVOCATION_RECORD_INVALID. Neither spends the approval.
    """
    _deny_revoked(revocation, approval, SummaryError)
    try:
        _check_summary(approval, action, arguments, now, session, schema)
    except SummaryError:
        raise
    except Exception:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")


def _check_summary(approval, action, arguments, now, session=None, schema=None):
    if approval is None:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    expected = getattr(approval, "summary_hash", None)
    if not _hex64(expected):
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    if getattr(approval, "expires_at", None) is None:
        raise SummaryError("APPROVAL_EXPIRY_MISSING")
    if type(now) is not int or now < MIN_UNIX or now > MAX_UNIX:
        raise SummaryError("CLOCK_ERROR")
    text = render_summary(
        action,
        getattr(approval, "tool_hash", None),
        getattr(approval, "binding", None),
        arguments,
        getattr(approval, "issued_at", None),
        approval.expires_at,
        getattr(approval, "binding_sources", ()),
        _bound_spend(approval),
        session=session,
        schema=schema,
        resolved=getattr(approval, "resolved", None),
    )
    actual = summary_digest(text)
    if not hmac.compare_digest(actual, expected):
        raise SummaryError("APPROVAL_SUMMARY_MISMATCH", actual)
    if now > approval.expires_at:
        raise SummaryError("APPROVAL_EXPIRED")
    issued = getattr(approval, "issued_at", None)
    if type(issued) is not int:
        raise SummaryError("APPROVAL_SUMMARY_INVALID")
    if now < issued - ISSUED_CLOCK_TOLERANCE_SECONDS:
        raise SummaryError("APPROVAL_NOT_YET_VALID")
