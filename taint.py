"""Read-side taint. Reference tracking, standard library only.

Values that enter through a read or a tool result carry a source label.
String operations on TaintedStr keep that label. derive() keeps it on a
value built from tainted parents. fmt() does the same for a format
template. f"{value}" keeps the label. str() drops it, and so does an
f-string that mixes the value with other text. A TaintSession, off unless
the caller opens one, treats later destination arguments as tainted after
any tainted read in that session.

dumps() and loads() store a tainted value as a {"value", "taint"}
envelope. json.dumps followed by json.loads does not. Anything read back
from storage has to go through loads or interpret_read. interpret_read()
treats a missing taint field as tainted: a read cannot mark itself clean.

Tainted content does not grant an approval, add an egress host, change a
tool pin, choose a TTL, or loosen taint policy. Those stay on the human
approval path. A tainted target or destination adds one summary line,
`from untrusted source: <source>`, and that line is part of the summary hash.
A source label that fails the summary character rule is not written on
that line.

kind secret is a label that egress will not release. derive, fmt, join,
dumps and loads, and the TaintedStr operations keep that kind. An
approval does not release it.

Egress defaults to denying a tainted destination whose host is not already
allowlisted. The policy can deny every tainted egress destination, or not
deny on taint. A deny does not spend the approval.
"""
import contextvars
import hashlib
import json
import threading
import unicodedata
import weakref

from text_rules import TextRuleError, check_summary_text


DEPTH_LIMIT = 48
MAX_SOURCE_CHARS = 256
TAINT_NOT_AUTHORITY = "TAINT_NOT_AUTHORITY"
TAINTED_DESTINATION = "TAINTED_DESTINATION"
SECRET_EGRESS = "SECRET_EGRESS"
NOT_AN_APPROVAL = "NOT_AN_APPROVAL"
TAINT_POLICY_INVALID = "TAINT_POLICY_INVALID"
TAINT_SESSION_MISSING = "TAINT_SESSION_MISSING"
X_DESTINATION_INVALID = "X_DESTINATION_INVALID"
X_DESTINATION_UNSUPPORTED = "X_DESTINATION_UNSUPPORTED"

# Short names match only as a whole word, so "photo" and "ghost" do not.
_SHORT_DESTINATION_WORDS = frozenset(("to", "cc", "bcc", "host"))
# Longer roles match as a whole word, or at a word boundary.
_LONG_DESTINATION_SUFFIXES = (
    "recipients",
    "recipient",
    "receiver",
    "destination",
    "emails",
    "email",
    "webhook",
    "callback",
    "mailto",
    "channel",
    "address",
    "mailbox",
    "endpoint",
    "phone",
    "href",
    "link",
    "dest",
    "addr",
    "uri",
    "url",
)
# Same character cap as an approval-summary argument key. A longer key is a
# destination and is not peeled.
MAX_DESTINATION_KEY_CHARS = 8192
_PEEL_STEPS = 3

# Argument keys that name where a call sends something. A tainted value
# under one of these keys, or a tainted binding, is a tainted destination.
# A schema property with x-destination true is a destination as well.
DESTINATION_KEY_LIST = (
    "destination",
    "endpoint",
    "host",
    "href",
    "target",
    "to",
    "url",
    "address",
    "bcc",
    "callback_url",
    "cc",
    "channel",
    "email",
    "recipient",
    "webhook",
)
DESTINATION_KEYS = frozenset(DESTINATION_KEY_LIST)

_current_session = contextvars.ContextVar("taint_session", default=None)
_session_ids = 0
_read_lock = threading.Lock()
_read_text_hashes = set()
# id(mark) -> (weakref, session_id). Equal text must not share one entry.
_operator_marks = {}
_operator_lock = threading.Lock()
_reads_require_session = False


class TaintError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class TaintPolicy:
    """How tainted destinations are treated. Construction is owner setup.

    egress:
      unlisted  deny a tainted egress destination that is not already listed
      always    deny every tainted egress destination
      never     taint alone does not deny egress
    deny_destinations:
      False     an execute may proceed after the human approved the summary
      True      an execute with a tainted destination is denied
    """

    def __init__(self, egress="unlisted", deny_destinations=False):
        if egress not in ("unlisted", "always", "never"):
            raise TaintError(TAINT_POLICY_INVALID)
        if type(deny_destinations) is not bool:
            raise TaintError(TAINT_POLICY_INVALID)
        self.egress = egress
        self.deny_destinations = deny_destinations

    def canonical(self):
        """The binding text for a human approval of this policy."""
        return json.dumps(
            {"deny_destinations": self.deny_destinations, "egress": self.egress},
            sort_keys=True,
            separators=(",", ":"),
        )


class Tainted:
    """A non-string value plus the sources it came from."""

    __slots__ = ("value", "sources", "kind", "tainted")

    def __init__(self, value, sources, kind):
        self.value = value
        self.sources = tuple(sources)
        self.kind = kind if type(kind) is str else "untrusted"
        self.tainted = True


class TaintedStr(str):
    """A string plus the sources it came from. It compares as that string.

    Operations implemented here return another TaintedStr, or a TaintedBytes
    from encode. Sources are the union when the other operand is tainted.
    str() is not among those operations. f"{value}" is, through __format__.
    An f-string that mixes in other text is a plain string. A plain
    str.join is not among them either. fmt, join, and a TaintSession cover those.
    """

    def __new__(cls, value, sources, kind="untrusted"):
        if not isinstance(value, str):
            raise TaintError(TAINT_POLICY_INVALID)
        text = value if type(value) is str else str.__new__(str, value)
        obj = str.__new__(cls, text)
        obj.sources = tuple(sources)
        obj.kind = kind if type(kind) is str else "untrusted"
        obj.tainted = True
        return obj

    def __add__(self, other):
        if not isinstance(other, str):
            return NotImplemented
        text = str.__add__(str.__new__(str, self), plain_str(other))
        return _propagate(text, self, other)

    def __radd__(self, other):
        if not isinstance(other, str):
            return NotImplemented
        text = str.__add__(plain_str(other), str.__new__(str, self))
        return _propagate(text, other, self)

    def __mod__(self, other):
        text = str.__mod__(str.__new__(str, self), _plain_interpolation(other))
        return _propagate(text, self, other)

    def __rmod__(self, other):
        if not isinstance(other, str):
            return NotImplemented
        text = str.__mod__(plain_str(other), str.__new__(str, self))
        return _propagate(text, other, self)

    def __getitem__(self, item):
        text = str.__getitem__(str.__new__(str, self), item)
        return TaintedStr(text, self.sources, self.kind)

    def __format__(self, format_spec):
        if isinstance(format_spec, str) and type(format_spec) is not str:
            format_spec = plain_str(format_spec)
        elif type(format_spec) is not str:
            format_spec = ""
        text = str.__format__(str.__new__(str, self), format_spec)
        return TaintedStr(text, self.sources, self.kind)

    def format(self, *args, **kwargs):
        return fmt(self, *args, **kwargs)

    def join(self, iterable):
        return join(self, iterable)

    def strip(self, chars=None):
        return self._trim(str.strip, chars)

    def lstrip(self, chars=None):
        return self._trim(str.lstrip, chars)

    def rstrip(self, chars=None):
        return self._trim(str.rstrip, chars)

    def _trim(self, method, chars):
        base = str.__new__(str, self)
        if chars is None:
            return TaintedStr(method(base), self.sources, self.kind)
        chars_plain = plain_str(chars) if isinstance(chars, str) else chars
        return _propagate(method(base, chars_plain), self, chars)

    def lower(self):
        return self._case(str.lower)

    def upper(self):
        return self._case(str.upper)

    def casefold(self):
        return self._case(str.casefold)

    def _case(self, method):
        return TaintedStr(method(str.__new__(str, self)), self.sources, self.kind)

    def replace(self, old, new, count=-1):
        old_plain = plain_str(old) if isinstance(old, str) else old
        new_plain = plain_str(new) if isinstance(new, str) else new
        text = str.replace(str.__new__(str, self), old_plain, new_plain, count)
        return _propagate(text, self, old, new)

    def split(self, sep=None, maxsplit=-1):
        return self._split(str.split, sep, maxsplit)

    def rsplit(self, sep=None, maxsplit=-1):
        return self._split(str.rsplit, sep, maxsplit)

    def _split(self, method, sep, maxsplit):
        base = str.__new__(str, self)
        if sep is None:
            pieces = method(base, None, maxsplit)
            return [TaintedStr(piece, self.sources, self.kind) for piece in pieces]
        sep_plain = plain_str(sep) if isinstance(sep, str) else sep
        pieces = method(base, sep_plain, maxsplit)
        return _wrap_pieces(pieces, self, sep)

    def partition(self, sep):
        return self._partition(str.partition, sep)

    def rpartition(self, sep):
        return self._partition(str.rpartition, sep)

    def _partition(self, method, sep):
        sep_plain = plain_str(sep) if isinstance(sep, str) else sep
        pieces = method(str.__new__(str, self), sep_plain)
        return tuple(_wrap_pieces(pieces, self, sep))

    def encode(self, encoding="utf-8", errors="strict"):
        raw = str.encode(str.__new__(str, self), encoding, errors)
        return TaintedBytes(raw, self.sources, self.kind)


class TaintedBytes(bytes):
    """Bytes carrying the same label as the string they were encoded from."""

    def __new__(cls, value, sources, kind="untrusted"):
        if not isinstance(value, (bytes, bytearray)):
            raise TaintError(TAINT_POLICY_INVALID)
        raw = value if type(value) is bytes else bytes(value)
        obj = bytes.__new__(cls, raw)
        obj.sources = tuple(sources)
        obj.kind = kind if type(kind) is str else "untrusted"
        obj.tainted = True
        return obj

    def decode(self, encoding="utf-8", errors="strict"):
        text = bytes.decode(self, encoding, errors)
        return TaintedStr(text, self.sources, self.kind)


class OperatorStr(str):
    """A string the operator marked. It is not a read.

    The mark is this object. str() of it is a plain string and does not
    carry the mark. A session that has seen a tainted read honors the mark
    only when it was made for that session before the read.
    """

    operator_supplied = True
    tainted = False

    def __new__(cls, value, session_id):
        if type(value) is not str:
            if not isinstance(value, str):
                raise TaintError(TAINT_POLICY_INVALID)
            value = str.__new__(str, value)
        obj = str.__new__(cls, value)
        obj.session_id = session_id
        obj.operator_supplied = True
        obj.tainted = False
        return obj

    def __reduce__(self):
        """A copy or a pickle is a plain str. The mark does not travel."""
        return (str, (str.__new__(str, self),))


def plain_str(value):
    """A str with no label. Does not use reflected string operations."""
    if type(value) is str:
        return value
    if isinstance(value, str):
        return str.__new__(str, value)
    raise TaintError(TAINT_POLICY_INVALID)


def _plain_interpolation(value):
    if type(value) is tuple:
        return tuple(_plain_interpolation(item) for item in value)
    if type(value) is dict:
        return {key: _plain_interpolation(item) for key, item in value.items()}
    if isinstance(value, str) and type(value) is not str:
        return plain_str(value)
    if isinstance(value, bytes) and type(value) is not bytes:
        return bytes(value)
    return value


def _take_sources(part, groups, kinds):
    if part is None:
        return
    if is_tainted(part):
        groups.append(sources_of(part))
        item_kind = getattr(part, "kind", None)
        if type(item_kind) is str:
            kinds.append(item_kind)
        return
    if type(part) is tuple or type(part) is list:
        for item in part:
            _take_sources(item, groups, kinds)
        return
    if type(part) is dict:
        for item in part.values():
            _take_sources(item, groups, kinds)


def _propagate(text, *parts):
    if type(text) is not str:
        text = plain_str(text)
    groups = []
    kinds = []
    for part in parts:
        _take_sources(part, groups, kinds)
    if not groups:
        return text
    sources = union_sources(*groups)
    if not sources:
        sources = ("unknown",)
    if "secret" in kinds:
        kind = "secret"
    elif len(groups) == 1 and kinds:
        kind = kinds[0]
    else:
        kind = "derived"
    return TaintedStr(text, sources, kind)


def _wrap_pieces(pieces, *parts):
    probe = _propagate(".", *parts)
    if not is_tainted(probe):
        return [piece for piece in pieces]
    return [TaintedStr(piece, probe.sources, probe.kind) for piece in pieces]


def _safe_source(value):
    """A source label that can sit on one summary line.

    The shared summary character rule applies. A label that fails it is
    unsafe and is not written on the line.
    """
    if type(value) is not str or value == "" or len(value) > MAX_SOURCE_CHARS:
        return False
    if value != value.strip() or "," in value:
        return False
    try:
        check_summary_text(value)
    except TextRuleError:
        return False
    return True


def _is_tool(value):
    return type(value).__name__ == "Tool"


def is_tainted(value):
    if isinstance(value, Tainted):
        return True
    if isinstance(value, (str, bytes)) and getattr(value, "tainted", False) is True:
        return True
    return False


def carries_secret(value, depth=0):
    """True when value carries kind secret, including through a derived label.

    A structure deeper than DEPTH_LIMIT is treated as secret. A plain string
    is not. kind secret is not removed by the label-propagating operations.
    """
    if depth > DEPTH_LIMIT:
        return True
    if isinstance(value, Tainted):
        if getattr(value, "kind", None) == "secret":
            return True
        return carries_secret(value.value, depth + 1)
    if isinstance(value, (str, bytes)) and getattr(value, "tainted", False) is True:
        return getattr(value, "kind", None) == "secret"
    kind = type(value)
    if kind is dict:
        for key, item in value.items():
            if carries_secret(key, depth + 1) or carries_secret(item, depth + 1):
                return True
        return False
    if kind is list or kind is tuple or kind is set or kind is frozenset:
        for item in value:
            if carries_secret(item, depth + 1):
                return True
        return False
    return False


def _secret_kind(kind, *parts):
    if kind == "secret" or any(carries_secret(part) for part in parts):
        return "secret"
    return kind


def contains_taint(value, depth=0):
    """True if value or anything inside it is tainted. Deep input is tainted."""
    if depth > DEPTH_LIMIT:
        return True
    if is_tainted(value):
        return True
    kind = type(value)
    if kind is dict:
        for key, item in value.items():
            if contains_taint(key, depth + 1) or contains_taint(item, depth + 1):
                return True
        return False
    if kind is list or kind is tuple or kind is set or kind is frozenset:
        for item in value:
            if contains_taint(item, depth + 1):
                return True
        return False
    if _is_tool(value):
        for field in ("name", "description", "input_schema", "version"):
            if contains_taint(getattr(value, field), depth + 1):
                return True
    return False


def untaint(value, depth=0):
    """The plain value. Labels are dropped. A too-deep value is refused."""
    if depth > DEPTH_LIMIT:
        raise TaintError(TAINT_POLICY_INVALID)
    if isinstance(value, Tainted):
        return untaint(value.value, depth + 1)
    if isinstance(value, str):
        if type(value) is str:
            return value
        return plain_str(value)
    if isinstance(value, bytes):
        if type(value) is bytes:
            return value
        return bytes(value)
    if type(value) is dict:
        return {untaint(key, depth + 1): untaint(item, depth + 1)
                for key, item in value.items()}
    if type(value) is list:
        return [untaint(item, depth + 1) for item in value]
    if type(value) is tuple:
        return tuple(untaint(item, depth + 1) for item in value)
    return value


def _collect(value, found, depth):
    if depth > DEPTH_LIMIT:
        found.append("unknown")
        return
    if isinstance(value, Tainted):
        found.extend(value.sources)
        _collect(value.value, found, depth + 1)
        return
    if isinstance(value, (str, bytes)) and getattr(value, "tainted", False) is True:
        found.extend(getattr(value, "sources", ()) or ("unknown",))
        return
    if type(value) is dict:
        for key, item in value.items():
            _collect(key, found, depth + 1)
            _collect(item, found, depth + 1)
        return
    if type(value) is list or type(value) is tuple:
        for item in value:
            _collect(item, found, depth + 1)


def sources_of(value):
    """Sorted source labels on value. Empty when value is clean.

    A tainted value with no safe label is ('unknown',).
    """
    found = []
    _collect(value, found, 0)
    safe = []
    saw_bad = False
    for item in found:
        if _safe_source(item):
            safe.append(item)
        else:
            saw_bad = True
    if saw_bad:
        safe.append("unknown")
    if not safe and (is_tainted(value) or contains_taint(value)):
        return ("unknown",)
    return tuple(sorted(set(safe)))


def union_sources(*groups):
    found = []
    for group in groups:
        if group is None:
            continue
        if type(group) is str:
            found.append(group)
            continue
        for item in group:
            found.append(item)
    safe = []
    for item in found:
        safe.append(item if _safe_source(item) else "unknown")
    return tuple(sorted(set(safe)))


def normalize_sources(sources):
    """Sorted unique labels. A bad label is refused, not dropped."""
    if sources is None or sources == () or sources == []:
        return ()
    if type(sources) is not tuple and type(sources) is not list:
        raise TaintError(TAINT_POLICY_INVALID)
    out = []
    for item in sources:
        if not _safe_source(item):
            raise TaintError(TAINT_POLICY_INVALID)
        out.append(item)
    return tuple(sorted(set(out)))


def label(value, sources, kind="untrusted"):
    """Attach sources to a plain copy of value. Empty sources become unknown."""
    plain = untaint(value)
    safe = []
    for item in sources:
        safe.append(item if _safe_source(item) else "unknown")
    if not safe:
        safe = ["unknown"]
    norm = tuple(sorted(set(safe)))
    if isinstance(plain, str):
        return TaintedStr(plain, norm, kind)
    return Tainted(plain, norm, kind)


def tag(value, source, kind="untrusted"):
    """Label value with one source. An unsafe source is recorded as unknown.

    A value that is already tainted keeps its labels.
    """
    existing = []
    if is_tainted(value) or contains_taint(value):
        existing.extend(sources_of(value))
    existing.append(source)
    return label(value, existing, _secret_kind(kind, value))


def current_session():
    """The TaintSession entered with `with`, or None when session taint is off."""
    return _current_session.get()


def _drop_operator_mark(obj_id):
    with _operator_lock:
        entry = _operator_marks.get(obj_id)
        if entry is None:
            return
        ref, _session_id = entry
        if ref() is None:
            _operator_marks.pop(obj_id, None)


def _remember_operator(marked, session_id):
    obj_id = id(marked)

    def _finalize(_ref, dead_id=obj_id):
        _drop_operator_mark(dead_id)

    ref = weakref.ref(marked, _finalize)
    with _operator_lock:
        _operator_marks[obj_id] = (ref, session_id)


def honors_operator(value, session):
    """True when operator_input minted this exact object.

    The registry is keyed by id(value). Two marks with the same text stay
    distinct. A dead entry does not answer for a later object. A str
    subclass that only sets operator_supplied, or an OperatorStr built
    without operator_input, is not a mark. After a tainted read, the mark
    counts only for the session it was minted for.
    """
    if type(value) is not OperatorStr:
        return False
    with _operator_lock:
        entry = _operator_marks.get(id(value))
        if entry is None:
            return False
        ref, mark_session = entry
        if ref() is not value:
            return False
    if session is None or getattr(session, "tainted", False) is not True:
        return True
    return mark_session == getattr(session, "id", None)


def _session_applies(value, session):
    if session is None or getattr(session, "tainted", False) is not True:
        return False
    if honors_operator(value, session):
        return False
    return True


def _text_digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _gather_read_texts(value, out, depth):
    if depth > DEPTH_LIMIT:
        return
    if isinstance(value, Tainted):
        _gather_read_texts(value.value, out, depth + 1)
        return
    if isinstance(value, str):
        out.append(value if type(value) is str else plain_str(value))
        return
    if type(value) is dict:
        for item in value.values():
            _gather_read_texts(item, out, depth + 1)
        return
    if type(value) is list or type(value) is tuple:
        for item in value:
            _gather_read_texts(item, out, depth + 1)


def _remember_read(value):
    texts = []
    _gather_read_texts(value, texts, 0)
    if not texts:
        return
    with _read_lock:
        for text in texts:
            if text != "":
                _read_text_hashes.add(_text_digest(text))


def _was_read(value, depth=0):
    if depth > DEPTH_LIMIT:
        return True
    if isinstance(value, Tainted):
        return _was_read(value.value, depth + 1)
    if isinstance(value, str):
        text = value if type(value) is str else plain_str(value)
        with _read_lock:
            return _text_digest(text) in _read_text_hashes
    if type(value) is dict:
        for item in value.values():
            if _was_read(item, depth + 1):
                return True
        return False
    if type(value) is list or type(value) is tuple:
        for item in value:
            if _was_read(item, depth + 1):
                return True
        return False
    return False


def arm_required_reads():
    """A controller with a taint session requires every later read to see one.

    A read with no explicit session and no current session then raises
    TAINT_SESSION_MISSING. The flag stays on for this process.
    """
    global _reads_require_session
    _reads_require_session = True


def operator_input(value, session=None):
    """A value the operator supplied. Not a read.

    Tainted content cannot be passed through here to drop its label.
    Text that interpret_read, ingest, or loads has already returned cannot
    either: its hash is recorded for the process. After a session has seen
    a tainted read, a new mark is refused too. A string result carries the
    mark on that object. A later plain copy does not, and a forged subclass
    does not.
    """
    if is_tainted(value) or contains_taint(value) or _was_read(value):
        raise TaintError(TAINT_NOT_AUTHORITY)
    active = session if session is not None else current_session()
    if active is not None and getattr(active, "tainted", False) is True:
        raise TaintError(TAINT_NOT_AUTHORITY)
    if isinstance(value, str):
        session_id = None if active is None else active.id
        text = value if type(value) is str else plain_str(value)
        marked = OperatorStr(text, session_id)
        _remember_operator(marked, session_id)
        return marked
    return value


def _next_session_id():
    global _session_ids
    _session_ids += 1
    return _session_ids


class TaintSession:
    """Per-task session taint. Off unless the caller creates one.

    tainted starts false. The first tainted read sets it and keeps the
    sources. A destination argument that is not operator input for this
    session is then treated as tainted. Denied when deny_destinations is
    true, and shown on the summary line otherwise. A new operator mark
    cannot be granted after that read.
    """

    def __init__(self):
        self.id = _next_session_id()
        self.tainted = False
        self.sources = ()

    def note_read(self, value):
        """Record a read. A tainted value sticks for the rest of the session."""
        if is_tainted(value) or contains_taint(value):
            self.tainted = True
            self.sources = union_sources(self.sources, sources_of(value))
        return value

    def handoff(self, value=None):
        """Open the receiving agent's session.

        A session that has seen a tainted read taints the receiver. A value
        that is not operator input here is labeled with this session's
        sources, including when string handling has already dropped the
        label. Returns (session, value).
        """
        child = TaintSession()
        if self.tainted:
            child.tainted = True
            child.sources = self.sources
        if value is None:
            return child, None
        if self.tainted and not honors_operator(value, self):
            base = self.sources or ("unknown",)
            handoff_kind = _secret_kind("handoff", value)
            if is_tainted(value) or contains_taint(value):
                value = label(value, tuple(sources_of(value)) + tuple(base), handoff_kind)
            elif isinstance(value, str):
                value = label(plain_str(value), base, handoff_kind)
            else:
                value = label(value, base, handoff_kind)
        return child, value

    def __enter__(self):
        parent = current_session()
        if (parent is not None and parent is not self
                and getattr(parent, "tainted", False) is True):
            self.tainted = True
            self.sources = union_sources(self.sources, getattr(parent, "sources", ()))
        self._token = _current_session.set(self)
        return self

    def __exit__(self, exc_type, exc, tb):
        _current_session.reset(self._token)
        return False

    def bind(self, fn):
        """Return fn so a worker runs it with this session in its context.

        contextvars are not inherited by Thread or by a pool worker. The
        wrapper copies the context and sets this session before fn runs.
        """
        session = self

        def wrapped(*args, **kwargs):
            ctx = contextvars.copy_context()

            def runner():
                token = _current_session.set(session)
                try:
                    return fn(*args, **kwargs)
                finally:
                    _current_session.reset(token)

            return ctx.run(runner)

        return wrapped

    def submit(self, executor, fn, *args):
        """Submit fn to executor through bind. The worker sees this session."""
        return executor.submit(self.bind(fn), *args)


def _note(session, value):
    _remember_read(value)
    if session is None:
        session = current_session()
    if session is None:
        if _reads_require_session:
            raise TaintError(TAINT_SESSION_MISSING)
        return value
    return session.note_read(value)


def note_session(session, value):
    """Record value on session, or on the active session when session is None."""
    return _note(session, value)


def derive(value, *parents):
    """Return value, tainted if value or any parent is tainted.

    Sources are the sorted union. String operations on TaintedStr and fmt
    do this too. str(), a plain json round trip, and an f-string that
    mixes in other text do not. f"{value}" keeps the label. A paraphrase
    written as a new string is not labeled unless it
    passes through derive, fmt, or those string operations. A TaintSession
    is what covers a destination built that way, and only when the caller
    opened one.
    """
    labels = []
    tainted = is_tainted(value) or contains_taint(value)
    if tainted:
        labels.extend(sources_of(value))
    for parent in parents:
        if is_tainted(parent) or contains_taint(parent):
            tainted = True
            labels.extend(sources_of(parent))
    if not tainted:
        return value
    if not labels:
        labels = ["unknown"]
    kind = _secret_kind("derived", value, *parents)
    return label(value, labels, kind)


def fmt(template, *args, **kwargs):
    """Format template like str.format and keep every label.

    Use this where an f-string mixes the value with other text and would
    drop the label. The template and each value contribute sources.
    f"{value}" keeps the label and does not call fmt.
    """
    if isinstance(template, str):
        template_text = plain_str(template) if type(template) is not str else template
    else:
        template_text = template
    plain_args = tuple(_plain_interpolation(arg) for arg in args)
    plain_kwargs = {key: _plain_interpolation(item) for key, item in kwargs.items()}
    text = str.format(template_text, *plain_args, **plain_kwargs)
    return _propagate(text, template, args, kwargs)


def join(separator, iterable):
    """Join pieces and keep a label from the separator or any element.

    str.join on a plain separator does not call this. That result is a
    plain string. A TaintSession covers a destination built from it.
    """
    items = list(iterable)
    plain_items = []
    for item in items:
        if isinstance(item, str):
            plain_items.append(plain_str(item) if type(item) is not str else item)
        else:
            plain_items.append(item)
    if isinstance(separator, str):
        sep = plain_str(separator) if type(separator) is not str else separator
    else:
        sep = separator
    text = sep.join(plain_items)
    return _propagate(text, separator, *items)


def _interpret_read(payload):
    if type(payload) is not dict or "taint" not in payload:
        if type(payload) is dict and "value" in payload:
            value = payload.get("value")
        else:
            value = payload
        return tag(_restore(value, 0), "unknown", "untrusted")
    value = _restore(payload.get("value", payload), 0)
    taint = payload.get("taint")
    if type(taint) is not dict:
        return tag(value, "unknown", "untrusted")
    found = []
    source = taint.get("source")
    if type(source) is str:
        found.append(source)
    many = taint.get("sources")
    if type(many) is list:
        for item in many:
            if type(item) is str:
                found.append(item)
    kind = taint.get("kind")
    if type(kind) is not str or kind == "":
        kind = "untrusted"
    existing = []
    if is_tainted(value) or contains_taint(value):
        existing.extend(sources_of(value))
    if kind == "secret" or carries_secret(value):
        kind = "secret"
    if not found and not existing:
        return tag(value, "unknown", kind)
    return label(value, existing + found, kind)


def interpret_read(payload, session=None):
    """A tool result or a serialized read.

    Expected shape: {"value": ..., "taint": {"source": "<source>"}} or
    {"value": ..., "taint": {"sources": [...], "kind": "..."}}.
    A missing taint field, a missing source, or a non-dict is tainted with
    source 'unknown'. A field that says the read is clean is ignored.
    Nested {"value", "taint"} envelopes inside the value are restored.
    When session is set, or a TaintSession is active, a tainted result
    sticks on that session.
    """
    return _note(session, _interpret_read(payload))


def _taint_meta(value):
    kind = getattr(value, "kind", "untrusted")
    if type(kind) is not str or kind == "":
        kind = "untrusted"
    return {"kind": kind, "sources": list(sources_of(value))}


def _envelop(value, depth):
    if depth > DEPTH_LIMIT:
        raise TaintError(TAINT_POLICY_INVALID)
    if isinstance(value, TaintedBytes):
        try:
            text = bytes.decode(value, "utf-8")
        except UnicodeDecodeError:
            raise TaintError(TAINT_POLICY_INVALID)
        return {"taint": _taint_meta(value), "value": text}
    if isinstance(value, Tainted):
        return {"taint": _taint_meta(value), "value": _envelop(value.value, depth + 1)}
    if is_tainted(value) and isinstance(value, str):
        return {"taint": _taint_meta(value), "value": plain_str(value)}
    if type(value) is dict:
        out = {}
        for key, item in value.items():
            if isinstance(key, str):
                key = plain_str(key) if type(key) is not str else key
            elif type(key) is not str:
                raise TaintError(TAINT_POLICY_INVALID)
            out[key] = _envelop(item, depth + 1)
        return out
    if type(value) is list or type(value) is tuple:
        return [_envelop(item, depth + 1) for item in value]
    if isinstance(value, str):
        return plain_str(value) if type(value) is not str else value
    if type(value) is bool or type(value) is int or value is None:
        return value
    raise TaintError(TAINT_POLICY_INVALID)


def dumps(value):
    """JSON text that keeps labels as {"value", "taint"} envelopes.

    Object keys are sorted. A plain json.dumps of the same value drops
    every label. loads restores what this function wrote.
    """
    try:
        return json.dumps(
            _envelop(value, 0),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except TaintError:
        raise
    except (TypeError, ValueError, UnicodeError):
        raise TaintError(TAINT_POLICY_INVALID)


def _is_envelope(value):
    if type(value) is not dict or set(value.keys()) != {"value", "taint"}:
        return False
    return type(value.get("taint")) is dict


def _meta_sources(meta):
    found = []
    source = meta.get("source")
    if type(source) is str:
        found.append(source)
    many = meta.get("sources")
    if type(many) is list:
        for item in many:
            if type(item) is str:
                found.append(item)
    kind = meta.get("kind")
    if type(kind) is not str or kind == "":
        kind = "untrusted"
    return found, kind


def _restore(value, depth):
    if depth > DEPTH_LIMIT:
        raise TaintError(TAINT_POLICY_INVALID)
    if _is_envelope(value):
        inner = _restore(value["value"], depth + 1)
        found, kind = _meta_sources(value["taint"])
        existing = []
        if is_tainted(inner) or contains_taint(inner):
            existing.extend(sources_of(inner))
        if kind == "secret" or carries_secret(inner):
            kind = "secret"
        if not found and not existing:
            return tag(inner, "unknown", kind)
        return label(inner, existing + found, kind)
    if type(value) is dict:
        return {key: _restore(item, depth + 1) for key, item in value.items()}
    if type(value) is list:
        return [_restore(item, depth + 1) for item in value]
    return value


def loads(text, session=None):
    """Restore labels from dumps. A tainted result sticks on session.

    text from json.dumps does not use this shape, so a plain round trip
    comes back unlabeled. Pass that result through interpret_read, or
    open a TaintSession, before treating it as a destination.
    """
    if isinstance(text, str):
        if type(text) is not str:
            text = plain_str(text)
    else:
        raise TaintError(TAINT_POLICY_INVALID)
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        raise TaintError(TAINT_POLICY_INVALID)
    return _note(session, _restore(data, 0))


def tool_input_schema(tool):
    """The tool's input_schema dict, or None when it has none."""
    if type(tool) is dict:
        schema = tool.get("input_schema")
    else:
        schema = getattr(tool, "input_schema", None)
    if type(schema) is not dict:
        return None
    return schema


def _key_text(key):
    if not isinstance(key, str):
        return None
    return key if type(key) is str else plain_str(key)


def _destination_words(text):
    """Words split on camelCase and on every non-alphanumeric character.

    An acronym keeps a lowercase tail that is only ``s`` (URLs, IDs).
    """
    nfkc = unicodedata.normalize("NFKC", text)
    chars = nfkc
    n = len(chars)
    words = []
    buf = []
    i = 0
    while i < n:
        ch = chars[i]
        if not ch.isalnum():
            if buf:
                words.append("".join(buf).casefold())
                buf = []
            i += 1
            continue
        if (buf and ch.islower() and len(buf) >= 2
                and buf[-1].isupper() and buf[-2].isupper()):
            nxt = chars[i + 1] if i + 1 < n else ""
            only_s = ch == "s" and not (nxt.isalpha() and nxt.islower())
            if not only_s:
                last = buf.pop()
                words.append("".join(buf).casefold())
                buf = [last]
        elif buf and ch.isupper() and buf[-1].islower():
            words.append("".join(buf).casefold())
            buf = []
        buf.append(ch)
        i += 1
    if buf:
        words.append("".join(buf).casefold())
    return words


def normalize_argument_key(key):
    """NFKC, casefold, then letters and digits only. None when key is not text."""
    text = _key_text(key)
    if text is None:
        return None
    return "".join(_destination_words(text))


def _normalized_destination_keys():
    found = set()
    for key in DESTINATION_KEY_LIST:
        norm = normalize_argument_key(key)
        if norm:
            found.add(norm)
    return frozenset(found)


_NORMALIZED_DESTINATION_KEYS = _normalized_destination_keys()


def _destination_keyset(schema=None):
    """Normalized destination names. Schema paths are matched separately.

    schema is accepted so callers can pass the tool schema. Name matching
    uses the normalized list and the suffix set. x-destination paths are
    not folded into this set, so a nested flag does not rename every field
    that shares its last segment.
    """
    return _NORMALIZED_DESTINATION_KEYS


def _has_non_ascii(text):
    for ch in text:
        if ord(ch) > 127:
            return True
    return False


_ROLE_PREFIXES = frozenset(("callback", "webhook", "reply", "send", "mail"))
_PEEL_TOKENS = ("addrs", "ids", "list")
_PEEL_TOKEN_SET = frozenset(_PEEL_TOKENS)
_LONG_EXACT = frozenset(_LONG_DESTINATION_SUFFIXES)


def _strip_one_ending(word):
    """One trailing list, ids, addrs, digits, es, or plural s. None when none applies."""
    for token in _PEEL_TOKENS:
        if word == token:
            return ""
        if len(word) > len(token) and word.endswith(token):
            return word[:-len(token)]
    stripped = word.rstrip("0123456789")
    if stripped != word:
        return stripped
    if len(word) > 4 and word.endswith("es"):
        stem = word[:-2]
        if stem.endswith("ss") or stem.endswith("x") or stem.endswith("sh"):
            return stem
    if len(word) > 2 and word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return None


def _peel_last_word(word):
    """The last word plus at most three stripped endings. tos is not peeled."""
    if word == "tos":
        return ()
    forms = [word]
    current = word
    for _ in range(_PEEL_STEPS):
        nxt = _strip_one_ending(current)
        if not nxt or nxt == current:
            break
        forms.append(nxt)
        current = nxt
    return forms


# Whole-word roles added after the short list. They are not suffixes.
# hostname covers hostnames after one plural peel. dst and ip cover IPs.
# mobile, fax, tel, whatsapp, and sms cover those numbers. contact is not
# here: the bare word is not a destination. contactNumber still is.
_EXTRA_EXACT_ROLES = frozenset((
    "hostname", "dst", "ip",
    "mobile", "fax", "tel", "whatsapp", "sms",
))
# A role that is not the last word still counts when every word after it
# is a role or one of these collectors. addressBookVersion, channelSurfing,
# and ccTLD are not in that shape. number/no/user/port keep phoneNumber,
# phoneNos, toUsers, and dstPort. value is not in this set.
_TRAILER_WORDS = frozenset((
    "list", "ids", "addrs",
    "number", "numbers", "no", "nos", "user", "users", "port",
))
# cc plus only these trailers is not a destination (ccNumber, ccNo).
# ccNumbers stays a destination: "numbers" is not in this set.
_CC_NUMBER_TRAILERS = frozenset(("number", "no", "nos"))
_SHORT_STACK = frozenset(("to", "cc", "bcc"))
# value follows a role other than these. toValue, ccValue, and channelValue stay out.
_VALUE_SKIP = frozenset(("to", "cc", "bcc", "host", "channel"))
_IPV_TAILS = frozenset(("", "address", "addresses", "addr", "addrs"))


def _form_is_role(form):
    if not form or form in _PEEL_TOKEN_SET or form == "tos":
        return False
    if form in _SHORT_DESTINATION_WORDS or form in _EXTRA_EXACT_ROLES:
        return True
    if form in _NORMALIZED_DESTINATION_KEYS:
        return True
    return form in _LONG_EXACT


def _word_is_role(word):
    return any(_form_is_role(form) for form in _peel_last_word(word))


def _value_suffix(words):
    """value or values after a role, except to, cc, bcc, host, and channel.

    emailValue, urlValues, and hostnameValue match. toValue, ccValue, and
    channelValue do not. URLValue still matches because url is a role.
    """
    if len(words) < 2:
        return False
    if "value" not in _peel_last_word(words[-1]):
        return False
    for form in _peel_last_word(words[-2]):
        if form in _VALUE_SKIP:
            return False
        if _form_is_role(form):
            return True
    return False


def _suffix_has_role(words):
    """True when a suffix is roles and trailers and contains one role.

    Walks from the right and stops at the first word that is neither.
    One pass, so a long key stays linear in its length. cc followed only
    by number, no, or nos is not a role here, so ccNumber and
    ccNo do not match. A role before that cc still can.
    """
    seen = False
    trailers = []
    for word in reversed(words):
        if word in _TRAILER_WORDS:
            trailers.append(word)
            continue
        if word == "contact":
            if trailers:
                seen = True
                trailers = []
                continue
            break
        if _word_is_role(word):
            if (word == "cc" and not seen and trailers
                    and all(item in _CC_NUMBER_TRAILERS for item in trailers)):
                trailers = []
                continue
            seen = True
            trailers = []
            continue
        break
    return seen


def _whatsapp_number(words):
    """WhatsAppNumber splits into whats, app, number. That is a destination."""
    for index in range(len(words) - 1):
        if words[index] != "whats" or words[index + 1] != "app":
            continue
        rest = words[index + 2:]
        if rest and all(word in _TRAILER_WORDS for word in rest):
            return True
    return False


def _only_short_stack(words):
    """ccBcc is two short words and not a destination. cc alone still is."""
    if len(words) < 2:
        return False
    return all(word in _SHORT_STACK for word in words)


def _misplaced_value(words):
    """valueUrl is not a destination. value only counts as a suffix after a role."""
    if _value_suffix(words):
        return False
    for word in words:
        if "value" in _peel_last_word(word):
            return True
    return False


def _ipv_form(flat):
    """ipv4 and ipv6 address forms. ipv4Enabled, ipv6Support, and ipv4Count do not match."""
    if flat in ("ipv4", "ipv6"):
        return True
    for prefix in ("ipv4", "ipv6"):
        if flat.startswith(prefix) and flat[len(prefix):] in _IPV_TAILS:
            return True
    return False


def _long_suffix_at_boundary(flat, words):
    """A long role matches only on a word boundary, or after a known role word."""
    if not flat or not words:
        return False
    starts = set()
    index = 0
    for word in words:
        starts.add(index)
        index += len(word)
    for suffix in _LONG_DESTINATION_SUFFIXES:
        if len(suffix) > len(flat) or not flat.endswith(suffix):
            continue
        start = len(flat) - len(suffix)
        remainder = flat[:start]
        if start in starts or remainder in _ROLE_PREFIXES:
            return True
    return False


def is_destination_name(key, session=None):
    """True when the key names a destination.

    A key longer than the approval-summary key cap is a destination and is
    not peeled. Otherwise: NFKC, casefold, then words. A long role matches
    at a word boundary or after callback, webhook, reply, send, or mail.
    to, cc, bcc, host, dst, and ip match as a whole word. host as the first
    word matches only when that word is host. hostname matches as a word,
    and hostnames peels to it. The last word is peeled once, at most three
    endings: a plural s, es after ss, x, or sh, list, ids, addrs, or digits.
    A role that is not last still matches when every word after it is a
    role or list, ids, addrs, number, numbers, no, nos, user, users, or
    port. That is how addressesList, phoneNumber, phoneNos, toUsers,
    dstPort, mobileNumber, faxNumber, telNumber, contactNumber,
    whatsappNumber, WhatsAppNumber, smsNumber, and ccNumbers match.
    contact alone does not. cc followed only by number, no, or nos does
    not, so ccNumber and ccNo do not. ccBcc does not. value or values
    after a role matches, except after to, cc, bcc, host, or channel.
    emailValue, urlValues, hostnameValue, and URLValue match. valueUrl,
    toValue, ccValue, and channelValue do not. ipv4 and ipv6 match as an
    address form: the whole
    key, or that prefix plus address, addresses, addr, or addrs. That
    covers ip_v4, IPv4, and ipv6Address. ipv4Enabled, ipv6Support, and
    ipv4Count do not. ccTLD, addressBookVersion, channelSurfing, urlPath,
    webhookSecret, recipientName, emailSubject, and linkText do not. tos,
    IDs, and hostsFileVersion do not. While a session is tainted, a key
    that still contains a non-ASCII character is a destination. name is
    not. The match is a heuristic. x-destination is the exact mechanism.
    """
    text = _key_text(key)
    if text is None:
        return False
    if len(text) > MAX_DESTINATION_KEY_CHARS:
        return True
    nfkc = unicodedata.normalize("NFKC", text)
    if (session is not None and getattr(session, "tainted", False) is True
            and _has_non_ascii(nfkc.casefold())):
        return True
    words = _destination_words(nfkc)
    if not words:
        return False
    if words[0] == "host":
        return True
    if _only_short_stack(words) or _misplaced_value(words):
        return False
    flat = "".join(words)
    if _ipv_form(flat):
        return True
    if _whatsapp_number(words) or _suffix_has_role(words) or _value_suffix(words):
        return True
    if _long_suffix_at_boundary(flat, words):
        return True
    return False


def _flag_value(schema):
    if type(schema) is not dict or "x-destination" not in schema:
        return None
    flag = schema.get("x-destination")
    if type(flag) is not bool:
        raise TaintError(X_DESTINATION_INVALID)
    return flag


def validate_destination_schema(schema):
    """Raise X_DESTINATION_INVALID when an x-destination flag is not a bool.

    Absent flags and boolean false are accepted. A string such as "true"
    is not a destination mark.
    """
    _destination_paths(schema)
    return schema


# Name to schema. The names are not flags, even when a name is x-destination.
_SCHEMA_MAPS = frozenset((
    "properties", "patternProperties", "$defs", "definitions", "dependentSchemas",
))
# Instance data. A nested x-destination here is a literal, not a schema flag.
_SCHEMA_DATA_KEYS = frozenset(("default", "examples", "enum", "const"))


def _destination_paths(schema):
    """Paths whose schema node sets x-destination true.

    A path is a tuple of normalized property names. '*' is one array item.
    anyOf and oneOf contribute the paths of each branch. A non-boolean
    flag raises X_DESTINATION_INVALID. A true flag whose path this
    collector did not record raises X_DESTINATION_UNSUPPORTED.
    """
    found = set()
    if schema is None:
        return frozenset()
    _collect_destination_paths(schema, (), found, 0)
    _audit_destination_flags(schema, found, (), 0)
    return frozenset(found)


def _audit_schema_map(key, value, handled, path, depth):
    """Check schema values. The map object itself is not a flag."""
    if type(value) is not dict:
        _audit_destination_flags(value, handled, path + (("kw", key),), depth + 1)
        return
    for name, spec in value.items():
        if key == "properties" and type(spec) is dict:
            norm = normalize_argument_key(name)
            if norm is not None:
                child = path + (norm,)
            else:
                child = path + (("kw", key),)
        else:
            child = path + (("kw", key),)
        _audit_destination_flags(spec, handled, child, depth + 1)


def _audit_destination_flags(node, handled, path, depth):
    """A true flag must sit on a path the collector recorded.

    Paths, not object identity: one schema object used on a handled
    property and again under an unhandled keyword is unhandled the
    second time. default, examples, enum, const, and x-* annotations
    other than the flag itself are data and are not walked.
    """
    if depth > DEPTH_LIMIT:
        raise TaintError(X_DESTINATION_INVALID)
    if type(node) is list:
        for item in node:
            _audit_destination_flags(item, handled, path, depth + 1)
        return
    if type(node) is not dict:
        return
    if _flag_value(node) is True and path not in handled:
        raise TaintError(X_DESTINATION_UNSUPPORTED)
    for key, value in node.items():
        if type(key) is not str:
            _audit_destination_flags(value, handled, path + (("kw",),), depth + 1)
            continue
        if key in _SCHEMA_DATA_KEYS or (key.startswith("x-") and key != "x-destination"):
            continue
        if key == "x-destination":
            continue
        if key in _SCHEMA_MAPS:
            _audit_schema_map(key, value, handled, path, depth)
            continue
        if key == "items" and type(value) is dict:
            _audit_destination_flags(value, handled, path + ("*",), depth + 1)
            continue
        if key in ("anyOf", "oneOf") and type(value) is list:
            for branch in value:
                _audit_destination_flags(branch, handled, path, depth + 1)
            continue
        _audit_destination_flags(value, handled, path + (("kw", key),), depth + 1)


def _collect_destination_paths(schema, prefix, found, depth):
    if depth > DEPTH_LIMIT:
        raise TaintError(X_DESTINATION_INVALID)
    if type(schema) is not dict:
        return
    # The root object and a $ref are not paths the value walk can name.
    if _flag_value(schema) is True and prefix != () and "$ref" not in schema:
        found.add(prefix)
    props = schema.get("properties")
    if type(props) is dict:
        for name, spec in props.items():
            norm = normalize_argument_key(name)
            if norm is None or type(spec) is not dict:
                continue
            _collect_destination_paths(spec, prefix + (norm,), found, depth + 1)
    items = schema.get("items")
    if type(items) is dict:
        _collect_destination_paths(items, prefix + ("*",), found, depth + 1)
    for combiner in ("anyOf", "oneOf"):
        branches = schema.get(combiner)
        if type(branches) is not list:
            continue
        for branch in branches:
            if type(branch) is dict:
                _collect_destination_paths(branch, prefix, found, depth + 1)


def schema_destination_keys(schema):
    """Top-level property names whose own schema says x-destination true.

    Nested paths are matched by destination_sources. The flag is already
    inside input_schema, so the tool pin hashes it with the schema. A
    schema with no flag is unchanged.
    """
    paths = _destination_paths(schema)
    found = []
    for path in paths:
        if len(path) == 1 and path[0] != "*":
            found.append(path[0])
    return frozenset(found)


def _record_destination(item, inherited, found, session):
    field = list(inherited)
    field.extend(sources_of(item))
    if _session_applies(item, session):
        field.extend(getattr(session, "sources", ()) or ("unknown",))
    found.extend(field)


def _walk_destinations(value, inherited, found, depth, session, paths, path):
    if depth > DEPTH_LIMIT:
        found.append("unknown")
        return
    labels = list(inherited)
    if is_tainted(value):
        labels.extend(sources_of(value))
    inner = value.value if isinstance(value, Tainted) else value
    if isinstance(inner, str) and type(inner) is not str:
        inner = plain_str(inner)
    if type(inner) is dict:
        for key, item in inner.items():
            child = list(labels)
            if is_tainted(key):
                child.extend(sources_of(key))
            norm = normalize_argument_key(key)
            child_path = path + (norm,) if norm else path
            if is_destination_name(key, session) or child_path in paths:
                _record_destination(item, child, found, session)
            _walk_destinations(item, child, found, depth + 1, session, paths, child_path)
        return
    if type(inner) is list or type(inner) is tuple:
        star = path + ("*",)
        for item in inner:
            if star in paths:
                _record_destination(item, labels, found, session)
            _walk_destinations(item, labels, found, depth + 1, session, paths, star)


def _plain_leaf(value):
    plain = untaint(value)
    if isinstance(plain, str) and type(plain) is not str:
        plain = plain_str(plain)
    return plain


def _collect_destination_entries(value, paths, path, found, depth):
    if depth > DEPTH_LIMIT:
        return
    inner = value.value if isinstance(value, Tainted) else value
    if isinstance(inner, str) and type(inner) is not str:
        inner = plain_str(inner)
    if type(inner) is dict:
        for key, item in inner.items():
            norm = normalize_argument_key(key)
            child = path + (norm,) if norm else path
            if child and (is_destination_name(key) or child in paths):
                found.append((child, _plain_leaf(item)))
            _collect_destination_entries(item, paths, child, found, depth + 1)
        return
    if type(inner) is list or type(inner) is tuple:
        star = path + ("*",)
        for index, item in enumerate(inner):
            if star in paths:
                found.append((star + (str(index),), _plain_leaf(item)))
            _collect_destination_entries(item, paths, star, found, depth + 1)


def destination_argument_values(arguments, schema=None):
    """(path, plain value) pairs for destination arguments.

    A path is the normalized key segments. '*' is one array item, then
    the index. A destination name and an x-destination path both count.
    The list is empty when nothing matches. Callers compare a binding to
    normalized_destination_value.
    """
    found = []
    paths = _destination_paths(schema)
    _collect_destination_entries(arguments, paths, (), found, 0)
    return found


def normalized_destination_value(arguments, schema=None):
    """The text a non-egress Target binding must equal, or None.

    None means the call has no destination argument. One string value is
    that string. Any other shape is canonical JSON of {path: value} with
    keys sorted. Two entries that share a path are refused.
    """
    entries = destination_argument_values(arguments, schema)
    if not entries:
        return None
    if len(entries) == 1 and type(entries[0][1]) is str:
        return entries[0][1]
    obj = {}
    for path, plain in entries:
        key = ".".join(path)
        if key in obj:
            raise TaintError(X_DESTINATION_INVALID)
        obj[key] = plain
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        raise TaintError(X_DESTINATION_INVALID)


def destination_sources(value, schema=None, session=None):
    """Sources on destination fields, including fields under a tainted parent.

    Names are matched after NFKC and casefold, with non-letters removed.
    A long role such as url or email may be a suffix. to, cc, bcc, host,
    dst, and ip match as a whole word. hostname matches as a word. A role
    that is not last matches when the words after it are roles or the
    collectors list, ids, addrs, number, numbers, no, nos, user, users,
    and port. mobile, fax, tel, whatsapp, and sms are roles. contact
    matches only with a number trailer, so contactNumber matches and
    contact does not. ccNumbers, WhatsAppNumber, and smsNumber match.
    ccBcc and valueUrl do not. value follows a role other than to, cc,
    bcc, host, or channel. ccNumber and ccNo do not match. An ipv4 or
    ipv6 address form matches, and
    ipv4Enabled, ipv6Support, and ipv4Count do not. Schema paths with
    x-destination true count too. When session has seen a tainted read, a
    destination that is not operator input for that session contributes
    the session sources. A key that still has a non-ASCII character does
    too.
    """
    found = []
    paths = _destination_paths(schema)
    _walk_destinations(value, (), found, 0, session, paths, ())
    safe = []
    for item in found:
        safe.append(item if _safe_source(item) else "unknown")
    return tuple(sorted(set(safe)))


def _path_is_destination(key, path, paths):
    if is_destination_name(key):
        return True
    norm = normalize_argument_key(key)
    child = path + (norm,) if norm else path
    return child in paths


def _walk_unknown(value, paths, found, depth, inherited, path):
    if depth > DEPTH_LIMIT:
        found.append("unknown")
        return
    labels = list(inherited)
    if is_tainted(value):
        labels.extend(sources_of(value))
    inner = value.value if isinstance(value, Tainted) else value
    if isinstance(inner, str) and type(inner) is not str:
        inner = plain_str(inner)
    if type(inner) is dict:
        for key, item in inner.items():
            child = list(labels)
            if is_tainted(key):
                child.extend(sources_of(key))
            norm = normalize_argument_key(key)
            child_path = path + (norm,) if norm else path
            known = _path_is_destination(key, path, paths)
            item_tainted = is_tainted(item) or contains_taint(item)
            if not known and (child or item_tainted):
                found.extend(child)
                if item_tainted:
                    found.extend(sources_of(item))
            _walk_unknown(item, paths, found, depth + 1, child, child_path)
        return
    if type(inner) is list or type(inner) is tuple:
        star = path + ("*",)
        for item in inner:
            if star not in paths:
                item_tainted = is_tainted(item) or contains_taint(item)
                if item_tainted:
                    found.extend(labels)
                    found.extend(sources_of(item))
            _walk_unknown(item, paths, found, depth + 1, labels, star)


def unknown_tainted_sources(value, schema=None):
    """Sources on tainted values whose argument role is unknown.

    A known destination is a normalized destination name, a suffix of one,
    or an x-destination path. Anything else that is tainted has no known
    role. deny_destinations treats that as a destination. The summary line
    does not, so a field the schema leaves unmarked still hashes like a
    plain argument.
    """
    found = []
    paths = _destination_paths(schema)
    _walk_unknown(value, paths, found, 0, (), ())
    safe = []
    for item in found:
        safe.append(item if _safe_source(item) else "unknown")
    return tuple(sorted(set(safe)))


def summary_sources(binding, arguments, binding_sources=(), session=None, schema=None):
    """Sources that the summary line must show for this call."""
    parts = []
    parts.extend(sources_of(binding))
    if _session_applies(binding, session):
        parts.extend(getattr(session, "sources", ()) or ("unknown",))
    parts.extend(normalize_sources(binding_sources))
    parts.extend(destination_sources(arguments, schema=schema, session=session))
    return tuple(sorted(set(parts)))


def summary_line(sources):
    """The extra summary line, or None when sources is empty.

    Each label and the finished line pass the shared summary character rule.
    """
    norm = normalize_sources(sources)
    if not norm:
        return None
    for item in norm:
        check_summary_text(item)
    line = "from untrusted source: " + ", ".join(norm)
    check_summary_text(line)
    return line


def merge_binding(binding, binding_sources=()):
    """Binding text plus the sources on it.

    A tainted binding is stored as plain text and the sources move to the
    side list. An operator mark is left on the object so a later session
    can still tell that binding from a read.
    """
    extra = normalize_sources(binding_sources)
    if is_tainted(binding) or contains_taint(binding):
        extra = union_sources(extra, sources_of(binding))
        binding = untaint(binding)
    return binding, extra


def egress_taint_decision(mode, tainted, host_listed):
    """None, or TAINTED_DESTINATION.

    unlisted denies only when the host is not already listed.
    always denies every tainted destination.
    never does not deny on taint.
    Any other mode denies when the destination is tainted.
    A clean destination is not denied here.
    """
    if tainted is not True:
        return None
    if mode == "never":
        return None
    if mode == "always":
        return TAINTED_DESTINATION
    if mode == "unlisted":
        if host_listed is True:
            return None
        return TAINTED_DESTINATION
    return TAINTED_DESTINATION


def require_human_grant(approval, binding, scope_name):
    """Spend a human approval bound to this exact change.

    A miss does not spend it. The caller refuses tainted input before this
    runs, so tainted content is not what spends the approval.
    """
    if is_tainted(approval) or contains_taint(approval):
        raise TaintError(TAINT_NOT_AUTHORITY)
    if approval is None:
        raise TaintError("APPROVAL_REQUIRED")
    issuer = getattr(approval, "issuer", None)
    scope = getattr(approval, "scope", ())
    if issuer != "human":
        raise TaintError("NOT_HUMAN_APPROVED")
    try:
        in_scope = scope_name in scope
    except TypeError:
        in_scope = False
    if not in_scope:
        raise TaintError("OUT_OF_SCOPE")
    if getattr(approval, "spent", True) is not False:
        raise TaintError("APPROVAL_ALREADY_USED")
    if getattr(approval, "binding", None) != binding:
        raise TaintError("BINDING_MISMATCH")
    approval.spent = True


def scope_has_taint(scope):
    if is_tainted(scope) or contains_taint(scope):
        return True
    try:
        items = list(scope)
    except TypeError:
        return False
    for item in items:
        if is_tainted(item) or contains_taint(item):
            return True
    return False
