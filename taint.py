"""Read-side taint. Reference tracking, standard library only.

Values that enter through a read or a tool result carry a source label.
derive() keeps that label on a value built from them. A string the caller
builds without derive() is not labeled. interpret_read() treats a missing
taint field as tainted: a read cannot mark itself clean.

Tainted content does not grant an approval, add an egress host, change a
tool pin, choose a TTL, or loosen taint policy. Those stay on the human
approval path. A tainted target or destination adds one summary line,
`from untrusted source: <source>`, and that line is part of the summary hash.
A source label that fails the summary character rule is not written on
that line.

Egress defaults to denying a tainted destination whose host is not already
allowlisted. The policy can deny every tainted egress destination, or not
deny on taint. A deny does not spend the approval.
"""
from text_rules import TextRuleError, check_summary_text


DEPTH_LIMIT = 48
MAX_SOURCE_CHARS = 256
TAINT_NOT_AUTHORITY = "TAINT_NOT_AUTHORITY"
TAINTED_DESTINATION = "TAINTED_DESTINATION"
NOT_AN_APPROVAL = "NOT_AN_APPROVAL"
TAINT_POLICY_INVALID = "TAINT_POLICY_INVALID"

# Argument keys that name where a call sends something. A tainted value
# under one of these keys, or a tainted binding, is a tainted destination.
DESTINATION_KEYS = frozenset((
    "destination",
    "endpoint",
    "host",
    "href",
    "target",
    "to",
    "url",
))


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
        import json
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

    The label lives on the object. A new plain string that did not pass
    through derive() does not carry it.
    """

    def __new__(cls, value, sources, kind="untrusted"):
        if not isinstance(value, str):
            raise TaintError(TAINT_POLICY_INVALID)
        text = value if type(value) is str else "%s" % (value,)
        obj = str.__new__(cls, text)
        obj.sources = tuple(sources)
        obj.kind = kind if type(kind) is str else "untrusted"
        obj.tainted = True
        return obj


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
    if isinstance(value, str) and getattr(value, "tainted", False) is True:
        return True
    return False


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
        return "%s" % (value,)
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
    if isinstance(value, str) and getattr(value, "tainted", False) is True:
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
    return label(value, existing, kind)


def operator_input(value):
    """A value the operator supplied. Not a read.

    Tainted content cannot be passed through here to drop its label.
    """
    if is_tainted(value) or contains_taint(value):
        raise TaintError(TAINT_NOT_AUTHORITY)
    return value


def derive(value, *parents):
    """Return value, tainted if value or any parent is tainted.

    Sources are the sorted union. This is explicit. A new string that does
    not pass through derive() is not labeled, including a paraphrase of
    tainted text.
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
    return label(value, labels, "derived")


def interpret_read(payload):
    """A tool result or a serialized read.

    Expected shape: {"value": ..., "taint": {"source": "<source>"}}.
    A missing taint field, a missing source, or a non-dict is tainted with
    source 'unknown'. A field that says the read is clean is ignored.
    """
    if type(payload) is not dict or "taint" not in payload:
        if type(payload) is dict and "value" in payload:
            value = payload.get("value")
        else:
            value = payload
        return tag(value, "unknown", "untrusted")
    value = payload.get("value", payload)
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
    if not found and not existing:
        return tag(value, "unknown", kind)
    return label(value, existing + found, kind)


def _walk_destinations(value, inherited, found, depth):
    if depth > DEPTH_LIMIT:
        found.append("unknown")
        return
    labels = list(inherited)
    if is_tainted(value):
        labels.extend(sources_of(value))
    inner = value.value if isinstance(value, Tainted) else value
    if isinstance(inner, str) and type(inner) is not str:
        inner = "%s" % (inner,)
    if type(inner) is dict:
        for key, item in inner.items():
            key_plain = "%s" % (key,) if isinstance(key, str) else None
            child = list(labels)
            if is_tainted(key):
                child.extend(sources_of(key))
            if type(key_plain) is str and key_plain in DESTINATION_KEYS:
                field = list(child)
                field.extend(sources_of(item))
                found.extend(field)
            _walk_destinations(item, child, found, depth + 1)
        return
    if type(inner) is list or type(inner) is tuple:
        for item in inner:
            _walk_destinations(item, labels, found, depth + 1)


def destination_sources(value):
    """Sources on destination fields, including fields under a tainted parent."""
    found = []
    _walk_destinations(value, (), found, 0)
    safe = []
    for item in found:
        safe.append(item if _safe_source(item) else "unknown")
    return tuple(sorted(set(safe)))


def summary_sources(binding, arguments, binding_sources=()):
    """Sources that the summary line must show for this call."""
    parts = []
    parts.extend(sources_of(binding))
    parts.extend(normalize_sources(binding_sources))
    parts.extend(destination_sources(arguments))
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
    """Plain binding plus the sources on it. The binding string stays plain."""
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
