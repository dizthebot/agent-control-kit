"""Tool pinning. Reference check, standard library only.

An approval may carry tool_hash next to its action binding. The hash is
SHA-256 of the tool name, description, input schema, and version, as
canonical JSON: object keys sorted by Unicode code point, no extra
whitespace, UTF-8.

At execution the hash is computed again from the tool definition the
registry returns for that action. A different definition, a missing tool,
or any hashing error is denied. The approval is not spent on that deny.
A spent approval stays spent: at-most-once per approval.

Callers that set no tool hash and attach no registry keep the previous
execute() behavior.
"""
import hashlib
import hmac
import json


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
    """Store the tool hash on an existing approval. Does not spend it."""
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


def check_tool_pin(approval, action, tools):
    """Raise ToolPinError if the live tool is not the approved definition.

    Does not spend the approval. A missing field, a value this profile
    cannot hash, an unknown tool, or any other hashing error is
    TOOL_PIN_INVALID or TOOL_NOT_FOUND.
    """
    try:
        _check_pin(approval, action, tools)
    except ToolPinError:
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
