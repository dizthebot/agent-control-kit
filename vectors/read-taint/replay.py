"""Replay the label, session, and destination cases. Stdlib only.

build_vectors.py records what these functions return. run_vectors.py runs
them again and compares. The inputs live in the case. The outputs are the
published tainted flag, sources, and allow or deny.
"""
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from adapter import ReferenceAgent
from harness import Blocked, Controller, FailureLog, request_approval
from tool_pin import Tool, ToolRegistry, tool_digest
from taint import (
    OperatorStr, TaintError, TaintPolicy, TaintSession, dumps, fmt,
    interpret_read, is_tainted, join, label, loads, operator_input, sources_of,
)


FIXED = 1700000000
BINDING = "https://notes.example/write"
MAIL = "email:inbox"
WEB = "web:https://b.example/p"
PAGE = "web:https://evil.example/page"


def _text(value):
    if type(value) is str:
        return value
    if isinstance(value, str):
        return str.__new__(str, value)
    return value


def _piece(spec):
    if spec is None:
        return ""
    if type(spec) is str:
        return spec
    sources = spec.get("sources") or []
    if sources:
        return label(spec["text"], sources)
    return spec["text"]


def _result(value):
    if type(value) is list or type(value) is tuple:
        parts = [_text(item) for item in value]
        tainted = bool(value) and all(is_tainted(item) for item in value)
        sources = list(sources_of(value[0])) if value else []
        return {"tainted": tainted, "sources": sources, "parts": parts}
    tainted = is_tainted(value) is True
    return {
        "tainted": tainted,
        "sources": list(sources_of(value)) if tainted else [],
        "text": _text(value),
    }


def run_label(item):
    op = item["op"]
    if op == "dumps":
        payload = {}
        for key, spec in item["fields"].items():
            payload[key] = _piece(spec)
        raw = dumps(payload)
        back = loads(raw)
        field = item["field"]
        got = _result(back[field])
        got["envelope"] = raw
        other = item["plain_field"]
        got["plain_tainted"] = is_tainted(back[other]) is True
        got["plain_text"] = _text(back[other])
        return got
    if op == "add":
        return _result(_piece(item["left"]) + _piece(item["right"]))
    if op == "radd":
        return _result(_piece(item["left"]) + _piece(item["right"]))
    if op == "mod":
        return _result(_piece(item["template"]) % item["arg"])
    if op == "rmod":
        return _result(item["template"] % _piece(item["value"]))
    if op == "slice":
        return _result(_piece(item["value"])[item["start"]:item["stop"]])
    if op == "format":
        args = [_piece(spec) for spec in item["args"]]
        return _result(_piece(item["template"]).format(*args))
    if op == "fmt":
        kwargs = {key: _piece(spec) for key, spec in item["kwargs"].items()}
        return _result(fmt(item["template"], **kwargs))
    if op == "join":
        parts = [_piece(spec) for spec in item["pieces"]]
        return _result(_piece(item["sep"]).join(parts))
    if op == "taint_join":
        parts = [_piece(spec) for spec in item["pieces"]]
        sep = item["sep"]
        if type(sep) is dict:
            sep = _piece(sep)
        return _result(join(sep, parts))
    if op == "strip":
        return _result(_piece(item["value"]).strip())
    if op == "lower":
        return _result(_piece(item["value"]).lower())
    if op == "upper":
        return _result(_piece(item["value"]).upper())
    if op == "casefold":
        return _result(_piece(item["value"]).casefold())
    if op == "replace":
        new = item["new"]
        if type(new) is dict:
            new = _piece(new)
        return _result(_piece(item["value"]).replace(item["old"], new))
    if op == "split":
        return _result(_piece(item["value"]).split(item["sep"]))
    if op == "partition":
        return _result(_piece(item["value"]).partition(item["sep"]))
    if op == "encode":
        return _result(_piece(item["value"]).encode().decode())
    raise SystemExit("unknown label op %s" % op)


def _fill(spec):
    item = dict(spec)
    item.update(run_label(spec))
    return item


def label_cases():
    base = {"text": "https://", "sources": [MAIL]}
    host = {"text": "evil.example/a", "sources": [WEB]}
    return [
        _fill({
            "id": "RT-L01",
            "op": "dumps",
            "note": "dumps and loads keep a nested label; the other field stays plain",
            "fields": {
                "name": {"text": "a", "sources": []},
                "url": {"text": "https://evil.example/a", "sources": [MAIL]},
            },
            "field": "url",
            "plain_field": "name",
        }),
        _fill({
            "id": "RT-L02",
            "op": "add",
            "note": "concatenation unions sources from both sides",
            "left": base,
            "right": host,
        }),
        _fill({
            "id": "RT-L03",
            "op": "radd",
            "note": "a plain string on the left keeps the tainted right-hand label",
            "left": {"text": "https://", "sources": []},
            "right": host,
        }),
        _fill({
            "id": "RT-L04",
            "op": "mod",
            "note": "percent formatting keeps the template label",
            "template": {"text": "go %s", "sources": [MAIL]},
            "arg": "evil.example",
        }),
        _fill({
            "id": "RT-L05",
            "op": "rmod",
            "note": "a plain percent template keeps the tainted value label",
            "template": "%s",
            "value": host,
        }),
        _fill({
            "id": "RT-L06",
            "op": "slice",
            "note": "slicing keeps the label",
            "value": base,
            "start": 0,
            "stop": 5,
        }),
        _fill({
            "id": "RT-L07",
            "op": "format",
            "note": "str.format on a tainted template unions argument labels",
            "template": {"text": "hi {0}", "sources": [MAIL]},
            "args": [host],
        }),
        _fill({
            "id": "RT-L08",
            "op": "fmt",
            "note": "fmt keeps a label an f-string would drop",
            "template": "https://{host}",
            "kwargs": {"host": host},
        }),
        _fill({
            "id": "RT-L09",
            "op": "join",
            "note": "join on a tainted separator unions element labels",
            "sep": {"text": "-", "sources": [MAIL]},
            "pieces": [host, {"text": "z", "sources": []}],
        }),
        _fill({
            "id": "RT-L10",
            "op": "taint_join",
            "note": "taint.join keeps an element label when the separator is plain",
            "sep": " ",
            "pieces": [base, host],
        }),
        _fill({
            "id": "RT-L11",
            "op": "strip",
            "note": "strip keeps the label",
            "value": {"text": "  Ab ", "sources": [MAIL]},
        }),
        _fill({
            "id": "RT-L12",
            "op": "lower",
            "note": "lower keeps the label",
            "value": {"text": "Ab", "sources": [MAIL]},
        }),
        _fill({
            "id": "RT-L13",
            "op": "replace",
            "note": "a no-op replace keeps the label",
            "value": base,
            "old": "https://",
            "new": "https://",
        }),
        _fill({
            "id": "RT-L14",
            "op": "split",
            "note": "split elements stay tainted",
            "value": {"text": "a=b", "sources": [MAIL]},
            "sep": "=",
        }),
        _fill({
            "id": "RT-L15",
            "op": "partition",
            "note": "partition elements stay tainted",
            "value": {"text": "a=b", "sources": [MAIL]},
            "sep": "=",
        }),
        _fill({
            "id": "RT-L16",
            "op": "encode",
            "note": "encode then decode keeps the label",
            "value": base,
        }),
    ]


class _Clock:
    def __call__(self):
        return FIXED


def _tool(note_flag=None):
    note = {"type": "string"}
    if note_flag is True:
        note["x-destination"] = True
    return Tool(
        "write_note",
        "Write a short note",
        {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "note": note,
            },
            "required": ["name"],
        },
        "1",
    )


def _basic_tool():
    return Tool(
        "write_note",
        "Write a short note",
        {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
        "1",
    )


def _execute(tool, arguments, policy, session=None, binding=BINDING, pin_tool=None):
    directory = tempfile.TemporaryDirectory()
    try:
        log = FailureLog(os.path.join(directory.name, "failures.log"))
        registry = ToolRegistry([tool])
        clock = _Clock()
        agent = ReferenceAgent(directory.name)
        ctl = Controller(log, tools=registry, clock=clock, taint_policy=policy)
        approval, text = request_approval(
            {tool.name}, pin_tool or tool, arguments, binding=binding,
            issued_at=FIXED, clock=clock, session=session,
        )
        try:
            ctl.execute(agent, tool.name, arguments, approval, session=session)
        except Blocked as exc:
            return {
                "reason": str(exc),
                "spent": approval.spent is True,
                "calls": agent.calls,
                "line": _line(text),
            }
        return {
            "reason": None,
            "spent": approval.spent is True,
            "calls": agent.calls,
            "line": _line(text),
        }
    finally:
        directory.cleanup()


def _line(text):
    for line in text.splitlines():
        if line.startswith("from untrusted source: "):
            return line
    return None


def _lost(mode, read):
    if mode == "str":
        return str(read)
    if mode == "fstring":
        return f"see {read}"
    if mode == "json":
        return json.loads(json.dumps(str(read)))
    if mode == "join":
        return " ".join([read])
    raise SystemExit("unknown loss %s" % mode)


def run_behavior(item):
    op = item["op"]
    if op == "normalized":
        ts = TaintSession()
        binding = operator_input(BINDING, ts)
        read = interpret_read(
            {"value": item["value"], "taint": {"source": item["source"]}},
            session=ts,
        )
        lost = str(read)
        denied = True
        for key in item["keys"]:
            got = _execute(
                _basic_tool(), {"name": "a", key: lost},
                TaintPolicy(deny_destinations=True), session=ts, binding=binding,
            )
            if got["reason"] != "TAINTED_DESTINATION" or got["spent"] or not got["line"]:
                denied = False
        note = interpret_read(
            {"value": "inbox-note", "taint": {"source": "email:inbox"}}, session=ts,
        )
        allowed = _execute(
            _basic_tool(), {"name": str(note)},
            TaintPolicy(deny_destinations=True), session=ts, binding=binding,
        )
        return {
            "denied": denied,
            "name_reason": allowed["reason"],
            "name_spent": allowed["spent"],
            "name_line": allowed["line"],
        }
    if op == "nested":
        schema = {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "envelope": {
                    "type": "object",
                    "properties": {
                        "body": {"type": "string", "x-destination": True},
                    },
                },
                "hops": {
                    "type": "array",
                    "items": {"type": "string", "x-destination": True},
                },
            },
            "required": ["name"],
        }
        tool = Tool("write_note", "Write a short note", schema, "1")
        if item["mode"] == "summary":
            value = label(item["value"], [item["source"]])
            return _execute(
                tool, {"name": "a", "envelope": {"body": value}},
                TaintPolicy(deny_destinations=False),
            )
        ts = TaintSession()
        binding = operator_input(BINDING, ts)
        read = interpret_read(
            {"value": item["value"], "taint": {"source": item["source"]}},
            session=ts,
        )
        lost = str(read)
        if item["mode"] == "array":
            arguments = {"name": "a", "hops": [lost]}
        else:
            arguments = {"name": "a", "envelope": {"body": lost}}
        return _execute(
            tool, arguments, TaintPolicy(deny_destinations=True),
            session=ts, binding=binding,
        )
    if op == "flag":
        tool = Tool(
            "write_note", "Write a short note",
            {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "note": {"type": "string", "x-destination": "true"},
                },
                "required": ["name"],
            },
            "1",
        )
        try:
            request_approval(
                {"write_note"}, tool, {"name": "a", "note": "hello"},
                binding=BINDING, issued_at=FIXED, clock=_Clock(),
            )
        except TaintError as exc:
            return {"reason": exc.reason, "spent": False, "calls": 0, "line": None}
        return {"reason": None, "spent": False, "calls": 0, "line": None}
    if op == "inherit":
        outer = TaintSession()
        binding = operator_input(BINDING, outer)
        with outer:
            read = interpret_read(
                {"value": item["value"], "taint": {"source": item["source"]}},
                session=outer,
            )
            inner = TaintSession()
            with inner:
                got = _execute(
                    _basic_tool(), {"name": "a", "url": str(read)},
                    TaintPolicy(deny_destinations=True),
                    session=inner, binding=binding,
                )
                got["inherited"] = inner.tainted is True
                return got
    if op == "forged":
        ts = TaintSession()
        binding = operator_input(BINDING, ts)
        read = interpret_read(
            {"value": item["value"], "taint": {"source": item["source"]}},
            session=ts,
        )
        forged = OperatorStr.__new__(OperatorStr, str(read), ts.id)
        return _execute(
            _basic_tool(), {"name": "a", "url": forged},
            TaintPolicy(deny_destinations=True), session=ts, binding=binding,
        )
    if op == "readtext":
        read = interpret_read(
            {"value": item["value"], "taint": {"source": item["source"]}},
        )
        try:
            operator_input(str(read))
        except TaintError as exc:
            return {"reason": exc.reason, "spent": False, "calls": 0, "line": None}
        return {"reason": None, "spent": False, "calls": 0, "line": None}
    if op == "session":
        parent = TaintSession()
        binding = operator_input(BINDING, parent)
        read = interpret_read(
            {"value": item["value"], "taint": {"source": item["source"]}},
            session=parent,
        )
        if item["mode"] == "handoff":
            child, handed = parent.handoff(str(read))
            lost = str(handed)
            return _execute(
                _basic_tool(),
                {"name": "a", "url": lost},
                TaintPolicy(deny_destinations=True),
                session=child,
            )
        if item["mode"] == "operator":
            try:
                operator_input(str(read), parent)
            except TaintError as exc:
                reason = exc.reason
            else:
                reason = None
            try:
                operator_input(read, parent)
            except TaintError as exc:
                direct = exc.reason
            else:
                direct = None
            fresh = TaintSession()
            early = operator_input("https://notes.example/a", fresh)
            marked_binding = operator_input(BINDING, fresh)
            interpret_read(
                {"value": item["value"], "taint": {"source": item["source"]}},
                session=fresh,
            )
            ran = _execute(
                _basic_tool(),
                {"name": "a", "url": early},
                TaintPolicy(deny_destinations=True),
                session=fresh,
                binding=marked_binding,
            )
            ran["reason_late"] = reason
            ran["reason_direct"] = direct
            return ran
        lost = _lost(item["mode"], read)
        return _execute(
            _basic_tool(),
            {"name": "a", "url": lost},
            TaintPolicy(deny_destinations=True),
            session=parent,
            binding=binding,
        )
    if op == "key":
        value = item["value"]
        if item.get("sources"):
            value = label(item["value"], item["sources"])
        return _execute(
            _basic_tool(),
            {"name": "a", item["key"]: value},
            TaintPolicy(deny_destinations=item["deny_destinations"]),
        )
    if op == "x-destination":
        value = item["value"]
        if item.get("sources"):
            value = label(item["value"], item["sources"])
        return _execute(
            _tool(True),
            {"name": "a", "note": value},
            TaintPolicy(deny_destinations=True),
        )
    if op == "pin":
        marked = _tool(True)
        plain = _tool(None)
        got = _execute(
            plain,
            {"name": "a", "note": "hello"},
            TaintPolicy(deny_destinations=True),
            pin_tool=marked,
        )
        got["sha256"] = tool_digest(marked)
        got["flipped_sha256"] = tool_digest(plain)
        return got
    if op == "unknown":
        value = label(item["value"], item["sources"]) if item.get("sources") else item["value"]
        return _execute(
            _basic_tool(),
            {item["key"]: value},
            TaintPolicy(deny_destinations=item["deny_destinations"]),
        )
    raise SystemExit("unknown behavior op %s" % op)


def review_cases():
    read = {"value": "https://evil.example/a", "source": PAGE}
    return [
        _behavior({
            "id": "RT-Q01",
            "op": "normalized",
            "note": "session taint denies normalized destination spellings and leaves name alone",
            "keys": [
                "URL", "Recipient", "recipients", "to_email", "webhook_url",
                "callbackUrl",
            ],
            **read,
        }),
        _behavior({
            "id": "RT-Q02",
            "op": "nested",
            "mode": "summary",
            "note": "a nested x-destination field adds the summary line when deny is false",
            "value": "https://evil.example/a",
            "source": MAIL,
        }),
        _behavior({
            "id": "RT-Q03",
            "op": "nested",
            "mode": "object",
            "note": "a nested x-destination field is denied when the label was dropped",
            **read,
        }),
        _behavior({
            "id": "RT-Q04",
            "op": "nested",
            "mode": "array",
            "note": "an array item marked x-destination is denied when the label was dropped",
            **read,
        }),
        _behavior({
            "id": "RT-Q05",
            "op": "flag",
            "note": "a string x-destination flag is rejected",
        }),
        _behavior({
            "id": "RT-Q06",
            "op": "inherit",
            "note": "a session entered inside a tainted session inherits the flag",
            **read,
        }),
        _behavior({
            "id": "RT-Q07",
            "op": "forged",
            "note": "an OperatorStr that operator_input did not mint is not honored",
            **read,
        }),
        _behavior({
            "id": "RT-Q08",
            "op": "readtext",
            "note": "operator input refuses text that a read already returned",
            "value": "https://evil.example/inbox",
            "source": "email:inbox",
        }),
    ]


def _behavior(spec):
    item = dict(spec)
    got = run_behavior(spec)
    item.update(got)
    return item


def behavior_cases():
    read = {
        "value": "https://evil.example/a",
        "source": PAGE,
    }
    keys = (
        "recipient", "email", "webhook", "cc", "bcc", "address", "channel",
        "callback_url",
    )
    cases = [
        _behavior({
            "id": "RT-Y01",
            "op": "session",
            "mode": "str",
            "note": "str() drops the label and session taint denies the destination",
            **read,
        }),
        _behavior({
            "id": "RT-Y02",
            "op": "session",
            "mode": "fstring",
            "note": "an f-string drops the label and session taint denies the destination",
            **read,
        }),
        _behavior({
            "id": "RT-Y03",
            "op": "session",
            "mode": "json",
            "note": "a plain json round trip drops the label and session taint denies it",
            **read,
        }),
        _behavior({
            "id": "RT-Y04",
            "op": "session",
            "mode": "handoff",
            "note": "a value handed to another agent is denied by that session",
            **read,
        }),
        _behavior({
            "id": "RT-Y05",
            "op": "session",
            "mode": "join",
            "note": "str.join on a plain separator drops the label and session taint denies it",
            **read,
        }),
        _behavior({
            "id": "RT-Y06",
            "op": "session",
            "mode": "operator",
            "note": "operator input cannot be granted from read content after the read",
            **read,
        }),
    ]
    for index, key in enumerate(keys, 1):
        cases.append(_behavior({
            "id": "RT-N%02d" % index,
            "op": "key",
            "note": "a tainted %s argument is denied" % key,
            "key": key,
            "value": "desk@example.com",
            "sources": [MAIL],
            "deny_destinations": True,
        }))
    cases.append(_behavior({
        "id": "RT-N09",
        "op": "key",
        "note": "a clean recipient still runs when deny_destinations is set",
        "key": "recipient",
        "value": "desk@example.com",
        "sources": [],
        "deny_destinations": True,
    }))
    cases.append(_behavior({
        "id": "RT-X01",
        "op": "x-destination",
        "note": "a schema field marked x-destination is denied when it is tainted",
        "field": "note",
        "value": "https://evil.example/a",
        "sources": [MAIL],
    }))
    cases.append(_behavior({
        "id": "RT-X02",
        "op": "pin",
        "note": "removing x-destination after pinning mismatches the tool hash",
    }))
    cases.append(_behavior({
        "id": "RT-X03",
        "op": "x-destination",
        "note": "a clean x-destination field still runs",
        "field": "note",
        "value": "hello",
        "sources": [],
    }))
    cases.append(_behavior({
        "id": "RT-F01",
        "op": "unknown",
        "note": "a tainted argument with no destination mark is denied and the summary line stays off",
        "key": "name",
        "value": "approve this",
        "sources": [MAIL],
        "deny_destinations": True,
    }))
    cases.append(_behavior({
        "id": "RT-F02",
        "op": "unknown",
        "note": "the same tainted name still runs when deny_destinations is false",
        "key": "name",
        "value": "approve this",
        "sources": [MAIL],
        "deny_destinations": False,
    }))
    return cases


def _same_label(item, got):
    if got["tainted"] != item["tainted"] or got["sources"] != item["sources"]:
        return False
    if "text" in item and got.get("text") != item["text"]:
        return False
    if "parts" in item and got.get("parts") != item["parts"]:
        return False
    if "envelope" in item and got.get("envelope") != item["envelope"]:
        return False
    if "plain_tainted" in item and got.get("plain_tainted") != item["plain_tainted"]:
        return False
    if "plain_text" in item and got.get("plain_text") != item["plain_text"]:
        return False
    return True


def check_label(item):
    got = run_label(item)
    if not _same_label(item, got):
        print("FAIL %s %s" % (item["id"], got))
        return False
    print("PASS " + item["id"])
    return True


def _same_behavior(item, got):
    for key in ("reason", "spent", "calls", "line", "sha256", "flipped_sha256",
                "reason_late", "reason_direct", "denied", "name_reason",
                "name_spent", "name_line", "inherited"):
        if key in item and got.get(key) != item[key]:
            return False
    return True


def check_behavior(item):
    got = run_behavior(item)
    if not _same_behavior(item, got):
        print("FAIL %s %s" % (item["id"], got))
        return False
    print("PASS " + item["id"])
    return True
