"""Recompute summary-chars/1 vectors. Stdlib only.

    python3 -I -S vectors/summary-chars/run_vectors.py

The character rule is text_rules.py. Another implementation can read
summary_chars_vectors.json and refuse the same code points, accept Hangul,
leave the two worked-example hashes unchanged, and accept a Cyrillic
look-alike host. This runner checks the reference against that file.
"""
import os
import sys
import tempfile
import unicodedata

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from adapter import ReferenceAgent
from harness import Blocked, Controller, FailureLog, request_approval
from taint import tag
from tool_pin import SummaryError, Tool, ToolRegistry, render_summary, summary_digest


PATH = os.path.join(HERE, "summary_chars_vectors.json")
ISSUED = 1700000000
EXPIRES = ISSUED + 300
TOOL_HASH = "4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a"
SPEND_HASH = "d4efc2e515d9a567d85c152b1c60fcee41d7b9afda5b29278edb9504baa1cc40"
REQUIRED_CATEGORIES = frozenset(("Cc", "Cf", "Zl", "Zp", "Co", "Cs", "Cn"))
REQUIRED_CODEPOINTS = (0x0085, 0xFEFF, 0x00AD, 0x00A0, 0x3000)

KNOWN = {
    "no_spend": {
        "tool_name": "write_note",
        "tool_hash": TOOL_HASH,
        "binding": "https://notes.example/write",
        "arguments": {"name": "a"},
        "spend": None,
        "prefix": "ebfa4ce5",
    },
    "spend": {
        "tool_name": "buy_credit",
        "tool_hash": SPEND_HASH,
        "binding": "https://billing.example/credits",
        "arguments": {"amount": 1500, "currency": "CREDITS"},
        "spend": (1500, "CREDITS"),
        "prefix": "e8415479",
    },
}


def base_fields():
    return {
        "tool_name": "write_note",
        "tool_hash": TOOL_HASH,
        "binding": "https://notes.example/write",
        "arguments": {"name": "a"},
        "spend": None,
    }


def render_fields(fields, binding_sources=()):
    return render_summary(
        fields["tool_name"], fields["tool_hash"], fields["binding"],
        fields["arguments"], ISSUED, EXPIRES, binding_sources, fields["spend"],
    )


def insert(item):
    return item["prefix"] + chr(item["cp"]) + item["suffix"]


def apply_where(fields, item, text):
    where = item["where"]
    if where == "binding":
        fields["binding"] = text
    elif where == "tool_name":
        fields["tool_name"] = text
    elif where == "argument":
        fields["arguments"] = {"name": text}
    elif where == "path":
        fields["arguments"] = {"path": text}
    elif where == "host":
        fields["arguments"] = {"host": text}
    elif where == "spend":
        fields["spend"] = (1500, text)
    else:
        return "unknown field " + where
    return None


def check_forbid(item):
    if "category" in item:
        found = unicodedata.category(chr(item["cp"]))
        if found != item["category"]:
            return "category %s" % found
    text = insert(item)
    if item.get("fake_line"):
        parts = text.split(chr(item["cp"]))
        if len(parts) != 2 or not parts[1].startswith("Target:"):
            return "fixture does not split into a second Target line"
    fields = base_fields()
    where_err = apply_where(fields, item, text)
    if where_err:
        return where_err
    try:
        render_fields(fields)
    except SummaryError as exc:
        label = item["codepoint"]
        if exc.reason != item["reason"] or exc.actual != label or label not in str(exc):
            return "reason %s message %s" % (exc.reason, exc)
        return None
    return "was accepted"


def check_nfc(item):
    chunk = "".join(chr(cp) for cp in item["cps"])
    text = item["prefix"] + chunk + item["suffix"]
    if unicodedata.normalize("NFC", text) == text:
        return "fixture is already NFC"
    fields = base_fields()
    fields["binding"] = text
    try:
        render_fields(fields)
    except SummaryError as exc:
        if exc.reason != item["reason"] or item["reason"] not in str(exc):
            return "reason %s" % exc.reason
        return None
    return "was accepted and would have rewritten the value"


def check_accept(item):
    fields = base_fields()
    if "binding" in item:
        fields["binding"] = item["binding"]
    if "arguments" in item:
        fields["arguments"] = item["arguments"]
    try:
        first = render_fields(fields)
        second = render_fields(fields)
    except SummaryError as exc:
        return "raised %s" % exc.reason
    if first != second or summary_digest(first) != summary_digest(second):
        return "two renders differed"
    if item["contains"] not in first:
        return "accepted text hid the value"
    return None


def check_confusable(item):
    latin_fields = base_fields()
    latin_fields["binding"] = item["latin"]
    look_fields = base_fields()
    look_fields["binding"] = "".join(chr(cp) for cp in item["lookalike_cps"])
    try:
        latin = render_fields(latin_fields)
        look = render_fields(look_fields)
    except SummaryError as exc:
        return "raised %s" % exc.reason
    if summary_digest(latin) == summary_digest(look):
        return "look-alike collapsed onto the Latin host"
    if item.get("caught") is not False:
        return "limit case must record caught false"
    if look_fields["binding"] not in look:
        return "look-alike host was rewritten"
    return None


def check_taint(item):
    source = insert(item)
    binding = tag("https://notes.example/write", source)
    fields = base_fields()
    fields["binding"] = binding
    try:
        text = render_fields(fields)
    except SummaryError as exc:
        return "raised %s" % exc.reason
    if chr(item["cp"]) in text:
        return "forbidden source character was shown"
    if "from untrusted source: unknown" not in text:
        return "unsafe source was not recorded as unknown"
    return None


def check_taint_clean(item):
    binding = tag(item["binding"], item["source"])
    fields = base_fields()
    fields["binding"] = binding
    try:
        text = render_fields(fields)
    except SummaryError as exc:
        return "raised %s" % exc.reason
    if item["contains"] not in text:
        return "clean source line missing"
    return None


def check_hash(item):
    known = KNOWN[item["which"]]
    fields = {
        "tool_name": known["tool_name"],
        "tool_hash": known["tool_hash"],
        "binding": known["binding"],
        "arguments": known["arguments"],
        "spend": known["spend"],
    }
    try:
        text = render_fields(fields)
    except SummaryError as exc:
        return "raised %s" % exc.reason
    digest = summary_digest(text)
    if digest != item["sha256"] or not digest.startswith(item["prefix"]):
        return "hash %s" % digest
    if known["prefix"] != item["prefix"]:
        return "prefix drifted"
    return None


def check_execute(item):
    label = item["codepoint"]
    with tempfile.TemporaryDirectory() as directory:
        log = FailureLog(os.path.join(directory, "fail.log"))
        tool = Tool(
            "write_note",
            "Write a short note",
            {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]},
            "1",
        )
        registry = ToolRegistry([tool])

        def clock():
            return ISSUED

        ctl = Controller(log, tools=registry, clock=clock)
        approval, _text = request_approval(
            {"write_note"}, tool, {"name": "a"},
            binding="https://notes.example/write",
            issued_at=ISSUED, clock=clock,
        )
        try:
            ctl.execute(
                ReferenceAgent(directory), "write_note",
                {"name": "a" + chr(item["cp"]) + "b"}, approval,
            )
        except Blocked as exc:
            detail = log.entries()[-1]["detail"]
            message = "%s %s" % (item["reason"], label)
            if str(exc) != message or detail.get("reason") != item["reason"]:
                return "message %s reason %s" % (exc, detail.get("reason"))
            if detail.get("actual") != label or approval.spent is not False:
                return "actual %s spent %s" % (detail.get("actual"), approval.spent)
            return None
        return "was accepted"


def check_item(item):
    kind = item["kind"]
    if kind == "forbid":
        return check_forbid(item)
    if kind == "nfc":
        return check_nfc(item)
    if kind == "accept":
        return check_accept(item)
    if kind == "confusable":
        return check_confusable(item)
    if kind == "taint":
        return check_taint(item)
    if kind == "taint-clean":
        return check_taint_clean(item)
    if kind == "hash":
        return check_hash(item)
    if kind == "execute":
        return check_execute(item)
    return "unknown kind " + kind


def coverage_error(items):
    cats = set()
    cps = set()
    explicit = set()
    for item in items:
        if "category" in item and "cp" in item:
            cats.add(item["category"])
            cps.add(item["cp"])
        if item.get("explicit"):
            explicit.add(item["cp"])
    missing = REQUIRED_CATEGORIES - cats
    if missing:
        return "missing categories %s" % ",".join(sorted(missing))
    for cp in REQUIRED_CODEPOINTS:
        if cp not in cps:
            return "missing code point U+%04X" % cp
    if 0xFEFF not in explicit or 0x00AD not in explicit:
        return "explicit code points were not marked"
    return None


def main():
    import json
    with open(PATH, encoding="utf-8") as handle:
        doc = json.load(handle)
    if doc.get("id") != "summary-chars/1":
        print("FAIL profile id")
        return 1
    items = doc["cases"]
    passed = 0
    total = 0
    for item in items:
        total += 1
        err = check_item(item)
        if err:
            print("FAIL %s %s" % (item["id"], err))
        else:
            print("PASS " + item["id"])
            passed += 1
    total += 1
    err = coverage_error(items)
    if err:
        print("FAIL CH-COVERAGE " + err)
    else:
        print("PASS CH-COVERAGE")
        passed += 1
    print("summary-chars vectors: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
