"""Write vectors/approval-summary/approval_summary_vectors.json. Stdlib only.

    python3 -I -S vectors/approval-summary/build_vectors.py

The file is deterministic. Running this again should leave it byte-identical.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from tool_pin import (
    DEFAULT_TTL_SECONDS, MAX_ARGUMENT_BYTES, MAX_BINDING_CHARS, MAX_NAME_CHARS,
    MAX_SAFE_INT, MAX_SUMMARY_BYTES, MAX_TTL_SECONDS, SummaryError, ToolPinError,
    render_summary, summary_digest, tool_digest,
)


OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "approval_summary_vectors.json")
ISSUED = 1700000000
BINDING = "https://notes.example/write"


def tp001():
    return {
        "name": "write_note",
        "description": "Write a short note",
        "input_schema": {
            "type": "object",
            "properties": {"name": {"type": "string", "minLength": 1}},
            "required": ["name"],
        },
        "version": "1",
    }


TOOL_HASH = tool_digest(tp001())


def expires_for(ttl):
    return ISSUED + ttl


def case(case_id, note, arguments, binding=BINDING, ttl=DEFAULT_TTL_SECONDS,
         tool_name="write_note", tool_hash=None, equal_to=None, differs_from=None):
    if tool_hash is None:
        tool_hash = TOOL_HASH
    expires_at = expires_for(ttl)
    text = render_summary(tool_name, tool_hash, binding, arguments, ISSUED, expires_at)
    item = {
        "id": case_id,
        "note": note,
        "tool_name": tool_name,
        "tool_hash": tool_hash,
        "binding": binding,
        "arguments": arguments,
        "issued_at": ISSUED,
        "ttl_seconds": ttl,
        "expires_at": expires_at,
        "summary": text,
        "sha256": summary_digest(text),
    }
    if equal_to:
        item["equal_to"] = equal_to
    if differs_from:
        item["differs_from"] = differs_from
    return item


def rejected(case_id, note, arguments, binding=BINDING, issued_at=ISSUED,
             expires_at=None, tool_name="write_note", tool_hash=None):
    if tool_hash is None:
        tool_hash = TOOL_HASH
    if expires_at is None:
        expires_at = expires_for(DEFAULT_TTL_SECONDS)
    try:
        render_summary(tool_name, tool_hash, binding, arguments, issued_at, expires_at)
    except SummaryError as exc:
        reason = exc.reason
        if reason not in ("APPROVAL_SUMMARY_INVALID", "SUMMARY_FORBIDDEN_CHAR"):
            raise SystemExit("%s raised %s" % (case_id, reason))
    else:
        raise SystemExit("%s was accepted" % case_id)
    return {
        "id": case_id,
        "note": note,
        "tool_name": tool_name,
        "tool_hash": tool_hash,
        "binding": binding,
        "arguments": arguments,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "reason": reason,
    }


def max_depth(value, depth=0):
    best = depth
    if type(value) is dict:
        for item in value.values():
            best = max(best, max_depth(item, depth + 1))
    elif type(value) is list:
        for item in value:
            best = max(best, max_depth(item, depth + 1))
    return best


def args_at_depth(target):
    arguments = {"v": "leaf"}
    while max_depth(arguments) < target:
        arguments = {"n": arguments}
    if max_depth(arguments) != target:
        raise SystemExit("depth %s" % max_depth(arguments))
    return arguments


def argument_boundary():
    """Largest {"t": "..."} under the argument byte cap, and the next size."""
    lo, hi = 1, MAX_ARGUMENT_BYTES
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        text = json.dumps({"t": "x" * mid}, sort_keys=True, separators=(",", ":"))
        if len(text.encode("utf-8")) <= MAX_ARGUMENT_BYTES:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    if best is None:
        raise SystemExit("no argument size under the cap")
    under = {"t": "x" * best}
    over = {"t": "x" * (best + 1)}
    under_len = len(json.dumps(under, separators=(",", ":")).encode("utf-8"))
    try:
        render_summary("write_note", TOOL_HASH, BINDING, over, ISSUED, expires_for(300))
        raise SystemExit("oversized arguments were accepted")
    except SummaryError:
        pass
    render_summary("write_note", TOOL_HASH, BINDING, under, ISSUED, expires_for(300))
    if under_len > MAX_ARGUMENT_BYTES or under_len + 40 < MAX_ARGUMENT_BYTES:
        raise SystemExit("argument boundary not tight: %s" % under_len)
    return under, over, best, under_len


def summary_boundary(binding):
    """Largest amount string that keeps the summary under the byte cap, with this binding."""
    lo, hi = 1, MAX_ARGUMENT_BYTES
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        arguments = {"amount": "m" * mid}
        try:
            text = render_summary(
                "write_note", TOOL_HASH, binding, arguments, ISSUED, expires_for(300))
        except (SummaryError, ToolPinError):
            hi = mid - 1
            continue
        if len(text.encode("utf-8")) <= MAX_SUMMARY_BYTES:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    if best is None:
        raise SystemExit("no summary size under the cap")
    under_args = {"amount": "m" * best}
    over_args = {"amount": "m" * (best + 1)}
    under_text = render_summary(
        "write_note", TOOL_HASH, binding, under_args, ISSUED, expires_for(300))
    under_len = len(under_text.encode("utf-8"))
    try:
        render_summary(
            "write_note", TOOL_HASH, binding, over_args, ISSUED, expires_for(300))
        raise SystemExit("oversized summary was accepted")
    except SummaryError:
        pass
    if under_len > MAX_SUMMARY_BYTES or under_len + 80 < MAX_SUMMARY_BYTES:
        raise SystemExit("summary boundary not tight: %s" % under_len)
    return under_args, over_args, best, under_len


def check(case_id, note, verdict, reason=None, now=ISSUED, **overrides):
    item = {
        "id": case_id,
        "note": note,
        "base": "AS-001",
        "now": now,
        "verdict": verdict,
    }
    item.update(overrides)
    if reason:
        item["reason"] = reason
    return item


def main():
    if TOOL_HASH != "4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a":
        raise SystemExit("TP-001 tool hash moved: %s" % TOOL_HASH)
    under_args, over_args, arg_count, arg_len = argument_boundary()
    long_binding = "h" * MAX_BINDING_CHARS
    sum_under, sum_over, sum_count, sum_len = summary_boundary(long_binding)
    depth_ok = args_at_depth(32)
    depth_bad = args_at_depth(33)
    render_summary("write_note", TOOL_HASH, BINDING, depth_ok, ISSUED, expires_for(300))
    try:
        render_summary("write_note", TOOL_HASH, BINDING, depth_bad, ISSUED, expires_for(300))
        raise SystemExit("depth 33 was accepted")
    except SummaryError:
        pass

    two = {"name": "a", "text": "hello"}
    two_back = {"text": "hello", "name": "a"}
    nested = {"meta": {"b": 1, "a": 2}}
    nested_back = {"meta": {"a": 2, "b": 1}}
    cases = [
        case("AS-001", "baseline: one argument, a target, the default 300 second ttl",
             {"name": "a"}),
        case("AS-002", "two arguments", two),
        case("AS-003", "the same two arguments with keys in the other sequence",
             two_back, equal_to="AS-002"),
        case("AS-004", "a different argument value", {"name": "b"}, differs_from="AS-001"),
        case("AS-005", "no target", {"name": "a"}, binding=None),
        case("AS-006", "amount and count are their own lines",
             {"name": "a", "amount": 2, "count": 4}),
        case("AS-007", "amount is the string 2, which is not the integer 2",
             {"name": "a", "amount": "2", "count": 4}, differs_from="AS-006"),
        case("AS-008", "a non-ASCII argument stays UTF-8", {"name": "café"}),
        case("AS-009", "array sequence is part of the summary", {"tags": ["a", "b"]}),
        case("AS-010", "the reversed array is a different summary",
             {"tags": ["b", "a"]}, differs_from="AS-009"),
        case("AS-011", "an empty argument object", {}),
        case("AS-012", "the longest ttl, 86400 seconds", {"name": "a"}, ttl=MAX_TTL_SECONDS),
        case("AS-013", "the shortest ttl, 1 second", {"name": "a"}, ttl=1),
        case("AS-014", "the target is the exact binding string",
             {"name": "a"}, binding="a.example,b.example"),
        case("AS-015", "nested object keys are sorted", nested),
        case("AS-016", "nested keys in the other sequence are the same summary",
             nested_back, equal_to="AS-015"),
        case("AS-017", "a boolean argument stays true", {"ready": True}),
        case("AS-018", "amount 0 is a value, not (none)", {"amount": 0}),
        case("AS-019", "a solidus in an argument is not escaped", {"path": "a/b"}),
        case("AS-020", "a quotation mark in an argument is escaped", {"text": 'say "hi"'}),
        case("AS-021", "a tool name of %d characters" % MAX_NAME_CHARS,
             {"name": "a"}, tool_name="n" * MAX_NAME_CHARS),
        case("AS-022", "a target of %d characters" % MAX_BINDING_CHARS,
             {"name": "a"}, binding=long_binding),
        case("AS-023", "arguments of %d canonical bytes (%d x characters)" % (arg_len, arg_count),
             under_args),
        case("AS-024", "a value 32 levels down", depth_ok),
        case("AS-025", "a summary of %d bytes, at the %d byte cap (%d m characters)"
             % (sum_len, MAX_SUMMARY_BYTES, sum_count),
             sum_under, binding=long_binding),
    ]
    rejected_cases = [
        rejected("AS-R01", "a float argument is rejected", {"amount": 1.5}),
        rejected("AS-R02", "1.0 is rejected rather than rewritten as 1", {"amount": 1.0}),
        rejected("AS-R03", "arguments are a list", ["name"]),
        rejected("AS-R04", "arguments are null", None),
        rejected("AS-R05", "an uppercase tool hash is rejected",
                 {"name": "a"}, tool_hash=TOOL_HASH.upper()),
        rejected("AS-R06", "a tool hash of 63 characters is rejected",
                 {"name": "a"}, tool_hash="a" * 63),
        rejected("AS-R07", "an empty tool name is rejected", {"name": "a"}, tool_name=""),
        rejected("AS-R08", "a newline in the tool name is rejected",
                 {"name": "a"}, tool_name="write\nnote"),
        rejected("AS-R09", "a tool name with a leading space is rejected",
                 {"name": "a"}, tool_name=" write_note"),
        rejected("AS-R10", "a newline in the target is rejected",
                 {"name": "a"}, binding="https://notes.example/write\n"),
        rejected("AS-R11", "an empty target string is rejected", {"name": "a"}, binding=""),
        rejected("AS-R12", "a target with a leading space is rejected",
                 {"name": "a"}, binding=" https://notes.example/write"),
        rejected("AS-R13", "expires_at equal to issued_at is rejected",
                 {"name": "a"}, expires_at=ISSUED),
        rejected("AS-R14", "expires_at before issued_at is rejected",
                 {"name": "a"}, expires_at=ISSUED - 1),
        rejected("AS-R15", "a window of %d seconds is rejected" % (MAX_TTL_SECONDS + 1),
                 {"name": "a"}, expires_at=ISSUED + MAX_TTL_SECONDS + 1),
        rejected("AS-R16", "issued_at true is rejected", {"name": "a"}, issued_at=True),
        rejected("AS-R17", "a newline in an argument is rejected", {"name": "a\nb"}),
        rejected("AS-R18", "a value 33 levels down is rejected", depth_bad),
        rejected("AS-R19", "an integer one past the largest accepted value",
                 {"amount": MAX_SAFE_INT + 1}),
        rejected("AS-R20", "a target of %d characters is rejected" % (MAX_BINDING_CHARS + 1),
                 {"name": "a"}, binding="h" * (MAX_BINDING_CHARS + 1)),
        rejected("AS-R21", "arguments over %d canonical bytes (%d x characters)"
                 % (MAX_ARGUMENT_BYTES, arg_count + 1), over_args),
        rejected("AS-R22", "a summary over %d bytes (%d m characters, %d character target)"
                 % (MAX_SUMMARY_BYTES, sum_count + 1, MAX_BINDING_CHARS),
                 sum_over, binding=long_binding),
        rejected("AS-R23", "a tool name of %d characters is rejected" % (MAX_NAME_CHARS + 1),
                 {"name": "a"}, tool_name="n" * (MAX_NAME_CHARS + 1)),
        rejected("AS-R24", "a tool hash that is not hex is rejected",
                 {"name": "a"}, tool_hash="g" * 64),
    ]
    checks = [
        check("AS-C01", "now equal to expires_at is accepted", "allow",
              now=expires_for(DEFAULT_TTL_SECONDS)),
        check("AS-C02", "now one second past expires_at is denied", "deny",
              "APPROVAL_EXPIRED", now=expires_for(DEFAULT_TTL_SECONDS) + 1),
        check("AS-C03", "now equal to issued_at is accepted", "allow", now=ISSUED),
        check("AS-C04", "now one second before issued_at is still accepted",
              "allow", now=ISSUED - 1),
        check("AS-C05", "a missing expires_at is denied", "deny",
              "APPROVAL_EXPIRY_MISSING", expires_at=None),
        check("AS-C06", "now true is a clock error", "deny", "CLOCK_ERROR", now=True),
        check("AS-C07", "now -1 is a clock error", "deny", "CLOCK_ERROR", now=-1),
        check("AS-C08", "a changed argument is a summary mismatch", "deny",
              "APPROVAL_SUMMARY_MISMATCH", arguments={"name": "b"}),
        check("AS-C09", "an uppercase summary hash is denied", "deny",
              "APPROVAL_SUMMARY_INVALID", summary_hash=None),  # filled after AS-001 exists
        check("AS-C10", "a different 64 character summary hash is a mismatch", "deny",
              "APPROVAL_SUMMARY_MISMATCH", summary_hash="0" * 64),
        check("AS-C11", "a missing summary hash is denied", "deny",
              "APPROVAL_SUMMARY_INVALID", summary_hash=None),
        check("AS-C12", "a changed target is a summary mismatch", "deny",
              "APPROVAL_SUMMARY_MISMATCH", binding="https://other.example/write"),
        check("AS-C13", "a float at the check is denied", "deny",
              "APPROVAL_SUMMARY_INVALID", arguments={"amount": 1.5}),
    ]
    by_id = {item["id"]: item for item in cases}
    for item in checks:
        if item["id"] == "AS-C09":
            item["summary_hash"] = by_id["AS-001"]["sha256"].upper()
        elif item["id"] == "AS-C11":
            item["summary_hash"] = None
        elif item["id"] == "AS-C05":
            item["expires_at"] = None

    doc = {
        "id": "approval-summary/1",
        "hash": "SHA-256",
        "encoding": "UTF-8",
        "default_ttl_seconds": DEFAULT_TTL_SECONDS,
        "max_ttl_seconds": MAX_TTL_SECONDS,
        "summary_bytes_max": MAX_SUMMARY_BYTES,
        "argument_bytes_max": MAX_ARGUMENT_BYTES,
        "binding_chars_max": MAX_BINDING_CHARS,
        "tool_hash_sample": "TP-001",
        "cases": cases,
        "rejected": rejected_cases,
        "checks": checks,
    }
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("wrote %s" % OUT)
    print("cases %d rejected %d checks %d" % (len(cases), len(rejected_cases), len(checks)))
    print("AS-001 summary:")
    print(cases[0]["summary"])
    print("AS-001 sha256:")
    print(cases[0]["sha256"])


if __name__ == "__main__":
    main()
