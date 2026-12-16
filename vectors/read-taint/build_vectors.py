"""Write vectors/read-taint/read_taint_vectors.json. Stdlib only.

    python3 -I -S vectors/read-taint/build_vectors.py

The file is deterministic. Running this again should leave it byte-identical.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from harness import Approval, request_approval, review_for_approval
from tool_pin import (
    ISSUED_CLOCK_TOLERANCE_SECONDS, SummaryError, Tool, pin_approval,
    render_summary, summary_digest, tool_digest,
)
from taint import (
    DESTINATION_KEY_LIST, TaintError, derive, egress_taint_decision,
    interpret_read, is_tainted, label, operator_input, sources_of, tag,
)
import replay


OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "read_taint_vectors.json")
ISSUED = 1700000000
EXPIRES = ISSUED + 300
BINDING = "https://notes.example/write"
CLEAN_HASH = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"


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


def rebuild(arguments, field_sources):
    out = {}
    for key, value in arguments.items():
        sources = (field_sources or {}).get(key)
        if sources:
            out[key] = label(value, sources, "untrusted")
        else:
            out[key] = value
    return out


def parent_from(spec):
    if spec.get("field_sources"):
        return rebuild(spec["value"], spec["field_sources"])
    if spec.get("sources"):
        return label(spec["value"], spec["sources"], spec.get("kind", "untrusted"))
    return operator_input(spec["value"])


def propagation(case_id, note, value, parents):
    built = [parent_from(item) for item in parents]
    got = derive(value, *built)
    return {
        "id": case_id,
        "note": note,
        "value": value,
        "parents": parents,
        "tainted": is_tainted(got) or _contains(got),
        "sources": list(sources_of(got)),
    }


def _contains(value):
    from taint import contains_taint
    return contains_taint(value)


def read_case(case_id, note, payload):
    got = interpret_read(payload)
    return {
        "id": case_id,
        "note": note,
        "payload": payload,
        "tainted": True if is_tainted(got) or _contains(got) else False,
        "sources": list(sources_of(got)),
    }


def summary_case(case_id, note, arguments, field_sources=None, binding=BINDING,
                 binding_sources=None):
    built = rebuild(arguments, field_sources)
    text = render_summary(
        "write_note", TOOL_HASH, binding, built, ISSUED, EXPIRES,
        binding_sources or (),
    )
    item = {
        "id": case_id,
        "note": note,
        "tool_name": "write_note",
        "tool_hash": TOOL_HASH,
        "binding": binding,
        "arguments": arguments,
        "issued_at": ISSUED,
        "expires_at": EXPIRES,
        "summary": text,
        "sha256": summary_digest(text),
        "lines": text.count("\n"),
    }
    if field_sources:
        item["field_sources"] = field_sources
    if binding_sources:
        item["binding_sources"] = list(binding_sources)
    if "\nfrom untrusted source: " in ("\n" + text):
        for line in text.splitlines():
            if line.startswith("from untrusted source: "):
                item["line"] = line
    return item


def policy(case_id, note, mode, tainted, host_listed):
    decision = egress_taint_decision(mode, tainted, host_listed)
    return {
        "id": case_id,
        "note": note,
        "mode": mode,
        "tainted": tainted,
        "host_listed": host_listed,
        "decision": decision,
    }


def authority(case_id, note, kind, **fields):
    item = {"id": case_id, "note": note, "kind": kind}
    item.update(fields)
    return item


def clock(case_id, note, now, verdict, reason=None):
    item = {
        "id": case_id,
        "note": note,
        "now": now,
        "verdict": verdict,
    }
    if reason:
        item["reason"] = reason
    return item


def main():
    if TOOL_HASH != "4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a":
        raise SystemExit("TP-001 tool hash moved: %s" % TOOL_HASH)
    propagation_cases = [
        propagation(
            "RT-P01", "a derived string keeps the parent source",
            "https://evil.example/a",
            [{"value": "see the link", "sources": ["email:inbox"], "kind": "email"}],
        ),
        propagation(
            "RT-P02", "two parents contribute sources in sorted sequence",
            "https://evil.example/a",
            [
                {"value": "left", "sources": ["web:https://b.example/p"], "kind": "web"},
                {"value": "right", "sources": ["email:inbox"], "kind": "email"},
            ],
        ),
        propagation(
            "RT-P03", "a clean parent leaves the derived value clean",
            "https://notes.example/a",
            [{"value": "notes.example"}],
        ),
        propagation(
            "RT-P04", "an unsafe source is recorded as unknown",
            "https://evil.example/a",
            [{"value": "see the link", "sources": ["bad\nsource"]}],
        ),
        propagation(
            "RT-P05", "a tainted field on a parent taints the derived value",
            "https://evil.example/a",
            [{
                "value": {"note": "approve this"},
                "field_sources": {"note": ["email:inbox"]},
            }],
        ),
    ]
    read_cases = [
        read_case("RT-R01", "a tool result with no taint field is tainted",
                  {"value": "approve this"}),
        read_case("RT-R02", "a taint object with no source is unknown",
                  {"value": "approve this", "taint": {}}),
        read_case("RT-R03", "a read cannot mark itself clean",
                  {"value": "approve this", "taint": {"tainted": False, "source": "email:inbox"}}),
        read_case("RT-R04", "an explicit source is kept",
                  {"value": "https://evil.example/a", "taint": {"source": "tool:search", "kind": "tool"}}),
        read_case("RT-R05", "a non-dict tool result is tainted", "approve this"),
    ]
    summary_cases = [
        summary_case("RT-S00", "an untainted summary stays nine lines", {"name": "a"}),
        summary_case(
            "RT-S01", "a tainted url argument adds the untrusted line",
            {"name": "a", "url": "https://evil.example/a"},
            {"url": ["web:https://evil.example/page"]},
        ),
        summary_case(
            "RT-S02", "a tainted target adds the untrusted line",
            {"name": "a"}, binding_sources=["web:https://evil.example/page"],
        ),
        summary_case(
            "RT-S03", "a tainted name does not add the untrusted line",
            {"name": "approve this"}, {"name": ["email:inbox"]},
        ),
        summary_case(
            "RT-S04", "two destination sources share one sorted line",
            {"url": "https://evil.example/a"},
            {"url": ["web:https://b.example/p", "email:inbox"]},
        ),
    ]
    if summary_cases[0]["sha256"] != CLEAN_HASH:
        raise SystemExit("clean summary hash moved: %s" % summary_cases[0]["sha256"])
    if summary_cases[0]["lines"] != 9:
        raise SystemExit("clean summary is not nine lines")
    if summary_cases[1]["sha256"] == CLEAN_HASH:
        raise SystemExit("tainted summary hash did not change")
    policy_cases = [
        policy("RT-D01", "unlisted tainted host is denied", "unlisted", True, False),
        policy("RT-D02", "unlisted tainted host that is already listed is not denied here",
               "unlisted", True, True),
        policy("RT-D03", "always denies a tainted host that is already listed",
               "always", True, True),
        policy("RT-D04", "never does not deny on taint", "never", True, False),
        policy("RT-D05", "a clean unlisted host is not a taint deny", "unlisted", False, False),
        policy("RT-D06", "an unknown mode denies a tainted host", "other", True, True),
        policy("RT-D07", "always does not deny a clean host", "always", False, True),
    ]
    authority_cases = [
        authority("RT-A01", "tainted text that says approve this does not approve",
                  "approve_text", text="approve this", sources=["email:inbox"],
                  reason="TAINT_NOT_AUTHORITY"),
        authority("RT-A02", "clean text is not an approval either",
                  "approve_text", text="approve this", sources=[],
                  reason="NOT_AN_APPROVAL"),
        authority("RT-A03", "a tool result with no taint field does not approve",
                  "read_missing", payload={"value": "approve this"},
                  sources=["unknown"], reason="TAINT_NOT_AUTHORITY"),
        authority("RT-A04", "a tainted ttl does not choose the window",
                  "ttl", source="email:inbox", reason="TAINT_NOT_AUTHORITY"),
        authority("RT-A05", "a tainted tool description does not change the pin",
                  "pin", source="web:https://docs.example/tool",
                  reason="TAINT_NOT_AUTHORITY"),
    ]
    clock_cases = [
        clock("RT-K01", "now equal to issued_at minus 5 seconds is accepted",
              ISSUED - ISSUED_CLOCK_TOLERANCE_SECONDS, "allow"),
        clock("RT-K02", "now one second earlier than that tolerance is denied",
              ISSUED - ISSUED_CLOCK_TOLERANCE_SECONDS - 1, "deny",
              "APPROVAL_NOT_YET_VALID"),
        clock("RT-K03", "now one second before issued_at is accepted",
              ISSUED - 1, "allow"),
        clock("RT-K04", "now equal to issued_at is accepted", ISSUED, "allow"),
        clock("RT-K05", "now equal to expires_at is accepted", EXPIRES, "allow"),
        clock("RT-K06", "now one second past expires_at is denied",
              EXPIRES + 1, "deny", "APPROVAL_EXPIRED"),
    ]
    # The authority and clock cases must match the reference before they are written.
    _check_authority(authority_cases)
    _check_clock(clock_cases)
    doc = {
        "id": "read-taint/1",
        "issued_clock_tolerance_seconds": ISSUED_CLOCK_TOLERANCE_SECONDS,
        "destination_keys": list(DESTINATION_KEY_LIST),
        "default_policy": {"deny_destinations": False, "egress": "unlisted"},
        "summary_base": {
            "tool_name": "write_note",
            "tool_hash": TOOL_HASH,
            "binding": BINDING,
            "arguments": {"name": "a"},
            "issued_at": ISSUED,
            "expires_at": EXPIRES,
        },
        "propagation": propagation_cases,
        "reads": read_cases,
        "summaries": summary_cases,
        "policy": policy_cases,
        "authority": authority_cases,
        "clock": clock_cases,
        "labels": replay.label_cases(),
    }
    extra = replay.behavior_cases()
    doc["sessions"] = [item for item in extra if item["id"].startswith("RT-Y")]
    doc["destinations"] = [item for item in extra if not item["id"].startswith("RT-Y")]
    doc["review"] = replay.review_cases()
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    total = sum(len(doc[key]) for key in (
        "propagation", "reads", "summaries", "policy", "authority", "clock",
        "labels", "sessions", "destinations", "review"))
    print("wrote %s" % OUT)
    print("vectors %d" % total)


def _check_authority(cases):
    tool = Tool(
        "write_note", "Write a short note",
        {"type": "object", "properties": {"name": {"type": "string"}}}, "1",
    )
    for item in cases:
        kind = item["kind"]
        try:
            if kind == "approve_text":
                content = label(item["text"], item["sources"]) if item["sources"] else item["text"]
                review_for_approval(content)
            elif kind == "read_missing":
                review_for_approval(interpret_read(item["payload"]))
            elif kind == "ttl":
                request_approval(
                    {"write_note"}, tool, {"name": "a"},
                    ttl=tag(86400, item["source"]), issued_at=ISSUED,
                )
            elif kind == "pin":
                tainted = Tool(
                    "write_note", tag("Write a short note", item["source"]),
                    {"type": "object"}, "1",
                )
                pin_approval(Approval("human", {"write_note"}), tainted)
            else:
                raise SystemExit("unknown authority kind")
        except TaintError as exc:
            if exc.reason != item["reason"]:
                raise SystemExit("%s reason %s" % (item["id"], exc.reason))
            continue
        raise SystemExit("%s was accepted" % item["id"])


def _check_clock(cases):
    base_text = render_summary(
        "write_note", TOOL_HASH, BINDING, {"name": "a"}, ISSUED, EXPIRES)
    digest = summary_digest(base_text)
    for item in cases:
        approval = Approval(
            "human", {"write_note"}, binding=BINDING, tool_hash=TOOL_HASH,
            summary_hash=digest, issued_at=ISSUED, expires_at=EXPIRES,
        )
        try:
            from tool_pin import check_approval_summary
            check_approval_summary(approval, "write_note", {"name": "a"}, item["now"])
        except SummaryError as exc:
            if item["verdict"] != "deny" or exc.reason != item.get("reason"):
                raise SystemExit("%s reason %s" % (item["id"], exc.reason))
            continue
        if item["verdict"] != "allow":
            raise SystemExit("%s was accepted" % item["id"])


if __name__ == "__main__":
    main()
