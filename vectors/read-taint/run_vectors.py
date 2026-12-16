"""Recompute read-taint/1 vectors. Stdlib only.

    python3 -I -S vectors/read-taint/run_vectors.py

Another implementation can read read_taint_vectors.json and check the same
sources, the same summary text, and the same allow or deny. This runner
checks the reference against that file.
"""
import hashlib
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from harness import Approval, request_approval, review_for_approval
from tool_pin import SummaryError, Tool, check_approval_summary, pin_approval
from tool_pin import render_summary, summary_digest
from taint import (
    DESTINATION_KEYS, TaintError, derive, egress_taint_decision, interpret_read,
    is_tainted, label, operator_input, sources_of, tag,
)
import replay


HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(HERE, "read_taint_vectors.json")
CLEAN_HASH = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"


def fail(message):
    print("FAIL " + message)
    return False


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


def contains(value):
    from taint import contains_taint
    return contains_taint(value)


def check_propagation(item):
    case_id = item["id"]
    got = derive(item["value"], *[parent_from(parent) for parent in item["parents"]])
    tainted = is_tainted(got) or contains(got)
    if tainted != item["tainted"] or list(sources_of(got)) != item["sources"]:
        return fail("%s sources %s" % (case_id, list(sources_of(got))))
    print("PASS " + case_id)
    return True


def check_read(item):
    case_id = item["id"]
    got = interpret_read(item["payload"])
    tainted = is_tainted(got) or contains(got)
    if tainted != item["tainted"] or list(sources_of(got)) != item["sources"]:
        return fail("%s sources %s" % (case_id, list(sources_of(got))))
    print("PASS " + case_id)
    return True


def check_summary(item):
    case_id = item["id"]
    arguments = rebuild(item["arguments"], item.get("field_sources"))
    try:
        text = render_summary(
            item["tool_name"], item["tool_hash"], item["binding"], arguments,
            item["issued_at"], item["expires_at"], item.get("binding_sources") or (),
        )
    except SummaryError as exc:
        return fail("%s raised %s" % (case_id, exc.reason))
    digest = summary_digest(text)
    hashed = hashlib.sha256(item["summary"].encode("utf-8")).hexdigest()
    if text != item["summary"] or digest != item["sha256"] or hashed != item["sha256"]:
        return fail("%s summary mismatch" % case_id)
    if text.count("\n") != item["lines"] or not text.endswith("\n"):
        return fail("%s line count" % case_id)
    line = item.get("line")
    if line is None:
        if "from untrusted source:" in text:
            return fail("%s added an untrusted line" % case_id)
    elif line not in text.splitlines():
        return fail("%s missing line" % case_id)
    if case_id == "RT-S00" and item["sha256"] != CLEAN_HASH:
        return fail("RT-S00 moved the untainted summary hash")
    if case_id == "RT-S03" and item["sha256"] != _peer_hash(item):
        return fail("RT-S03 changed the hash of a non-destination field")
    print("PASS " + case_id)
    return True


def _peer_hash(item):
    """The hash of the same arguments with the taint label removed."""
    text = render_summary(
        item["tool_name"], item["tool_hash"], item["binding"], item["arguments"],
        item["issued_at"], item["expires_at"],
    )
    return summary_digest(text)


def check_policy(item):
    case_id = item["id"]
    decision = egress_taint_decision(item["mode"], item["tainted"], item["host_listed"])
    if decision != item["decision"]:
        return fail("%s decision %s" % (case_id, decision))
    print("PASS " + case_id)
    return True


def check_authority(item):
    case_id = item["id"]
    tool = Tool(
        "write_note", "Write a short note",
        {"type": "object", "properties": {"name": {"type": "string"}}}, "1",
    )
    try:
        kind = item["kind"]
        if kind == "approve_text":
            content = label(item["text"], item["sources"]) if item["sources"] else item["text"]
            review_for_approval(content)
        elif kind == "read_missing":
            got = interpret_read(item["payload"])
            if list(sources_of(got)) != item["sources"]:
                return fail("%s sources" % case_id)
            review_for_approval(got)
        elif kind == "ttl":
            request_approval(
                {"write_note"}, tool, {"name": "a"},
                ttl=tag(86400, item["source"]), issued_at=1700000000,
            )
        elif kind == "pin":
            tainted = Tool(
                "write_note", tag("Write a short note", item["source"]),
                {"type": "object"}, "1",
            )
            pin_approval(Approval("human", {"write_note"}), tainted)
        else:
            return fail("%s kind" % case_id)
    except TaintError as exc:
        if exc.reason != item["reason"]:
            return fail("%s reason %s" % (case_id, exc.reason))
        print("PASS " + case_id)
        return True
    return fail("%s was accepted" % case_id)


def check_clock(item, base):
    case_id = item["id"]
    text = render_summary(
        base["tool_name"], base["tool_hash"], base["binding"], base["arguments"],
        base["issued_at"], base["expires_at"],
    )
    approval = Approval(
        "human", {"write_note"}, binding=base["binding"], tool_hash=base["tool_hash"],
        summary_hash=summary_digest(text), issued_at=base["issued_at"],
        expires_at=base["expires_at"],
    )
    try:
        check_approval_summary(
            approval, base["tool_name"], base["arguments"], item["now"])
    except SummaryError as exc:
        if item["verdict"] != "deny" or exc.reason != item.get("reason"):
            return fail("%s reason %s" % (case_id, exc.reason))
        print("PASS " + case_id)
        return True
    if item["verdict"] != "allow":
        return fail("%s was accepted" % case_id)
    print("PASS " + case_id)
    return True


def main():
    with open(PATH, encoding="utf-8") as handle:
        doc = json.load(handle)
    if doc.get("id") != "read-taint/1":
        print("FAIL profile id")
        return 1
    if doc.get("issued_clock_tolerance_seconds") != 5:
        print("FAIL tolerance")
        return 1
    if doc.get("default_policy") != {"deny_destinations": False, "egress": "unlisted"}:
        print("FAIL default policy")
        return 1
    if set(doc.get("destination_keys") or []) != set(DESTINATION_KEYS):
        print("FAIL destination keys")
        return 1
    passed = 0
    total = 0
    for item in doc["propagation"]:
        total += 1
        passed += int(check_propagation(item))
    for item in doc["reads"]:
        total += 1
        passed += int(check_read(item))
    for item in doc["summaries"]:
        total += 1
        passed += int(check_summary(item))
    for item in doc["policy"]:
        total += 1
        passed += int(check_policy(item))
    for item in doc["authority"]:
        total += 1
        passed += int(check_authority(item))
    for item in doc["clock"]:
        total += 1
        passed += int(check_clock(item, doc["summary_base"]))
    for item in doc["labels"]:
        total += 1
        passed += int(replay.check_label(item))
    for item in doc["sessions"]:
        total += 1
        passed += int(replay.check_behavior(item))
    for item in doc["destinations"]:
        total += 1
        passed += int(replay.check_behavior(item))
    for item in doc.get("review") or []:
        total += 1
        passed += int(replay.check_behavior(item))
    print("read-taint vectors: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
