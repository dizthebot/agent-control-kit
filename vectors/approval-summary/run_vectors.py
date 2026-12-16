"""Recompute approval-summary/1 vectors. Stdlib only.

    python3 -I -S vectors/approval-summary/run_vectors.py

Another implementation can read approval_summary_vectors.json and check the
same summary text, the same SHA-256, and the same expiry verdicts. This
runner checks the reference against that file.
"""
import hashlib
import json
import os
import sys

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from harness import Approval
from tool_pin import SummaryError, render_summary, summary_digest, check_approval_summary


HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(HERE, "approval_summary_vectors.json")


def fail(message):
    print("FAIL " + message)
    return False


def check_case(item, by_id):
    case_id = item["id"]
    try:
        text = render_summary(
            item["tool_name"], item["tool_hash"], item["binding"], item["arguments"],
            item["issued_at"], item["expires_at"],
        )
        digest = summary_digest(text)
    except SummaryError as exc:
        return fail("%s raised %s" % (case_id, exc.reason))
    if text != item["summary"]:
        return fail("%s summary mismatch" % case_id)
    hashed = hashlib.sha256(item["summary"].encode("utf-8")).hexdigest()
    if hashed != item["sha256"] or digest != item["sha256"]:
        return fail("%s sha256 mismatch" % case_id)
    if item["expires_at"] != item["issued_at"] + item["ttl_seconds"]:
        return fail("%s expiry is not issued_at plus ttl" % case_id)
    if text.count("\n") != 9 or not text.endswith("\n"):
        return fail("%s is not nine lines" % case_id)
    if "equal_to" in item and by_id[item["equal_to"]]["sha256"] != item["sha256"]:
        return fail("%s does not match %s" % (case_id, item["equal_to"]))
    if "equal_to" in item and by_id[item["equal_to"]]["summary"] != item["summary"]:
        return fail("%s summary does not match %s" % (case_id, item["equal_to"]))
    if "differs_from" in item and by_id[item["differs_from"]]["sha256"] == item["sha256"]:
        return fail("%s unexpectedly matches %s" % (case_id, item["differs_from"]))
    if not structural(case_id, text):
        return False
    print("PASS " + case_id)
    return True


def structural(case_id, text):
    if case_id == "AS-005":
        if "Target: (none)" not in text:
            return fail("AS-005 hid a missing target")
    if case_id == "AS-006":
        if "Amount: 2" not in text or "Count: 4" not in text:
            return fail("AS-006 dropped amount or count")
    if case_id == "AS-007":
        if 'Amount: "2"' not in text:
            return fail("AS-007 rewrote a string amount as an integer")
    if case_id == "AS-008":
        if "café" not in text or "\\u00e9" in text:
            return fail("AS-008 escaped café")
    if case_id == "AS-010":
        if '["b","a"]' not in text:
            return fail("AS-010 rewrote the array sequence")
    if case_id == "AS-011":
        if "Arguments: (none)" not in text or "Arguments: {}" in text:
            return fail("AS-011 did not spell an empty argument list as (none)")
    if case_id == "AS-017":
        if "true" not in text:
            return fail("AS-017 rewrote true")
    if case_id == "AS-018":
        if "Amount: 0" not in text or "Amount: (none)" in text:
            return fail("AS-018 treated 0 as a missing amount")
    if case_id == "AS-019":
        if "a/b" not in text or "\\/" in text:
            return fail("AS-019 escaped a solidus")
    if case_id == "AS-020":
        if 'say \\"hi\\"' not in text:
            return fail("AS-020 quotation mark was not escaped")
    return True


def check_rejected(item):
    case_id = item["id"]
    try:
        render_summary(
            item["tool_name"], item["tool_hash"], item["binding"], item["arguments"],
            item["issued_at"], item["expires_at"],
        )
    except SummaryError as exc:
        if exc.reason != item["reason"]:
            return fail("%s reason %s" % (case_id, exc.reason))
        print("PASS " + case_id)
        return True
    return fail("%s was accepted" % case_id)


def approval_for(case, item):
    summary_hash = item["summary_hash"] if "summary_hash" in item else case["sha256"]
    expires_at = item["expires_at"] if "expires_at" in item else case["expires_at"]
    binding = item["binding"] if "binding" in item else case["binding"]
    return Approval(
        "human", {"write_note"},
        binding=binding,
        tool_hash=case["tool_hash"],
        summary_hash=summary_hash,
        issued_at=case["issued_at"],
        expires_at=expires_at,
    )


def check_verdict(item, by_id):
    case_id = item["id"]
    case = by_id[item["base"]]
    arguments = item["arguments"] if "arguments" in item else case["arguments"]
    action = item["tool_name"] if "tool_name" in item else case["tool_name"]
    approval = approval_for(case, item)
    try:
        check_approval_summary(approval, action, arguments, item["now"])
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
    if doc.get("id") != "approval-summary/1":
        print("FAIL profile id")
        return 1
    if doc.get("default_ttl_seconds") != 300 or doc.get("max_ttl_seconds") != 86400:
        print("FAIL ttl profile")
        return 1
    by_id = {item["id"]: item for item in doc["cases"]}
    passed = 0
    total = 0
    for item in doc["cases"]:
        total += 1
        passed += int(check_case(item, by_id))
    for item in doc["rejected"]:
        total += 1
        passed += int(check_rejected(item))
    for item in doc["checks"]:
        total += 1
        passed += int(check_verdict(item, by_id))
    print("approval-summary vectors: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
