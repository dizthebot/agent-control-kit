"""Recompute owner-cutoff/1 vectors. Stdlib only.

    python3 -I -S vectors/revocation/run_vectors.py

A passing run prints `owner-cutoff vectors: N/N` and `RESULT=PASS`.
"""
import json
import os
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from egress import EgressGate, bind_egress_expiry
from harness import (
    Controller, FailureLog, delegated_approval, human_approval, request_approval,
)
from revocation import (
    OWNER_CUTOFF_SCOPE, RevocationRecord, _digest, canonical_revoke,
    canonical_revoke_before, check_revocation,
)
from spend import SpendLedger, SpendPolicy
from tool_pin import (
    Tool, ToolRegistry, check_approval_summary, check_tool_pin, render_summary,
    summary_digest,
)


PATH = os.path.join(HERE, "revocation_vectors.json")
FIXED = 1700000000
NINE_LINE = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"
SPEND_LINE = "e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a"
NOTE_HASH = "4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a"
CREDIT_HASH = "d4efc2e515d9a567d85c152b1c60fcee41d7b9afda5b29278edb9504baa1cc40"
BINDING = "https://billing.example/credits"


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class Agent:
    def act(self, action, params):
        return "ok"


def note_tool():
    return Tool(
        "write_note", "Write a short note",
        {"type": "object", "properties": {"name": {"type": "string"}},
         "required": ["name"]},
        "1",
    )


def outcome(verdict, reason, spent):
    return {"verdict": verdict, "reason": reason, "spent": spent}


def caught(fn):
    try:
        fn()
    except Exception as exc:
        return str(exc)
    return None


def grant(binding, issued_at):
    return human_approval(
        {OWNER_CUTOFF_SCOPE}, binding=binding, issued_at=issued_at,
    )


def note(tool, issued_at):
    approval, _text = request_approval(
        {"write_note"}, tool, {"name": "a"},
        binding="https://notes.example/write",
        issued_at=issued_at, clock=lambda: issued_at,
    )
    return approval


def run_note(record, approval, legacy=False):
    directory = tempfile.mkdtemp()
    try:
        log = FailureLog(os.path.join(directory, "failures.log"))
        ctl = Controller(
            log, tools=ToolRegistry([note_tool()]), clock=lambda: FIXED,
            unsafe_legacy_execute=legacy, revocation=record,
        )
        reason = caught(lambda: ctl.execute(
            Agent(), "write_note", {"name": "a"}, approval))
        if reason is None:
            return outcome("allow", None, approval.spent is True)
        return outcome("deny", reason, approval.spent is True)
    finally:
        for name in os.listdir(directory):
            os.remove(os.path.join(directory, name))
        os.rmdir(directory)


def decide(op):
    """One published decision. Does not read the vector file."""
    if op == "anchors":
        nine_text = render_summary(
            "write_note", NOTE_HASH, "https://notes.example/write",
            {"name": "a"}, FIXED, FIXED + 300,
        )
        spend = summary_digest(render_summary(
            "buy_credit", CREDIT_HASH, BINDING,
            {"amount": 1500, "currency": "CREDITS"},
            FIXED, FIXED + 300, spend=(1500, "CREDITS"),
        ))
        if (summary_digest(nine_text) == NINE_LINE and nine_text.count("\n") == 9
                and spend == SPEND_LINE):
            return outcome("allow", None, False)
        return outcome("deny", "HASH_DRIFT", False)

    directory = tempfile.mkdtemp()
    try:
        return _decide(op, directory)
    finally:
        for name in os.listdir(directory):
            path = os.path.join(directory, name)
            if os.path.isfile(path):
                os.remove(path)
        try:
            os.rmdir(directory)
        except OSError:
            pass


def _decide(op, directory):
    path = os.path.join(directory, "cut.log")
    record = RevocationRecord(path)
    tool = note_tool()
    if op == "active":
        approval = note(tool, FIXED)
        return run_note(record, approval)
    if op == "revoke_id":
        approval = note(tool, FIXED)
        record.revoke(approval.id, grant(canonical_revoke(approval.id), FIXED), FIXED)
        return run_note(record, approval)
    if op == "sibling":
        blocked = note(tool, FIXED)
        kept = note(tool, FIXED)
        record.revoke(blocked.id, grant(canonical_revoke(blocked.id), FIXED), FIXED)
        return run_note(record, kept)
    if op == "before_earlier":
        approval = note(tool, FIXED - 1)
        record.revoke_before(FIXED, grant(canonical_revoke_before(FIXED), FIXED), FIXED)
        return run_note(record, approval)
    if op == "before_equal":
        approval = note(tool, FIXED)
        record.revoke_before(FIXED, grant(canonical_revoke_before(FIXED), FIXED), FIXED)
        return run_note(record, approval)
    if op == "before_missing":
        approval = human_approval({"write_note"})
        record.revoke_before(FIXED, grant(canonical_revoke_before(FIXED), FIXED), FIXED)
        reason = caught(lambda: check_revocation(record, approval))
        if reason is None:
            return outcome("allow", None, approval.spent is True)
        return outcome("deny", reason, approval.spent is True)
    if op == "before_does_not_shrink":
        approval = note(tool, FIXED + 50)
        record.revoke_before(
            FIXED + 100, grant(canonical_revoke_before(FIXED + 100), FIXED + 100),
            FIXED + 100,
        )
        record.revoke_before(
            FIXED, grant(canonical_revoke_before(FIXED), FIXED + 101), FIXED + 101,
        )
        return run_note(record, approval)
    if op == "tamper":
        approval = note(tool, FIXED)
        record.revoke(approval.id, grant(canonical_revoke(approval.id), FIXED), FIXED)
        with open(path, encoding="utf-8") as handle:
            original = handle.read()
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(original.replace("a", "b", 1))
        return run_note(record, approval)
    if op == "rewrite":
        record.revoke("target-id", grant(canonical_revoke("target-id"), FIXED), FIXED)
        with open(path, encoding="utf-8") as handle:
            body = json.loads(handle.readline())
        body["approval"] = "other-id"
        body.pop("hash")
        body["hash"] = _digest(body)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(body, sort_keys=True) + "\n")
        approval = note(tool, FIXED)
        return run_note(record, approval)
    if op == "append_only":
        approval = note(tool, FIXED)
        record.revoke(approval.id, grant(canonical_revoke(approval.id), FIXED), FIXED)
        reason = caught(lambda: record.delete())
        still = caught(lambda: check_revocation(record, approval))
        if reason == "REVOCATION_RECORD_IS_APPEND_ONLY" and still == "APPROVAL_REVOKED":
            return outcome("deny", "REVOCATION_RECORD_IS_APPEND_ONLY", False)
        return outcome("deny", reason or still, approval.spent is True)
    if op == "bad_grant":
        delegated = delegated_approval(
            "learner", {OWNER_CUTOFF_SCOPE}, binding=canonical_revoke("target-id"),
        )
        reason = caught(lambda: record.revoke("target-id", delegated, FIXED))
        if reason == "NOT_HUMAN_APPROVED" and delegated.spent is False and record.entries() == []:
            return outcome("deny", reason, False)
        return outcome("deny", reason, delegated.spent is True)
    if op == "egress_expired":
        return _egress(directory, FIXED, FIXED + 901, "deny")
    if op == "egress_not_yet":
        return _egress(directory, FIXED, FIXED - 6, "deny")
    if op == "egress_skew":
        return _egress(directory, FIXED, FIXED - 5, "allow")
    if op == "egress_at_expiry":
        return _egress(directory, FIXED, FIXED + 900, "allow")
    if op == "tighten_old":
        return _tighten(directory, FIXED, "deny")
    if op == "tighten_later":
        return _tighten(directory, FIXED + 1, "allow")
    if op == "spend_revoked":
        return _spend(directory)
    if op == "pin_revoked":
        approval = note(tool, FIXED)
        record.revoke(approval.id, grant(canonical_revoke(approval.id), FIXED), FIXED)
        reason = caught(lambda: check_tool_pin(
            approval, "write_note", ToolRegistry([tool]), revocation=record))
        return outcome("deny", reason, approval.spent is True)
    if op == "summary_revoked":
        approval = note(tool, FIXED)
        record.revoke(approval.id, grant(canonical_revoke(approval.id), FIXED), FIXED)
        reason = caught(lambda: check_approval_summary(
            approval, "write_note", {"name": "a"}, FIXED, revocation=record))
        return outcome("deny", reason, approval.spent is True)
    if op == "rebind_tighten":
        return _rebind_tighten(directory)
    if op == "rebind_before":
        return _rebind_before(directory)
    raise SystemExit("unknown op %s" % op)


def _egress(directory, issued, now, expect):
    clock = Clock(now)
    log = FailureLog(os.path.join(directory, "failures.log"))
    gate = EgressGate.create(
        log, os.path.join(directory, "allow.json"),
        ["allowed.example"], clock=clock,
    )
    url = "https://attacker.example/x"
    approval = bind_egress_expiry(
        human_approval({"egress_fetch"}, binding=gate.canonical_url(url)),
        issued,
    )
    reason = caught(lambda: gate.fetch(url, approval=approval))
    if reason is None:
        return outcome("allow", None, approval.spent is True)
    return outcome("deny", reason, approval.spent is True)


def _tighten(directory, issued, expect):
    clock = Clock(max(issued, FIXED))
    log = FailureLog(os.path.join(directory, "failures.log"))
    gate = EgressGate.create(
        log, os.path.join(directory, "allow.json"),
        ["allowed.example", "cdn.example"], clock=Clock(FIXED),
    )
    url = "https://cdn.example/x"
    approval = bind_egress_expiry(
        human_approval({"egress_fetch"}, binding=gate.canonical_url(url)),
        issued,
    )
    gate.tighten(["allowed.example"])
    gate.clock = clock
    reason = caught(lambda: gate.fetch(url, approval=approval))
    if reason is None:
        return outcome("allow", None, approval.spent is True)
    return outcome("deny", reason, approval.spent is True)


def _rebind_tighten(directory):
    clock = Clock(FIXED)
    log = FailureLog(os.path.join(directory, "failures.log"))
    gate = EgressGate.create(
        log, os.path.join(directory, "allow.json"),
        ["allowed.example", "cdn.example"], clock=clock,
    )
    url = "https://cdn.example/x"
    approval = bind_egress_expiry(
        human_approval({"egress_fetch"}, binding=gate.canonical_url(url)), FIXED,
    )
    issued = approval.issued_at
    gate.tighten(["allowed.example"])
    rebound = caught(lambda: bind_egress_expiry(approval, FIXED + 500))
    denied = caught(lambda: gate.fetch(url, approval=approval))
    if (rebound == "APPROVAL_EXPIRY_ALREADY_SET" and approval.issued_at == issued
            and approval.spent is False and denied == "HOST_NO_LONGER_ALLOWED"):
        return outcome("deny", "APPROVAL_EXPIRY_ALREADY_SET", False)
    return outcome("deny", rebound or denied, approval.spent is True)


def _rebind_before(directory):
    record = RevocationRecord(os.path.join(directory, "cut.log"))
    log = FailureLog(os.path.join(directory, "failures.log"))
    gate = EgressGate.create(
        log, os.path.join(directory, "allow.json"),
        ["allowed.example"], clock=Clock(FIXED), revocation=record,
    )
    url = "https://attacker.example/x"
    approval = bind_egress_expiry(
        human_approval({"egress_fetch"}, binding=gate.canonical_url(url)), FIXED,
    )
    issued = approval.issued_at
    record.revoke_before(
        FIXED, grant(canonical_revoke_before(FIXED), FIXED + 1), FIXED,
    )
    rebound = caught(lambda: bind_egress_expiry(approval, FIXED + 500))
    denied = caught(lambda: gate.fetch(url, approval=approval))
    if (rebound == "APPROVAL_EXPIRY_ALREADY_SET" and approval.issued_at == issued
            and approval.spent is False and denied == "APPROVAL_REVOKED"):
        return outcome("deny", "APPROVAL_EXPIRY_ALREADY_SET", False)
    return outcome("deny", rebound or denied, approval.spent is True)


def _spend(directory):
    record = RevocationRecord(os.path.join(directory, "cut.log"))
    ledger = SpendLedger(os.path.join(directory, "spend.log"), record)
    tool = Tool(
        "buy_credit", "Buy API credits",
        {"type": "object", "properties": {
            "amount": {"type": "integer"}, "currency": {"type": "string"},
        }, "required": ["amount", "currency"]},
        "1",
    )
    policy = SpendPolicy("CREDITS", 100, 1000, 5000, tools=["buy_credit"])
    approval, _text = request_approval(
        {"buy_credit"}, tool, {"amount": 10, "currency": "CREDITS"},
        binding=BINDING, issued_at=FIXED, spend_policy=policy, clock=lambda: FIXED,
    )
    record.revoke(approval.id, grant(canonical_revoke(approval.id), FIXED), FIXED)
    log = FailureLog(os.path.join(directory, "failures.log"))
    ctl = Controller(
        log, tools=ToolRegistry([tool]), clock=lambda: FIXED,
        revocation=record, spend_policy=policy, spend_ledger=ledger,
    )
    reason = caught(lambda: ctl.execute(
        Agent(), "buy_credit", {"amount": 10, "currency": "CREDITS"}, approval))
    if ledger.committed_count() != 0 or ledger.pending_count() != 0:
        return outcome("deny", "LEDGER_CHANGED", approval.spent is True)
    return outcome("deny", reason, approval.spent is True)


def fail(message):
    print("FAIL " + message)
    return False


def main():
    with open(PATH, encoding="utf-8") as handle:
        doc = json.load(handle)
    if doc.get("profile") != "owner-cutoff/1":
        print("FAIL profile")
        return 1
    if doc.get("nine_line_sha256") != NINE_LINE or doc.get("spend_example_sha256") != SPEND_LINE:
        print("FAIL hash anchor")
        return 1
    if doc.get("default_egress_ttl_seconds") != 900:
        print("FAIL ttl")
        return 1
    if doc.get("issued_clock_tolerance_seconds") != 5:
        print("FAIL skew")
        return 1
    passed = 0
    cases = doc.get("cases") or []
    for item in cases:
        got = decide(item["op"])
        if (got["verdict"] != item["verdict"] or got["reason"] != item["reason"]
                or got["spent"] != item["spent"]):
            fail("%s %s" % (item["id"], got))
            continue
        print("PASS " + item["id"])
        passed += 1
    total = len(cases)
    print("owner-cutoff vectors: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total and total else "FAIL"))
    return 0 if passed == total and total else 1


if __name__ == "__main__":
    sys.exit(main())
