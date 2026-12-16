"""Owner cut-off checks. Stdlib only. No network.

    python3 -I -S run_revocation.py

Prints PASS or FAIL per check, then RESULT=PASS or RESULT=FAIL.
"""
import json
import os
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from egress import (
    DEFAULT_EGRESS_TTL_SECONDS, EgressGate, bind_egress_expiry,
)
from harness import (
    Blocked, Controller, FailureLog, delegated_approval, human_approval,
    request_approval,
)
from revocation import (
    APPROVAL_REVOKED, OWNER_CUTOFF_SCOPE, REVOCATION_RECORD_INVALID,
    REVOCATION_RECORD_IS_APPEND_ONLY, RevocationError, RevocationRecord,
    _digest, canonical_revoke, canonical_revoke_before, check_revocation,
)
from spend import SpendLedger, SpendPolicy
from taint import TaintError, tag
from tool_pin import (
    SummaryError, Tool, ToolPinError, ToolRegistry, check_approval_summary,
    check_tool_pin, render_summary, summary_digest, tool_digest,
)


FIXED = 1700000000
NINE_LINE = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"
SPEND_LINE = "e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a"
NOTE_HASH = "4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a"
BINDING = "https://billing.example/credits"


def raises(fn):
    try:
        fn()
    except (Blocked, RevocationError, TaintError, ToolPinError, SummaryError) as exc:
        return str(exc)
    except Exception as exc:
        return str(exc)
    return None


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class Agent:
    def __init__(self):
        self.calls = 0

    def act(self, action, params):
        self.calls += 1
        return "ok"


def note_tool():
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


def credit_tool():
    return Tool(
        "buy_credit",
        "Buy API credits",
        {
            "type": "object",
            "properties": {
                "amount": {"type": "integer"},
                "currency": {"type": "string"},
            },
            "required": ["amount", "currency"],
        },
        "1",
    )


def grant_for(binding, issued_at=None):
    return human_approval(
        {OWNER_CUTOFF_SCOPE}, binding=binding, issued_at=issued_at,
    )


def approve_note(tool, issued_at=FIXED):
    return request_approval(
        {"write_note"}, tool, {"name": "a"},
        binding="https://notes.example/write",
        issued_at=issued_at, clock=lambda: issued_at,
    )


def controller(directory, record, tool, legacy=False, policy=None, ledger=None):
    log = FailureLog(os.path.join(directory, "failures.log"))
    tools = [tool]
    if policy is not None:
        tools.append(credit_tool())
    return Controller(
        log, tools=ToolRegistry(tools), clock=lambda: FIXED,
        unsafe_legacy_execute=legacy, revocation=record,
        spend_policy=policy, spend_ledger=ledger,
    )


TESTS = []


def add(name, fn):
    TESTS.append((name, fn))


def test_issued_then_cutoff_is_denied_and_not_spent():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        tool = note_tool()
        ctl = controller(directory, record, tool)
        approval, _text = approve_note(tool)
        ran = ctl.execute(Agent(), "write_note", {"name": "a"}, approval)
        other, _text = approve_note(tool)
        grant = grant_for(canonical_revoke(other.id), FIXED)
        record.revoke(other.id, grant, FIXED)
        reason = raises(lambda: ctl.execute(
            Agent(), "write_note", {"name": "a"}, other))
        return (ran == "ok" and approval.spent is True
                and reason == APPROVAL_REVOKED and other.spent is False
                and grant.spent is True)


add("an approval issued then cut off is denied and not spent", test_issued_then_cutoff_is_denied_and_not_spent)


def test_revoke_before_boundary():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        tool = note_tool()
        ctl = controller(directory, record, tool)
        earlier, _text = approve_note(tool, FIXED - 1)
        same, _text = approve_note(tool, FIXED)
        later, _text = approve_note(tool, FIXED + 1)
        grant = grant_for(canonical_revoke_before(FIXED), FIXED)
        record.revoke_before(FIXED, grant, FIXED)
        denied = raises(lambda: ctl.execute(
            Agent(), "write_note", {"name": "a"}, earlier))
        same_reason = raises(lambda: ctl.execute(
            Agent(), "write_note", {"name": "a"}, same))
        later_ok = ctl.execute(Agent(), "write_note", {"name": "a"}, later)
        bare = human_approval({"write_note"})
        bare.tool_hash = tool_digest(tool)
        bare.summary_hash = "0" * 64
        bare.expires_at = FIXED + 300
        missing = raises(lambda: check_revocation(record, bare))
        return (denied == APPROVAL_REVOKED and earlier.spent is False
                and same_reason == APPROVAL_REVOKED and same.spent is False
                and later_ok == "ok" and later.spent is True
                and missing == APPROVAL_REVOKED and bare.spent is False)


add("revoke-all-before covers issued_at equal to the timestamp", test_revoke_before_boundary)


def test_later_smaller_cut_does_not_revive():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        tool = note_tool()
        ctl = controller(directory, record, tool)
        approval, _text = approve_note(tool, FIXED + 50)
        first = grant_for(canonical_revoke_before(FIXED + 100), FIXED + 100)
        record.revoke_before(FIXED + 100, first, FIXED + 100)
        second = grant_for(canonical_revoke_before(FIXED), FIXED + 101)
        record.revoke_before(FIXED, second, FIXED + 101)
        reason = raises(lambda: ctl.execute(
            Agent(), "write_note", {"name": "a"}, approval))
        return (reason == APPROVAL_REVOKED and approval.spent is False
                and len(record.entries()) == 2)


add("a later revoke-all-before with an earlier time does not revive", test_later_smaller_cut_does_not_revive)


def test_sibling_still_runs():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        tool = note_tool()
        ctl = controller(directory, record, tool)
        blocked_one, _text = approve_note(tool)
        kept, _text = approve_note(tool)
        grant = grant_for(canonical_revoke(blocked_one.id), FIXED)
        record.revoke(blocked_one.id, grant, FIXED)
        reason = raises(lambda: ctl.execute(
            Agent(), "write_note", {"name": "a"}, blocked_one))
        ran = ctl.execute(Agent(), "write_note", {"name": "a"}, kept)
        pin_ok = check_tool_pin(
            kept, "write_note", ToolRegistry([tool]), revocation=record,
        ) is None
        return (reason == APPROVAL_REVOKED and blocked_one.spent is False
                and ran == "ok" and kept.spent is True and pin_ok)


add("an approval that was not revoked still runs", test_sibling_still_runs)


def test_direct_pin_and_summary_see_the_cutoff():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        tool = note_tool()
        approval, _text = approve_note(tool)
        grant = grant_for(canonical_revoke(approval.id), FIXED)
        record.revoke(approval.id, grant, FIXED)
        registry = ToolRegistry([tool])
        pin = raises(lambda: check_tool_pin(
            approval, "write_note", registry, revocation=record))
        summary = raises(lambda: check_approval_summary(
            approval, "write_note", {"name": "a"}, FIXED, revocation=record))
        return (pin == APPROVAL_REVOKED and summary == APPROVAL_REVOKED
                and approval.spent is False)


add("tool pin and approval summary deny a revoked approval", test_direct_pin_and_summary_see_the_cutoff)


def test_legacy_path_still_checks():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        tool = note_tool()
        kept = human_approval({"write_note"})
        revoked = human_approval({"write_note"})
        grant = grant_for(canonical_revoke(revoked.id), FIXED)
        record.revoke(revoked.id, grant, FIXED)
        ctl = controller(directory, record, tool, legacy=True)
        agent = Agent()
        ran = ctl.execute(agent, "write_note", {"name": "a"}, kept)
        reason = raises(lambda: ctl.execute(
            agent, "write_note", {"name": "b"}, revoked))
        return ran is not None and kept.spent is True and reason == APPROVAL_REVOKED and revoked.spent is False


add("the legacy execute path still applies the cut-off", test_legacy_path_still_checks)


def test_spend_path_does_not_append():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        ledger = SpendLedger(os.path.join(directory, "spend.log"), record)
        tool = credit_tool()
        policy = SpendPolicy(
            "CREDITS", 100, 1000, 5000, tools=["buy_credit"],
        )
        approval, _text = request_approval(
            {"buy_credit"}, tool, {"amount": 10, "currency": "CREDITS"},
            binding=BINDING, issued_at=FIXED, spend_policy=policy,
            clock=lambda: FIXED,
        )
        other, _text = request_approval(
            {"buy_credit"}, tool, {"amount": 10, "currency": "CREDITS"},
            binding=BINDING, issued_at=FIXED, spend_policy=policy,
            clock=lambda: FIXED,
        )
        grant = grant_for(canonical_revoke(approval.id), FIXED)
        record.revoke(approval.id, grant, FIXED)
        log = FailureLog(os.path.join(directory, "failures.log"))
        ctl = Controller(
            log, tools=ToolRegistry([tool]), clock=lambda: FIXED,
            revocation=record, spend_policy=policy, spend_ledger=ledger,
        )
        reason = raises(lambda: ctl.execute(
            Agent(), "buy_credit", {"amount": 10, "currency": "CREDITS"},
            approval))
        ran = ctl.execute(
            Agent(), "buy_credit", {"amount": 10, "currency": "CREDITS"},
            other)
        return (reason == APPROVAL_REVOKED and approval.spent is False
                and ledger.committed_count() == 1 and ledger.pending_count() == 0
                and ran == "ok" and other.spent is True)


add("a revoked spend is not appended and a sibling spend still runs", test_spend_path_does_not_append)


def test_bad_grant_writes_nothing():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        approval_id = "approval-id-1"
        delegated = delegated_approval(
            "learner", {OWNER_CUTOFF_SCOPE},
            binding=canonical_revoke(approval_id),
        )
        mismatched = human_approval(
            {OWNER_CUTOFF_SCOPE}, binding="not-the-operation",
        )
        tainted = raises(lambda: record.revoke(
            tag(approval_id, "email:inbox", "email"),
            human_approval({OWNER_CUTOFF_SCOPE}), FIXED,
        ))
        delegated_reason = raises(lambda: record.revoke(
            approval_id, delegated, FIXED))
        mismatch = raises(lambda: record.revoke(
            approval_id, mismatched, FIXED))
        return (tainted == "TAINT_NOT_AUTHORITY"
                and delegated_reason == "NOT_HUMAN_APPROVED"
                and delegated.spent is False
                and mismatch == "BINDING_MISMATCH"
                and mismatched.spent is False
                and record.entries() == [])


add("a grant that is not the owner path writes nothing and is not spent", test_bad_grant_writes_nothing)


def test_revoked_grant_cannot_write():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        grant = grant_for(canonical_revoke_before(FIXED), FIXED + 5)
        killer = grant_for(canonical_revoke(grant.id), FIXED + 5)
        record.revoke(grant.id, killer, FIXED)
        reason = raises(lambda: record.revoke_before(FIXED, grant, FIXED))
        return (reason == APPROVAL_REVOKED and grant.spent is False
                and killer.spent is True and len(record.entries()) == 1)


add("a revoked grant cannot write another cut-off and is not spent", test_revoked_grant_cannot_write)


def test_tamper_fails_closed():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "cut.log")
        record = RevocationRecord(path)
        tool = note_tool()
        ctl = controller(directory, record, tool)
        revoked, _text = approve_note(tool)
        kept, _text = approve_note(tool)
        grant = grant_for(canonical_revoke(revoked.id), FIXED)
        record.revoke(revoked.id, grant, FIXED)
        with open(path, encoding="utf-8") as handle:
            original = handle.read()
        flipped = original.replace("a", "b", 1) if "a" in original else original[:-2] + "0\n"
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(flipped)
        denied = raises(lambda: ctl.execute(
            Agent(), "write_note", {"name": "a"}, revoked))
        sibling = raises(lambda: ctl.execute(
            Agent(), "write_note", {"name": "a"}, kept))
        return (denied == REVOCATION_RECORD_INVALID
                and sibling == REVOCATION_RECORD_INVALID
                and revoked.spent is False and kept.spent is False)


add("a tampered revocation record fails closed and spends nothing", test_tamper_fails_closed)


def test_unparseable_and_rewrite_fail_closed():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "cut.log")
        record = RevocationRecord(path)
        grant = grant_for(canonical_revoke("target-id"), FIXED)
        record.revoke("target-id", grant, FIXED)
        with open(path, encoding="utf-8") as handle:
            body = json.loads(handle.readline())
        body["approval"] = "other-id"
        body.pop("hash")
        body["hash"] = _digest(body)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(body, sort_keys=True) + "\n")
        rewritten = raises(lambda: check_revocation(
            record, human_approval({"write_note"})))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{")
        broken = raises(lambda: check_revocation(
            record, human_approval({"write_note"})))
        return (rewritten == REVOCATION_RECORD_INVALID
                and broken == REVOCATION_RECORD_INVALID)


add("a rewritten or unreadable revocation record fails closed", test_unparseable_and_rewrite_fail_closed)


def test_no_unrevoke():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        tool = note_tool()
        approval, _text = approve_note(tool)
        grant = grant_for(canonical_revoke(approval.id), FIXED)
        record.revoke(approval.id, grant, FIXED)
        absent = not any(hasattr(record, name) for name in (
            "restore", "unrevoke", "clear", "reset",
        ))
        edit = raises(lambda: record.edit())
        delete = raises(lambda: record.delete())
        still = raises(lambda: check_revocation(record, approval))
        return (absent and edit == REVOCATION_RECORD_IS_APPEND_ONLY
                and delete == REVOCATION_RECORD_IS_APPEND_ONLY
                and still == APPROVAL_REVOKED and approval.spent is False)


add("a revoked approval cannot be un-revoked", test_no_unrevoke)


def test_egress_expiry():
    with tempfile.TemporaryDirectory() as directory:
        clock = Clock(FIXED)
        log = FailureLog(os.path.join(directory, "failures.log"))
        gate = EgressGate.create(
            log, os.path.join(directory, "allow.json"),
            ["allowed.example"], clock=clock,
        )
        url = "https://attacker.example/x"
        binding = gate.canonical_url(url)
        approval = bind_egress_expiry(
            human_approval({"egress_fetch"}, binding=binding), FIXED,
        )
        early = Clock(FIXED - 6)
        gate.clock = early
        not_yet = raises(lambda: gate.fetch(url, approval=approval))
        unspent = approval.spent is False
        gate.clock = Clock(FIXED - 5)
        edge = gate.fetch(url, approval=approval)
        return (approval.expires_at == FIXED + DEFAULT_EGRESS_TTL_SECONDS
                and DEFAULT_EGRESS_TTL_SECONDS == 900
                and not_yet == "APPROVAL_NOT_YET_VALID" and unspent
                and edge == [binding] and approval.spent is True)


add("an egress approval expires on the summary skew and a denial is not spent", test_egress_expiry)


def test_egress_expired_and_custom_ttl():
    with tempfile.TemporaryDirectory() as directory:
        clock = Clock(FIXED + 60)
        log = FailureLog(os.path.join(directory, "failures.log"))
        gate = EgressGate.create(
            log, os.path.join(directory, "allow.json"),
            ["allowed.example"], clock=clock,
        )
        url = "https://attacker.example/x"
        binding = gate.canonical_url(url)
        short = bind_egress_expiry(
            human_approval({"egress_fetch"}, binding=binding), FIXED, ttl=60,
        )
        at_end = gate.fetch(url, approval=short)
        again = human_approval({"egress_fetch"}, binding=binding)
        rejected = raises(lambda: bind_egress_expiry(again, FIXED, ttl=86401))
        held = again.issued_at is None and again.spent is False
        expired = bind_egress_expiry(
            human_approval({"egress_fetch"}, binding=binding), FIXED, ttl=60,
        )
        clock.now = FIXED + 61
        reason = raises(lambda: gate.fetch(url, approval=expired))
        missing = human_approval({"egress_fetch"}, binding=binding)
        missing_reason = raises(lambda: gate.fetch(url, approval=missing))
        return (at_end == [binding] and short.spent is True
                and rejected == "APPROVAL_EXPIRY_INVALID" and held
                and reason == "APPROVAL_EXPIRED" and expired.spent is False
                and missing_reason == "APPROVAL_EXPIRY_MISSING"
                and missing.spent is False)


add("a custom egress ttl is honored and expiry does not spend the approval", test_egress_expired_and_custom_ttl)


def test_tighten_denies_the_old_approval():
    with tempfile.TemporaryDirectory() as directory:
        clock = Clock(FIXED)
        log = FailureLog(os.path.join(directory, "failures.log"))
        gate = EgressGate.create(
            log, os.path.join(directory, "allow.json"),
            ["allowed.example", "cdn.example"], clock=clock,
        )
        removed_url = "https://cdn.example/x"
        other_url = "https://attacker.example/x"
        old = bind_egress_expiry(human_approval(
            {"egress_fetch"}, binding=gate.canonical_url(removed_url),
        ), FIXED)
        other = bind_egress_expiry(human_approval(
            {"egress_fetch"}, binding=gate.canonical_url(other_url),
        ), FIXED)
        gate.tighten(["allowed.example"])
        denied = raises(lambda: gate.fetch(removed_url, approval=old))
        released = gate.fetch(other_url, approval=other)
        clock.now = FIXED + 1
        fresh = bind_egress_expiry(human_approval(
            {"egress_fetch"}, binding=gate.canonical_url(removed_url),
        ), FIXED + 1)
        again = gate.fetch(removed_url, approval=fresh)
        return (denied == "HOST_NO_LONGER_ALLOWED" and old.spent is False
                and released == [gate.canonical_url(other_url)]
                and other.spent is True
                and again == [gate.canonical_url(removed_url)]
                and fresh.spent is True)


add("tighten denies an old approval for the removed host and keeps the others", test_tighten_denies_the_old_approval)


def test_loosening_does_not_revive():
    with tempfile.TemporaryDirectory() as directory:
        clock = Clock(FIXED)
        log = FailureLog(os.path.join(directory, "failures.log"))
        gate = EgressGate.create(
            log, os.path.join(directory, "allow.json"),
            ["allowed.example", "cdn.example"], clock=clock,
        )
        url = "https://cdn.example/x"
        binding = gate.canonical_url(url)
        old = bind_egress_expiry(
            human_approval({"egress_fetch"}, binding=binding), FIXED,
        )
        gate.tighten(["allowed.example"])
        clock.now = FIXED + 100
        added = bind_egress_expiry(human_approval(
            {"egress_allow_host"}, binding="cdn.example",
        ), FIXED + 100)
        gate.add_hosts(["cdn.example"], added)
        still_there = any(
            entry.get("kind") == "egress_host_cutoff"
            for entry in gate.log.entries()
        )
        clock.now = FIXED + 200
        gate.tighten(["allowed.example"])
        denied = raises(lambda: gate.fetch(url, approval=old))
        clock.now = FIXED + 201
        fresh = bind_egress_expiry(
            human_approval({"egress_fetch"}, binding=binding), FIXED + 201,
        )
        released = gate.fetch(url, approval=fresh)
        return (still_there and denied == "HOST_NO_LONGER_ALLOWED"
                and old.spent is False and released == [binding]
                and fresh.spent is True)


add("adding a host back does not revive an approval tighten cut off", test_loosening_does_not_revive)


def test_revoked_egress_approval_is_not_spent():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        clock = Clock(FIXED)
        log = FailureLog(os.path.join(directory, "failures.log"))
        gate = EgressGate.create(
            log, os.path.join(directory, "allow.json"),
            ["allowed.example"], clock=clock, revocation=record,
        )
        url = "https://attacker.example/x"
        approval = bind_egress_expiry(human_approval(
            {"egress_fetch"}, binding=gate.canonical_url(url),
        ), FIXED)
        grant = grant_for(canonical_revoke(approval.id), FIXED)
        record.revoke(approval.id, grant, FIXED)
        reason = raises(lambda: gate.fetch(url, approval=approval))
        return reason == APPROVAL_REVOKED and approval.spent is False


add("egress denies a revoked approval and does not spend it", test_revoked_egress_approval_is_not_spent)


def test_rebind_after_tighten_is_refused():
    with tempfile.TemporaryDirectory() as directory:
        clock = Clock(FIXED)
        log = FailureLog(os.path.join(directory, "failures.log"))
        gate = EgressGate.create(
            log, os.path.join(directory, "allow.json"),
            ["allowed.example", "cdn.example"], clock=clock,
        )
        url = "https://cdn.example/x"
        approval = bind_egress_expiry(human_approval(
            {"egress_fetch"}, binding=gate.canonical_url(url),
        ), FIXED)
        issued = approval.issued_at
        expires = approval.expires_at
        gate.tighten(["allowed.example"])
        rebound = raises(lambda: bind_egress_expiry(approval, FIXED + 500))
        denied = raises(lambda: gate.fetch(url, approval=approval))
        return (rebound == "APPROVAL_EXPIRY_ALREADY_SET"
                and approval.issued_at == issued and approval.expires_at == expires
                and approval.spent is False
                and denied == "HOST_NO_LONGER_ALLOWED")


add("re-binding after tighten is refused and the old approval stays denied", test_rebind_after_tighten_is_refused)


def test_rebind_after_revoke_before_is_refused():
    with tempfile.TemporaryDirectory() as directory:
        record = RevocationRecord(os.path.join(directory, "cut.log"))
        clock = Clock(FIXED)
        log = FailureLog(os.path.join(directory, "failures.log"))
        gate = EgressGate.create(
            log, os.path.join(directory, "allow.json"),
            ["allowed.example"], clock=clock, revocation=record,
        )
        url = "https://attacker.example/x"
        approval = bind_egress_expiry(human_approval(
            {"egress_fetch"}, binding=gate.canonical_url(url),
        ), FIXED)
        issued = approval.issued_at
        grant = grant_for(canonical_revoke_before(FIXED), FIXED + 1)
        record.revoke_before(FIXED, grant, FIXED)
        rebound = raises(lambda: bind_egress_expiry(approval, FIXED + 500))
        denied = raises(lambda: gate.fetch(url, approval=approval))
        return (rebound == "APPROVAL_EXPIRY_ALREADY_SET"
                and approval.issued_at == issued and approval.spent is False
                and denied == APPROVAL_REVOKED)


add("re-binding after revoke-all-before is refused and the fetch stays denied", test_rebind_after_revoke_before_is_refused)


def test_hashes_unchanged():
    nine = render_summary(
        "write_note", NOTE_HASH, "https://notes.example/write",
        {"name": "a"}, FIXED, FIXED + 300,
    )
    spend = render_summary(
        "buy_credit",
        "d4efc2e515d9a567d85c152b1c60fcee41d7b9afda5b29278edb9504baa1cc40",
        BINDING, {"amount": 1500, "currency": "CREDITS"},
        FIXED, FIXED + 300, spend=(1500, "CREDITS"),
    )
    nine_hash = summary_digest(nine)
    spend_hash = summary_digest(spend)
    return (nine_hash == NINE_LINE and nine_hash.startswith("ebfa4ce5")
            and spend_hash == SPEND_LINE and spend_hash.startswith("e8415479")
            and nine.count("\n") == 9)


add("the nine-line and spend summary hashes are unchanged", test_hashes_unchanged)


def main():
    passed = 0
    for name, fn in TESTS:
        try:
            ok = bool(fn())
        except Exception as exc:
            ok = False
            name = "%s (error: %s)" % (name, type(exc).__name__)
        passed += int(ok)
        print(("PASS " if ok else "FAIL ") + name)
    total = len(TESTS)
    print("owner-cutoff tests: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
