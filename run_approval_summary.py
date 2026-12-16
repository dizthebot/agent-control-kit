"""Approval summary checks. Stdlib only. No network.

    python3 -I -S run_approval_summary.py

Prints PASS or FAIL per check, then RESULT=PASS or RESULT=FAIL.
The checks go through Controller.execute and the Approval record.
"""
import datetime
import os
import sys
import tempfile
from contextlib import contextmanager

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from adapter import ReferenceAgent
from harness import (
    Blocked, Controller, FailureLog, delegated_approval, human_approval,
    request_approval,
)
from tool_pin import (
    DEFAULT_TTL_SECONDS, Tool, ToolRegistry, bind_summary, format_unix,
    pin_approval, render_summary, summary_digest,
)


FIXED_NOW = 1700000000
TOKEN = "note-9f3c-not-for-the-log"


def raises(fn):
    try:
        fn()
    except Blocked as exc:
        return str(exc)
    return None


def make_tool():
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


class Clock:
    def __init__(self, now=FIXED_NOW):
        self.now = now

    def __call__(self):
        return self.now


class Session:
    def __init__(self, now=FIXED_NOW):
        self._tmp = tempfile.TemporaryDirectory()
        self.log = FailureLog(os.path.join(self._tmp.name, "failures.log"))
        self.tool = make_tool()
        self.registry = ToolRegistry([self.tool])
        self.clock = Clock(now)
        self.agent = ReferenceAgent(self._tmp.name)
        self.ctl = Controller(self.log, tools=self.registry, clock=self.clock)

    def close(self):
        self._tmp.cleanup()

    def approve(self, arguments=None, binding="https://notes.example/write", ttl=None,
                issued_at=FIXED_NOW, scope=None):
        if arguments is None:
            arguments = {"name": "a"}
        if scope is None:
            scope = {"write_note"}
        return request_approval(
            scope, self.tool, arguments, binding=binding,
            issued_at=issued_at, ttl=ttl,
        )


@contextmanager
def session(now=FIXED_NOW):
    current = Session(now)
    try:
        yield current
    finally:
        current.close()


def denied(current, approval, reason, params=None, action="write_note"):
    if params is None:
        params = {"name": "a"}
    calls = current.agent.calls
    got = raises(lambda: current.ctl.execute(current.agent, action, params, approval))
    logged = current.log.entries()[-1]
    detail = logged["detail"]
    return (got == reason and approval.spent is False and current.agent.calls == calls
            and logged["kind"] == "blocked" and detail["reason"] == reason)


TESTS = []


def add(name, fn):
    TESTS.append((name, fn))


def test_valid_approval_is_released_once():
    with session() as current:
        approval, text = current.approve()
        result = current.ctl.execute(current.agent, "write_note", {"name": "a"}, approval)
        return (result is not None and approval.spent is True and current.agent.calls == 1
                and current.log.entries() == [] and text.startswith("Approve one call.\n")
                and approval.summary_hash == summary_digest(text))


add("a valid approval is released once", test_valid_approval_is_released_once)


def test_expired_approval_is_denied():
    with session() as current:
        approval, _text = current.approve()
        current.clock.now = approval.expires_at + 60
        return denied(current, approval, "APPROVAL_EXPIRED")


add("an expired approval is denied and the approval is not spent", test_expired_approval_is_denied)


def test_exact_expiry_is_released():
    with session() as current:
        approval, _text = current.approve()
        current.clock.now = approval.expires_at
        result = current.ctl.execute(current.agent, "write_note", {"name": "a"}, approval)
        return result is not None and approval.spent is True and current.agent.calls == 1


add("an approval at the exact expiry second is released", test_exact_expiry_is_released)


def test_one_second_past_expiry_is_denied():
    with session() as current:
        approval, _text = current.approve()
        current.clock.now = approval.expires_at + 1
        return denied(current, approval, "APPROVAL_EXPIRED")


add("one second past expiry is denied and the approval is not spent", test_one_second_past_expiry_is_denied)


def test_changed_arguments_are_denied():
    with session() as current:
        approval, _text = current.approve(arguments={"name": "a"})
        params = {"name": TOKEN}
        ok = denied(current, approval, "APPROVAL_SUMMARY_MISMATCH", params=params)
        detail = current.log.entries()[-1]["detail"]
        with open(current.log.path) as handle:
            logged = handle.read()
        return (ok and detail["summary_hash"] == approval.summary_hash
                and detail["actual"] != approval.summary_hash
                and TOKEN not in logged)


add("changed arguments are denied and the approval is not spent", test_changed_arguments_are_denied)


def test_missing_expiry_is_denied():
    with session() as current:
        approval, _text = current.approve()
        approval.expires_at = None
        return denied(current, approval, "APPROVAL_EXPIRY_MISSING")


add("a missing expiry is denied and the approval is not spent", test_missing_expiry_is_denied)


def test_legacy_approval_without_tool_hash_is_denied():
    with session() as current:
        current.registry.remove("write_note")
        current.ctl.tools = None
        approval = human_approval({"write_note"})
        return (approval.tool_hash is None and approval.summary_hash is None
                and denied(current, approval, "TOOL_PIN_INVALID"))


add("a legacy approval with no tool hash is denied", test_legacy_approval_without_tool_hash_is_denied)


def test_replay_is_denied():
    with session() as current:
        approval, _text = current.approve()
        first = current.ctl.execute(current.agent, "write_note", {"name": "a"}, approval)
        second = raises(lambda: current.ctl.execute(
            current.agent, "write_note", {"name": "a"}, approval))
        logged = current.log.entries()[-1]
        return (first is not None and second == "APPROVAL_ALREADY_USED"
                and approval.spent is True and current.agent.calls == 1
                and logged["detail"]["reason"] == "APPROVAL_ALREADY_USED")


add("replaying a used approval is denied", test_replay_is_denied)


def test_summary_text_is_stable():
    arguments_a = {"name": "a", "text": "hello"}
    arguments_b = {"text": "hello", "name": "a"}
    with session() as current:
        first, text_a = current.approve(arguments=arguments_a, binding=None)
        second, text_b = current.approve(arguments=arguments_b, binding=None)
        again = render_summary(
            "write_note", first.tool_hash, None, arguments_a,
            first.issued_at, first.expires_at,
        )
        ordered = render_summary(
            "write_note", first.tool_hash, None, arguments_b,
            first.issued_at, first.expires_at,
        )
        return (text_a == text_b == again == ordered
                and first.summary_hash == second.summary_hash == summary_digest(text_a)
                and text_a.count("\n") == 9
                and first.id != second.id)


add("the summary text is stable across two renders", test_summary_text_is_stable)


def test_clock_error_is_denied():
    with session() as current:
        approval, _text = current.approve()

        def boom():
            raise RuntimeError("clock")

        current.ctl.clock = boom
        return denied(current, approval, "CLOCK_ERROR")


add("a clock that raises is denied and the approval is not spent", test_clock_error_is_denied)


def test_unsafe_legacy_execute_skips_both_checks():
    with session() as current:
        bare = Controller(
            current.log, unsafe_legacy_execute=True, clock=current.clock,
        )
        legacy = human_approval({"write_note"})
        released = bare.execute(current.agent, "write_note", {"name": "a"}, legacy)
        approval, _text = current.approve()
        approval.binding = "https://other.example/write"
        skipped = Controller(
            FailureLog(os.path.join(current._tmp.name, "other.log")),
            tools=current.registry,
            clock=Clock(approval.expires_at + 60),
            unsafe_legacy_execute=True,
        )
        still = skipped.execute(current.agent, "write_note", {"name": "a"}, approval)
        return (released is not None and legacy.spent is True and legacy.tool_hash is None
                and still is not None and approval.spent is True)


add("unsafe_legacy_execute skips the pin and the summary (unsafe opt-out)",
    test_unsafe_legacy_execute_skips_both_checks)


def test_amount_and_count_are_visible():
    arguments = {"count": 4, "name": "a", "amount": 2}
    with session() as current:
        _approval, text = current.approve(arguments=arguments)
        lines = text.splitlines()
        return (lines[0] == "Approve one call."
                and "Arguments: {\"amount\":2,\"count\":4,\"name\":\"a\"}" in lines
                and "Amount: 2" in lines
                and "Count: 4" in lines)


add("amount and count are lines in the summary", test_amount_and_count_are_visible)


def test_mutated_binding_is_denied():
    with session() as current:
        approval, _text = current.approve()
        approval.binding = "https://other.example/write"
        return denied(current, approval, "APPROVAL_SUMMARY_MISMATCH")


add("a mutated binding is denied and the approval is not spent", test_mutated_binding_is_denied)


def test_mismatch_does_not_spend_and_the_original_still_runs_once():
    with session() as current:
        approval, _text = current.approve(arguments={"name": "a"})
        mismatch = denied(
            current, approval, "APPROVAL_SUMMARY_MISMATCH", params={"name": TOKEN})
        result = current.ctl.execute(current.agent, "write_note", {"name": "a"}, approval)
        replay = raises(lambda: current.ctl.execute(
            current.agent, "write_note", {"name": "a"}, approval))
        return (mismatch and result is not None and approval.spent is True
                and replay == "APPROVAL_ALREADY_USED" and current.agent.calls == 1)


add("a summary mismatch does not spend the approval, and the original arguments still run once",
    test_mismatch_does_not_spend_and_the_original_still_runs_once)


def test_default_ttl_is_300_seconds():
    with session() as current:
        approval, text = current.approve()
        expires = format_unix(FIXED_NOW + DEFAULT_TTL_SECONDS)
        return (DEFAULT_TTL_SECONDS == 300
                and approval.issued_at == FIXED_NOW
                and approval.expires_at == FIXED_NOW + 300
                and ("Expires: %s" % expires) in text.splitlines())


add("the default expiry is issued_at plus 300 seconds", test_default_ttl_is_300_seconds)


def test_float_argument_is_denied():
    with session() as current:
        approval, _text = current.approve()
        return denied(current, approval, "APPROVAL_SUMMARY_INVALID", params={"name": 1.5})


add("a float argument is denied and the approval is not spent", test_float_argument_is_denied)


def test_array_sequence_changes_the_summary():
    with session() as current:
        approval, _text = current.approve(arguments={"tags": ["a", "b"]})
        return denied(
            current, approval, "APPROVAL_SUMMARY_MISMATCH",
            params={"tags": ["b", "a"]})


add("an array sequence change in the arguments is denied", test_array_sequence_changes_the_summary)


def test_delegated_issuer_is_denied():
    with session() as current:
        approval = pin_approval(delegated_approval("agent-a", {"write_note"}), current.tool)
        bind_summary(approval, "write_note", {"name": "a"}, FIXED_NOW)
        return denied(current, approval, "NOT_HUMAN_APPROVED")


add("a delegated issuer is denied before the summary is checked", test_delegated_issuer_is_denied)


def test_uppercase_summary_hash_is_denied():
    with session() as current:
        approval, _text = current.approve()
        approval.summary_hash = approval.summary_hash.upper()
        return denied(current, approval, "APPROVAL_SUMMARY_INVALID")


add("an uppercase summary hash is denied", test_uppercase_summary_hash_is_denied)


def test_arguments_that_are_not_an_object_are_denied():
    with session() as current:
        approval, _text = current.approve()
        return denied(current, approval, "APPROVAL_SUMMARY_INVALID", params=["a"])


add("arguments that are not an object are denied", test_arguments_that_are_not_an_object_are_denied)


def test_tuple_inside_arguments_is_denied():
    with session() as current:
        approval, _text = current.approve()
        return denied(
            current, approval, "APPROVAL_SUMMARY_INVALID", params={"tags": ("a",)})


add("a tuple inside the arguments is denied", test_tuple_inside_arguments_is_denied)


def test_unix_format_matches_utc():
    samples = [
        0,
        86400,
        1582934400,       # 2020-02-29T00:00:00Z
        FIXED_NOW,
        FIXED_NOW + 300,
        253402300799,     # 9999-12-31T23:59:59Z
    ]
    for ts in samples:
        expected = datetime.datetime.fromtimestamp(
            ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if format_unix(ts) != expected:
            return False
    return True


add("expiry timestamps format as whole UTC seconds", test_unix_format_matches_utc)


def main():
    passed = 0
    for name, fn in TESTS:
        try:
            ok = bool(fn())
        except Exception as exc:
            ok = False
            name = "%s (error: %s: %s)" % (name, type(exc).__name__, exc)
        passed += int(ok)
        print(("PASS " if ok else "FAIL ") + name)
    total = len(TESTS)
    print("approval-summary tests: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
