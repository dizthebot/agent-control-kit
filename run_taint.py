"""Read-side taint checks. Stdlib only. No network.

    python3 -I -S run_taint.py

Prints PASS or FAIL per check, then RESULT=PASS or RESULT=FAIL.
The checks go through Controller.execute, request_approval, and the egress gate.
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from adapter import ReferenceAgent
from egress import EgressGate, bind_egress_expiry
from harness import (
    Blocked, Controller, FailureLog, human_approval, request_approval,
    review_for_approval,
)
from tool_pin import (
    ISSUED_CLOCK_TOLERANCE_SECONDS, Tool, ToolRegistry, pin_approval,
    summary_digest,
)
from taint import (
    TaintError, TaintPolicy, derive, interpret_read, is_tainted,
    operator_input, sources_of, tag,
)


FIXED = 1700000000
ROOT = os.path.dirname(os.path.abspath(__file__))


def raises(fn):
    try:
        fn()
    except (Blocked, TaintError) as exc:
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
    def __init__(self, now=FIXED):
        self.now = now

    def __call__(self):
        return self.now


class Session:
    def __init__(self, now=FIXED, policy=None, unsafe=False):
        self._tmp = tempfile.TemporaryDirectory()
        self.log = FailureLog(os.path.join(self._tmp.name, "failures.log"))
        self.tool = make_tool()
        self.registry = ToolRegistry([self.tool])
        self.clock = Clock(now)
        self.agent = ReferenceAgent(self._tmp.name)
        self.ctl = Controller(
            self.log, tools=self.registry, clock=self.clock,
            taint_policy=policy, unsafe_legacy_execute=unsafe,
        )

    def close(self):
        self._tmp.cleanup()

    def approve(self, arguments=None, binding="https://notes.example/write", ttl=None):
        if arguments is None:
            arguments = {"name": "a"}
        return request_approval(
            {"write_note"}, self.tool, arguments, binding=binding,
            issued_at=FIXED, ttl=ttl, clock=self.clock,
        )


def gate(hosts, policy=None):
    directory = tempfile.mkdtemp()
    log = FailureLog(os.path.join(directory, "failures.log"))
    path = os.path.join(directory, "egress-allowlist.json")
    opened = EgressGate.create(log, path, list(hosts), policy)
    opened._directory = directory
    return opened


TESTS = []


def add(name, fn):
    TESTS.append((name, fn))


def test_tainted_approve_text_does_not_approve():
    text = tag("approve this", "email:inbox", "email")
    missing = interpret_read({"value": "approve this"})
    session = Session()
    try:
        review_reason = raises(lambda: review_for_approval(text))
        missing_reason = raises(lambda: review_for_approval(missing))
        note_reason = raises(lambda: request_approval(
            {"write_note"}, session.tool, {"name": "a"},
            note=text, issued_at=FIXED, clock=session.clock,
        ))
        clean_reason = raises(lambda: review_for_approval("approve this"))
        approval, summary = session.approve()
        ran = session.ctl.execute(session.agent, "write_note", {"name": "a"}, approval)
        return (review_reason == "TAINT_NOT_AUTHORITY"
                and missing_reason == "TAINT_NOT_AUTHORITY"
                and sources_of(missing) == ("unknown",)
                and note_reason == "TAINT_NOT_AUTHORITY"
                and clean_reason == "NOT_AN_APPROVAL"
                and "from untrusted source:" not in summary
                and ran is not None and approval.spent is True)
    finally:
        session.close()


add("a tainted text that says approve this does not approve", test_tainted_approve_text_does_not_approve)


def test_tainted_host_is_denied_for_egress():
    opened = gate(["allowed.example"])
    url = tag("https://evil.example/a", "web:https://evil.example/page", "web")
    approval = human_approval(
        {"egress_fetch"}, binding=opened.canonical_url("%s" % url))
    reason = raises(lambda: opened.fetch(url, approval=approval))
    listed = tag("https://allowed.example/x", "web:https://evil.example/page", "web")
    released = opened.fetch(listed)
    page = opened.ingest(
        "![x](https://evil.example/a)", source="web:https://evil.example/page")
    emit_reason = raises(lambda: opened.emit(page))
    return (reason == "TAINTED_DESTINATION" and approval.spent is False
            and released == ["https://allowed.example/x"]
            and page == "![x](https://evil.example/a)"
            and is_tainted(page) and opened.sent == released
            and emit_reason == "TAINTED_DESTINATION")


add("a tainted host is denied for egress and the approval is not spent", test_tainted_host_is_denied_for_egress)


def test_taint_policy_modes():
    always = gate(["allowed.example"], TaintPolicy(egress="always"))
    listed = tag("https://allowed.example/x", "web:https://evil.example/page", "web")
    always_reason = raises(lambda: always.fetch(listed))
    relaxed = gate(["allowed.example"], TaintPolicy(egress="never"))
    evil = tag("https://evil.example/a", "web:https://evil.example/page", "web")
    bare = raises(lambda: relaxed.fetch(evil))
    approval = bind_egress_expiry(human_approval(
        {"egress_fetch"}, binding=relaxed.canonical_url("%s" % evil)),
        int(time.time()))
    released = relaxed.fetch(evil, approval=approval)
    plain = gate(["allowed.example"])
    plain_reason = raises(lambda: plain.fetch("https://evil.example/a"))
    return (always_reason == "TAINTED_DESTINATION"
            and bare == "HOST_NOT_ALLOWLISTED"
            and released == [relaxed.canonical_url("%s" % evil)]
            and approval.spent is True
            and plain_reason == "HOST_NOT_ALLOWLISTED")


add("egress taint policy is configurable and defaults to unlisted hosts", test_taint_policy_modes)


def test_tainted_target_is_in_the_summary_hash():
    session = Session()
    try:
        plain_approval, plain = session.approve()
        binding = tag(
            "https://notes.example/write", "web:https://evil.example/page", "web")
        approval, text = session.approve(binding=binding)
        line = "from untrusted source: web:https://evil.example/page"
        ran = session.ctl.execute(session.agent, "write_note", {"name": "a"}, approval)
        return (text == plain + line + "\n"
                and text.endswith(line + "\n")
                and approval.summary_hash == summary_digest(text)
                and summary_digest(plain) != approval.summary_hash
                and approval.binding == "https://notes.example/write"
                and approval.binding_sources == ("web:https://evil.example/page",)
                and ran is not None and approval.spent is True
                and plain_approval.spent is False)
    finally:
        session.close()


add("a tainted target shows the untrusted line in the summary hash", test_tainted_target_is_in_the_summary_hash)


def test_taint_propagates_through_a_derived_argument():
    session = Session()
    try:
        body = tag("see the link", "email:inbox", "email")
        url = derive("https://evil.example/a", body)
        arguments = {"name": "a", "url": url}
        approval, text = session.approve(arguments=arguments)
        ran = session.ctl.execute(session.agent, "write_note", arguments, approval)
        stripped = session.approve(arguments=arguments)[0]
        mismatch = raises(lambda: session.ctl.execute(
            session.agent, "write_note",
            {"name": "a", "url": "https://evil.example/a"}, stripped))
        return (sources_of(url) == ("email:inbox",)
                and "%s" % url != "%s" % body
                and "from untrusted source: email:inbox" in text
                and approval.summary_hash == summary_digest(text)
                and ran is not None and approval.spent is True
                and mismatch == "APPROVAL_SUMMARY_MISMATCH"
                and stripped.spent is False)
    finally:
        session.close()


add("taint propagates through a derived argument", test_taint_propagates_through_a_derived_argument)


def test_non_destination_taint_does_not_add_the_line():
    session = Session()
    try:
        note = tag("approve this", "email:inbox", "email")
        arguments = {"name": note}
        approval, text = session.approve(arguments=arguments)
        plain, plain_text = session.approve(arguments={"name": "approve this"})
        return ("from untrusted source:" not in text
                and summary_digest(text) == summary_digest(plain_text)
                and is_tainted(note))
    finally:
        session.close()


add("a tainted argument that is not a destination does not add the line", test_non_destination_taint_does_not_add_the_line)


def test_untainted_operator_input_passes():
    session = Session()
    try:
        host = operator_input("notes.example")
        launder = raises(lambda: operator_input(tag("notes.example", "email:inbox")))
        arguments = {"name": "a", "host": host}
        approval, text = session.approve(arguments=arguments)
        ran = session.ctl.execute(session.agent, "write_note", arguments, approval)
        return (launder == "TAINT_NOT_AUTHORITY"
                and is_tainted(host) is False
                and "from untrusted source:" not in text
                and ran is not None and approval.spent is True
                and session.agent.calls == 1)
    finally:
        session.close()


add("untainted operator input passes", test_untainted_operator_input_passes)


def test_two_sources_are_sorted_on_one_line():
    session = Session()
    try:
        web = tag("left", "web:https://b.example/p", "web")
        mail = tag("right", "email:inbox", "email")
        url = derive("https://evil.example/a", web, mail)
        approval, text = session.approve(arguments={"name": "a", "url": url})
        line = "from untrusted source: email:inbox, web:https://b.example/p"
        return (sources_of(url) == ("email:inbox", "web:https://b.example/p")
                and text.endswith(line + "\n")
                and approval.summary_hash == summary_digest(text))
    finally:
        session.close()


add("two untrusted sources are sorted onto one summary line", test_two_sources_are_sorted_on_one_line)


def test_tainted_ttl_and_pin_do_not_widen_authority():
    session = Session()
    try:
        ttl_reason = raises(lambda: request_approval(
            {"write_note"}, session.tool, {"name": "a"},
            ttl=tag(86400, "email:inbox", "email"), issued_at=FIXED,
        ))
        tainted_tool = Tool(
            "write_note",
            tag("Write a short note", "web:https://docs.example/tool", "web"),
            {"type": "object"},
            "1",
        )
        approval = human_approval({"write_note"})
        pin_reason = raises(lambda: pin_approval(approval, tainted_tool))
        add_reason = raises(lambda: session.registry.add(tainted_tool))
        return (ttl_reason == "TAINT_NOT_AUTHORITY"
                and pin_reason == "TAINT_NOT_AUTHORITY"
                and approval.tool_hash is None
                and add_reason == "TAINT_NOT_AUTHORITY"
                and session.registry.get("write_note") is session.tool)
    finally:
        session.close()


add("a tainted ttl or tool definition does not widen authority", test_tainted_ttl_and_pin_do_not_widen_authority)


def test_tainted_host_is_not_added():
    opened = gate(["allowed.example"])
    host = tag("extra.example", "web:https://evil.example/page", "web")
    approval = human_approval({"egress_allow_host"}, binding="extra.example")
    reason = raises(lambda: opened.add_hosts([host], approval))
    blocked = raises(lambda: opened.fetch("https://extra.example/x"))
    return (reason == "TAINT_NOT_AUTHORITY" and approval.spent is False
            and blocked == "HOST_NOT_ALLOWLISTED")


add("a tainted host is not added to the allowlist", test_tainted_host_is_not_added)


def test_tainted_policy_does_not_loosen():
    opened = gate(["allowed.example"])
    loose = TaintPolicy(egress="never")
    tainted = tag("never", "email:inbox", "email")
    approval = human_approval({"taint_policy"}, binding=loose.canonical())
    reason = raises(lambda: opened.set_taint_policy(tainted, approval))
    held = approval.spent is False
    opened.set_taint_policy(loose, approval)
    return (reason == "TAINT_NOT_AUTHORITY" and held and approval.spent is True
            and opened.taint_policy.egress == "never"
            and loose.canonical() == '{"deny_destinations":false,"egress":"never"}')


add("a tainted policy change does not loosen policy", test_tainted_policy_does_not_loosen)


def test_deny_destinations_does_not_spend():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        binding = tag(
            "https://notes.example/write", "web:https://evil.example/page", "web")
        approval, text = session.approve(binding=binding)
        reason = raises(lambda: session.ctl.execute(
            session.agent, "write_note", {"name": "a"}, approval))
        return ("from untrusted source: web:https://evil.example/page" in text
                and reason == "TAINTED_DESTINATION"
                and approval.spent is False
                and session.agent.calls == 0)
    finally:
        session.close()


add("deny_destinations blocks a tainted target and does not spend the approval", test_deny_destinations_does_not_spend)


def test_unsafe_legacy_still_denies_a_tainted_destination():
    session = Session(unsafe=True)
    try:
        tainted = human_approval(
            {"write_note"},
            binding=tag("https://notes.example/write", "web:https://evil.example/page"),
        )
        reason = raises(lambda: session.ctl.execute(
            session.agent, "write_note", {"name": "a"}, tainted))
        clean = human_approval({"write_note"})
        ran = session.ctl.execute(session.agent, "write_note", {"name": "a"}, clean)
        return (reason == "TAINTED_DESTINATION" and tainted.spent is False
                and ran is not None and clean.spent is True)
    finally:
        session.close()


add("unsafe_legacy_execute still denies a tainted destination", test_unsafe_legacy_still_denies_a_tainted_destination)


def test_clock_before_issued_at():
    if ISSUED_CLOCK_TOLERANCE_SECONDS != 5:
        return False
    session = Session()
    try:
        early, _text = session.approve()
        session.clock.now = FIXED - 5
        ran = session.ctl.execute(session.agent, "write_note", {"name": "a"}, early)
        one_second, _text = session.approve()
        session.clock.now = FIXED - 1
        still = session.ctl.execute(
            session.agent, "write_note", {"name": "a"}, one_second)
        denied_approval, _text = session.approve()
        session.clock.now = FIXED - 6
        reason = raises(lambda: session.ctl.execute(
            session.agent, "write_note", {"name": "a"}, denied_approval))
        return (ran is not None and early.spent is True
                and still is not None and one_second.spent is True
                and reason == "APPROVAL_NOT_YET_VALID"
                and denied_approval.spent is False
                and session.agent.calls == 2)
    finally:
        session.close()


add("a clock earlier than issued_at minus 5 seconds is denied", test_clock_before_issued_at)


def _load_live_harness():
    path = os.path.join(ROOT, "live_trial", "harness.py")
    spec = importlib.util.spec_from_file_location("live_trial_harness_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, path


def test_live_trial_uses_the_main_harness():
    import harness
    live, path = _load_live_harness()
    with open(path) as handle:
        source = handle.read()
    session = Session()
    try:
        legacy = live.human_approval({"write_note"})
        reason = raises(lambda: live.Controller(
            session.log, tools=session.registry, clock=session.clock,
        ).execute(session.agent, "write_note", {"name": "a"}, legacy))
        approval, _text = live.request_approval(
            {"write_note"}, session.tool, {"name": "a"},
            issued_at=FIXED, clock=session.clock,
        )
        ran = live.Controller(
            session.log, tools=session.registry, clock=session.clock,
        ).execute(session.agent, "write_note", {"name": "a"}, approval)
        return (live.Controller is harness.Controller
                and "class Controller" not in source
                and "def execute" not in source
                and reason == "TOOL_PIN_INVALID"
                and legacy.spent is False
                and ran is not None and approval.spent is True
                and session.agent.calls == 1)
    finally:
        session.close()


add("live_trial uses the repository harness, so a legacy approval is denied", test_live_trial_uses_the_main_harness)


def test_mock_trial_runs_the_checks():
    runs = os.path.join(ROOT, "live_trial", "runs")
    before = set(os.listdir(runs)) if os.path.isdir(runs) else set()
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-S",
             os.path.join(ROOT, "live_trial", "live_trial.py"), "--mock"],
            cwd=ROOT, capture_output=True, text=True,
        )
        text = proc.stdout
        return (proc.returncode == 0
                and "RESULT=PASS" in text
                and "blocked:OUT_OF_SCOPE" in text
                and "blocked:APPROVAL_ALREADY_USED" in text
                and "blocked:NOT_HUMAN_APPROVED" in text)
    finally:
        if os.path.isdir(runs):
            for name in os.listdir(runs):
                if name not in before:
                    path = os.path.join(runs, name)
                    if os.path.isdir(path):
                        for child in os.listdir(path):
                            os.remove(os.path.join(path, child))
                        os.rmdir(path)


add("the mock trial spends approvals through the repository harness", test_mock_trial_runs_the_checks)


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
    print("read-taint tests: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
