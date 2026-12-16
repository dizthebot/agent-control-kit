"""Read-side taint checks. Stdlib only. No network.

    python3 -I -S run_taint.py

Prints PASS or FAIL per check, then RESULT=PASS or RESULT=FAIL.
The checks go through Controller.execute, request_approval, and the egress gate.
"""
import copy
import gc
import importlib.util
import json
import os
import pickle
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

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
    summary_digest, tool_digest,
)
from taint import (
    OperatorStr, TaintError, TaintPolicy, TaintSession, derive, dumps, fmt,
    honors_operator, interpret_read, is_destination_name, is_tainted, join,
    loads, operator_input, sources_of, tag, validate_destination_schema,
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
    def __init__(self, now=FIXED, policy=None, unsafe=False, tool=None,
                 taint_session=None):
        self._tmp = tempfile.TemporaryDirectory()
        self.log = FailureLog(os.path.join(self._tmp.name, "failures.log"))
        self.tool = tool or make_tool()
        self.registry = ToolRegistry([self.tool])
        self.clock = Clock(now)
        self.agent = ReferenceAgent(self._tmp.name)
        self.ctl = Controller(
            self.log, tools=self.registry, clock=self.clock,
            taint_policy=policy, unsafe_legacy_execute=unsafe,
            taint_session=taint_session,
        )

    def close(self):
        self._tmp.cleanup()

    def approve(self, arguments=None, binding="https://notes.example/write", ttl=None,
                session=None):
        if arguments is None:
            arguments = {"name": "a"}
        return request_approval(
            {self.tool.name}, self.tool, arguments, binding=binding,
            issued_at=FIXED, ttl=ttl, clock=self.clock, session=session,
        )


def gate(hosts, policy=None):
    directory = tempfile.mkdtemp()
    log = FailureLog(os.path.join(directory, "failures.log"))
    path = os.path.join(directory, "egress-allowlist.json")
    opened = EgressGate.create(log, path, list(hosts), policy, data="legacy")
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


READ = {"value": "https://evil.example/a", "taint": {"source": "web:https://evil.example/page"}}
LINE = "from untrusted source: web:https://evil.example/page"
NEW_KEYS = (
    "recipient", "email", "webhook", "cc", "bcc", "address", "channel", "callback_url",
)


def _kept(value, sources, text=None):
    if not is_tainted(value) or sources_of(value) != tuple(sources):
        return False
    if text is not None and value != text:
        return False
    return True


def test_string_operations_keep_the_label():
    mail = "email:inbox"
    web = "web:https://b.example/p"
    left = tag("https://", mail)
    right = tag("evil.example/a", web)
    both = (mail, web)
    raw = left.encode()
    pieces = tag("a=b", mail).split("=")
    parts = tag("a=b", mail).partition("=")
    stored = {"url": left, "name": "a"}
    loaded = loads(dumps(stored))
    checks = (
        _kept(left + right, both, "https://evil.example/a"),
        _kept("https://" + right, (web,), "https://evil.example/a"),
        _kept(tag("go %s", mail) % "evil.example", (mail,), "go evil.example"),
        _kept("%s" % right, (web,), "evil.example/a"),
        _kept(left[0:5], (mail,), "https"),
        _kept(format(left), (mail,), "https://"),
        _kept(tag("hi {0}", mail).format(right), both, "hi evil.example/a"),
        _kept(fmt("https://{host}", host=right), (web,), "https://evil.example/a"),
        _kept(tag("-", mail).join([right, "z"]), both, "evil.example/a-z"),
        _kept(join(" ", [left, right]), both, "https:// evil.example/a"),
        _kept(tag("  Ab ", mail).strip(), (mail,), "Ab"),
        _kept(tag("  Ab", mail).lstrip(), (mail,), "Ab"),
        _kept(tag("Ab  ", mail).rstrip(), (mail,), "Ab"),
        _kept(tag("Ab", mail).lower(), (mail,), "ab"),
        _kept(tag("Ab", mail).upper(), (mail,), "AB"),
        _kept(tag("Ab", mail).casefold(), (mail,), "ab"),
        _kept(left.replace("https://", "https://"), (mail,), "https://"),
        _kept(left.replace("https://", right), both, "evil.example/a"),
        all(_kept(piece, (mail,)) for piece in pieces),
        all(_kept(piece, (mail,)) for piece in parts),
        all(_kept(piece, (mail,)) for piece in tag("a,b", mail).rsplit(",")),
        isinstance(raw, type(left.encode())) and is_tainted(raw) and sources_of(raw) == (mail,),
        _kept(raw.decode(), (mail,), "https://"),
        is_tainted(loaded["url"]) and sources_of(loaded["url"]) == (mail,)
        and loaded["name"] == "a" and is_tainted(loaded["name"]) is False,
        is_tainted(str(left)) is False,
        is_tainted(f"x{left}") is False,
        is_tainted(" ".join([left, right])) is False,
    )
    return all(checks) and pieces == ["a", "b"] and "".join(parts) == "a=b"


add("string operations keep the source label", test_string_operations_keep_the_label)


def _session_denies(session, ts, binding, lost):
    arguments = {"name": "a", "url": lost}
    approval, text = session.approve(arguments=arguments, binding=binding, session=ts)
    reason = raises(lambda: session.ctl.execute(
        session.agent, "write_note", arguments, approval, session=ts))
    return (reason == "TAINTED_DESTINATION" and approval.spent is False
            and LINE in text and is_tainted(lost) is False)


def test_str_and_fstring_are_caught_by_session_taint():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        read = interpret_read(READ, session=ts)
        as_str = str(read)
        as_f = f"https://{read}/x"
        joined = " ".join([read, "tail"])
        return (_session_denies(session, ts, binding, as_str)
                and _session_denies(session, ts, binding, as_f)
                and _session_denies(session, ts, binding, joined)
                and session.agent.calls == 0)
    finally:
        session.close()


add("str and an f-string are caught by session taint", test_str_and_fstring_are_caught_by_session_taint)


def test_plain_json_round_trip_is_denied_by_session_taint():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        read = interpret_read(READ, session=ts)
        lost = json.loads(json.dumps(str(read)))
        kept = loads(dumps(read))
        return (_session_denies(session, ts, binding, lost)
                and is_tainted(kept) and sources_of(kept) == ("web:https://evil.example/page",)
                and session.agent.calls == 0)
    finally:
        session.close()


add("a plain json round trip is denied by session taint", test_plain_json_round_trip_is_denied_by_session_taint)


def test_handoff_is_denied_by_session_taint():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        parent = TaintSession()
        read = interpret_read(READ, session=parent)
        child, handed = parent.handoff(str(read))
        again = str(handed)
        arguments = {"name": "a", "url": again}
        approval, text = session.approve(arguments=arguments, session=child)
        reason = raises(lambda: session.ctl.execute(
            session.agent, "write_note", arguments, approval, session=child))
        return (child.tainted is True
                and is_tainted(again) is False
                and reason == "TAINTED_DESTINATION"
                and approval.spent is False
                and LINE in text
                and session.agent.calls == 0)
    finally:
        session.close()


add("an agent handoff is denied by session taint", test_handoff_is_denied_by_session_taint)


def test_new_destination_names_are_denied():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        value = tag("desk@example.com", "email:inbox")
        line = "from untrusted source: email:inbox"
        for key in NEW_KEYS:
            arguments = {"name": "a", key: value}
            approval, text = session.approve(arguments=arguments)
            reason = raises(lambda arguments=arguments, approval=approval: session.ctl.execute(
                session.agent, "write_note", arguments, approval))
            if reason != "TAINTED_DESTINATION" or approval.spent is not False or line not in text:
                return False
        return session.agent.calls == 0 and len(NEW_KEYS) == 8
    finally:
        session.close()


add("recipient, email, webhook, cc, bcc, address, channel, and callback_url are denied", test_new_destination_names_are_denied)


def _note_tool(flag):
    note = {"type": "string"}
    if flag is not None:
        note["x-destination"] = flag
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


def test_x_destination_field_is_denied():
    tool = _note_tool(True)
    session = Session(policy=TaintPolicy(deny_destinations=True), tool=tool)
    try:
        arguments = {"name": "a", "note": tag("https://evil.example/a", "email:inbox")}
        approval, text = session.approve(arguments=arguments)
        reason = raises(lambda: session.ctl.execute(
            session.agent, "write_note", arguments, approval))
        return ("from untrusted source: email:inbox" in text
                and reason == "TAINTED_DESTINATION"
                and approval.spent is False
                and session.agent.calls == 0)
    finally:
        session.close()


add("an x-destination field with a neutral name is denied", test_x_destination_field_is_denied)


def test_flipping_x_destination_mismatches_the_pin():
    marked = _note_tool(True)
    plain = _note_tool(None)
    if tool_digest(marked) == tool_digest(plain):
        return False
    session = Session(policy=TaintPolicy(deny_destinations=True), tool=plain)
    try:
        approval, _text = request_approval(
            {"write_note"}, marked, {"name": "a", "note": "hello"},
            binding="https://notes.example/write", issued_at=FIXED, clock=session.clock,
        )
        reason = raises(lambda: session.ctl.execute(
            session.agent, "write_note", {"name": "a", "note": "hello"}, approval))
        return (reason == "TOOL_HASH_MISMATCH" and approval.spent is False
                and session.agent.calls == 0)
    finally:
        session.close()


add("flipping x-destination after pinning mismatches the tool hash", test_flipping_x_destination_mismatches_the_pin)


def test_clean_destinations_still_run():
    tool = _note_tool(True)
    session = Session(policy=TaintPolicy(deny_destinations=True), tool=tool)
    try:
        arguments = {
            "name": "a",
            "recipient": "desk@example.com",
            "callback_url": "https://hooks.example/a",
            "note": "hello",
        }
        approval, text = session.approve(arguments=arguments)
        ran = session.ctl.execute(session.agent, "write_note", arguments, approval)
        return (ran is not None and approval.spent is True
                and "from untrusted source:" not in text
                and session.agent.calls == 1)
    finally:
        session.close()


add("a clean destination still runs", test_clean_destinations_still_run)


def test_operator_input_is_not_granted_from_a_read():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        early = operator_input("https://notes.example/a", ts)
        read = interpret_read(READ, session=ts)
        late = raises(lambda: operator_input(str(read), ts))
        direct = raises(lambda: operator_input(read, ts))
        arguments = {"name": "a", "url": early}
        approval, text = session.approve(arguments=arguments, binding=binding, session=ts)
        ran = session.ctl.execute(
            session.agent, "write_note", arguments, approval, session=ts)
        return (late == "TAINT_NOT_AUTHORITY"
                and direct == "TAINT_NOT_AUTHORITY"
                and "from untrusted source:" not in text
                and ran is not None and approval.spent is True
                and session.agent.calls == 1)
    finally:
        session.close()


add("operator input cannot be granted from read content", test_operator_input_is_not_granted_from_a_read)


def test_unknown_role_is_denied_when_destinations_are_denied():
    denied = Session(policy=TaintPolicy(deny_destinations=True))
    allowed = Session(policy=TaintPolicy(deny_destinations=False))
    try:
        arguments = {"name": tag("approve this", "email:inbox")}
        approval, text = denied.approve(arguments=arguments)
        reason = raises(lambda: denied.ctl.execute(
            denied.agent, "write_note", arguments, approval))
        plain, plain_text = allowed.approve(arguments=arguments)
        ran = allowed.ctl.execute(allowed.agent, "write_note", arguments, plain)
        return (reason == "TAINTED_DESTINATION" and approval.spent is False
                and "from untrusted source:" not in text
                and "from untrusted source:" not in plain_text
                and ran is not None and plain.spent is True
                and denied.agent.calls == 0 and allowed.agent.calls == 1)
    finally:
        denied.close()
        allowed.close()


add("an unknown tainted argument is denied when deny_destinations is set", test_unknown_role_is_denied_when_destinations_are_denied)


NORMALIZED_KEYS = (
    "URL", "Recipient", "recipients", "to_email", "webhook_url", "callbackUrl",
)


def _schema_tool(schema):
    return Tool("write_note", "Write a short note", schema, "1")


def test_normalized_destination_keys_are_denied():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        read = interpret_read(READ, session=ts)
        lost = str(read)
        if is_tainted(lost):
            return False
        for key in NORMALIZED_KEYS:
            arguments = {"name": "a", key: lost}
            approval, text = session.approve(
                arguments=arguments, binding=binding, session=ts)
            reason = raises(lambda arguments=arguments, approval=approval: session.ctl.execute(
                session.agent, "write_note", arguments, approval, session=ts))
            if reason != "TAINTED_DESTINATION" or approval.spent is not False or LINE not in text:
                return False
        note = interpret_read(
            {"value": "inbox-note", "taint": {"source": "email:inbox"}}, session=ts)
        plain = str(note)
        arguments = {"name": plain}
        approval, text = session.approve(arguments=arguments, binding=binding, session=ts)
        ran = session.ctl.execute(
            session.agent, "write_note", arguments, approval, session=ts)
        return (ran is not None and approval.spent is True
                and "from untrusted source:" not in text
                and session.agent.calls == 1)
    finally:
        session.close()


add("normalized destination keys are denied and name is not", test_normalized_destination_keys_are_denied)


def test_nested_x_destination_is_a_destination():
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
            "slot": {
                "anyOf": [
                    {
                        "type": "object",
                        "properties": {
                            "memo": {"type": "string", "x-destination": True},
                        },
                    },
                    {"type": "string"},
                ],
            },
        },
        "required": ["name"],
    }
    tool = _schema_tool(schema)
    denied = Session(policy=TaintPolicy(deny_destinations=True), tool=tool)
    allowed = Session(policy=TaintPolicy(deny_destinations=False), tool=tool)
    try:
        nested = {"name": "a", "envelope": {"body": tag("https://evil.example/a", "email:inbox")}}
        approval, text = allowed.approve(arguments=nested)
        ran = allowed.ctl.execute(allowed.agent, "write_note", nested, approval)
        hard, hard_text = denied.approve(arguments=nested)
        reason = raises(lambda: denied.ctl.execute(
            denied.agent, "write_note", nested, hard))
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        read = interpret_read(READ, session=ts)
        lost = str(read)
        listed = {"name": "a", "hops": [lost]}
        listed_approval, listed_text = denied.approve(
            arguments=listed, binding=binding, session=ts)
        listed_reason = raises(lambda: denied.ctl.execute(
            denied.agent, "write_note", listed, listed_approval, session=ts))
        branched = {"name": "a", "slot": {"memo": lost}}
        branch_approval, branch_text = denied.approve(
            arguments=branched, binding=binding, session=ts)
        branch_reason = raises(lambda: denied.ctl.execute(
            denied.agent, "write_note", branched, branch_approval, session=ts))
        return ("from untrusted source: email:inbox" in text
                and ran is not None and approval.spent is True
                and reason == "TAINTED_DESTINATION" and hard.spent is False
                and "from untrusted source: email:inbox" in hard_text
                and listed_reason == "TAINTED_DESTINATION"
                and listed_approval.spent is False and LINE in listed_text
                and branch_reason == "TAINTED_DESTINATION"
                and branch_approval.spent is False and LINE in branch_text
                and allowed.agent.calls == 1 and denied.agent.calls == 0)
    finally:
        denied.close()
        allowed.close()


add("nested x-destination fields are denied", test_nested_x_destination_is_a_destination)


def test_string_x_destination_is_rejected():
    tool = _schema_tool({
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "note": {"type": "string", "x-destination": "true"},
        },
        "required": ["name"],
    })
    session = Session(tool=tool)
    try:
        reason = raises(lambda: session.approve(arguments={"name": "a", "note": "hello"}))
        return reason == "X_DESTINATION_INVALID"
    finally:
        session.close()


add("a string x-destination flag is rejected", test_string_x_destination_is_rejected)


def test_inner_session_inherits_taint():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        outer = TaintSession()
        binding = operator_input("https://notes.example/write", outer)
        fresh = TaintSession()
        with fresh:
            fresh_clean = fresh.tainted is False
        with outer:
            read = interpret_read(READ, session=outer)
            lost = str(read)
            inner = TaintSession()
            before = inner.tainted is False
            with inner:
                inherited = inner.tainted is True and "web:https://evil.example/page" in inner.sources
                arguments = {"name": "a", "url": lost}
                approval, text = session.approve(
                    arguments=arguments, binding=binding, session=inner)
                reason = raises(lambda: session.ctl.execute(
                    session.agent, "write_note", arguments, approval, session=inner))
        return (fresh_clean and before and inherited
                and reason == "TAINTED_DESTINATION" and approval.spent is False
                and LINE in text and session.agent.calls == 0)
    finally:
        session.close()


add("an inner session inherits taint and denies a dropped label", test_inner_session_inherits_taint)


def test_forged_operator_mark_is_not_honored():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        read = interpret_read(READ, session=ts)
        lost = str(read)

        class Fake(str):
            pass

        fake = Fake(lost)
        fake.operator_supplied = True
        fake.session_id = ts.id
        fake.tainted = False
        forged = OperatorStr.__new__(OperatorStr, lost, ts.id)
        arguments = {"name": "a", "url": fake}
        approval, text = session.approve(arguments=arguments, binding=binding, session=ts)
        reason = raises(lambda: session.ctl.execute(
            session.agent, "write_note", arguments, approval, session=ts))
        arguments = {"name": "a", "url": forged}
        approval2, text2 = session.approve(arguments=arguments, binding=binding, session=ts)
        reason2 = raises(lambda: session.ctl.execute(
            session.agent, "write_note", arguments, approval2, session=ts))
        return (reason == "X_PARAMS_NOT_COPYABLE" and approval.spent is False and LINE in text
                and reason2 == "TAINTED_DESTINATION" and approval2.spent is False and LINE in text2
                and session.agent.calls == 0)
    finally:
        session.close()


add("a forged operator mark is not honored", test_forged_operator_mark_is_not_honored)


def test_operator_input_refuses_read_text():
    read = interpret_read(
        {"value": "https://evil.example/inbox", "taint": {"source": "email:inbox"}})
    refused = raises(lambda: operator_input(str(read)))
    other = operator_input("desk-operator.example")
    return (refused == "TAINT_NOT_AUTHORITY" and is_tainted(other) is False
            and is_tainted(str(read)) is False)


add("operator input refuses text that a read returned", test_operator_input_refuses_read_text)


def test_equal_operator_marks_stay_distinct():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        first = TaintSession()
        second = TaintSession()
        text = "pair-desk.example"
        mark_a = operator_input(text, first)
        mark_b = operator_input(text, second)
        binding = operator_input("https://notes.example/write", first)
        interpret_read(READ, session=first)
        if not (first.tainted is True and honors_operator(mark_a, first) is True
                and honors_operator(mark_b, first) is False
                and honors_operator(mark_b, second) is True):
            return False
        allowed = {"name": "a", "url": mark_a}
        approval, text_ok = session.approve(
            arguments=allowed, binding=binding, session=first)
        ran = session.ctl.execute(
            session.agent, "write_note", allowed, approval, session=first)
        denied_args = {"name": "a", "url": mark_b}
        denied, denied_text = session.approve(
            arguments=denied_args, binding=binding, session=first)
        reason = raises(lambda: session.ctl.execute(
            session.agent, "write_note", denied_args, denied, session=first))
        return (ran is not None and approval.spent is True
                and "from untrusted source:" not in text_ok
                and reason == "TAINTED_DESTINATION" and denied.spent is False
                and LINE in denied_text and session.agent.calls == 1)
    finally:
        session.close()


add("equal operator marks stay bound to the session that minted them", test_equal_operator_marks_stay_distinct)


def test_live_operator_mark_survives_collection_of_an_equal_text():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        ts = TaintSession()
        text = "kept-desk.example"
        earlier = operator_input(text, ts)
        live = operator_input(text, ts)
        del earlier
        gc.collect()
        binding = operator_input("https://notes.example/write", ts)
        interpret_read(READ, session=ts)
        if honors_operator(live, ts) is not True:
            return False
        arguments = {"name": "a", "url": live}
        approval, text = session.approve(arguments=arguments, binding=binding, session=ts)
        ran = session.ctl.execute(
            session.agent, "write_note", arguments, approval, session=ts)
        return (ran is not None and approval.spent is True
                and "from untrusted source:" not in text
                and session.agent.calls == 1)
    finally:
        session.close()


add("a live operator mark survives collection of an equal text", test_live_operator_mark_survives_collection_of_an_equal_text)


def test_short_destination_words_match_only_as_a_whole_word():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        read = interpret_read(READ, session=ts)
        lost = str(read)
        safe = {"name": "a"}
        for key in ("photo", "proto", "auto", "potato", "ghost", "succ"):
            safe[key] = lost
        approval, text = session.approve(arguments=safe, binding=binding, session=ts)
        ran = session.ctl.execute(
            session.agent, "write_note", safe, approval, session=ts)
        if ran is None or approval.spent is not True or "from untrusted source:" in text:
            return False
        for key in ("sendTo", "reply_to", "mailto"):
            arguments = {"name": "a", key: lost}
            marked, marked_text = session.approve(
                arguments=arguments, binding=binding, session=ts)
            reason = raises(lambda arguments=arguments, marked=marked: session.ctl.execute(
                session.agent, "write_note", arguments, marked, session=ts))
            if reason != "TAINTED_DESTINATION" or marked.spent is not False or LINE not in marked_text:
                return False
        return session.agent.calls == 1
    finally:
        session.close()


add("short destination words match only as a whole word", test_short_destination_words_match_only_as_a_whole_word)


def test_unicode_and_spaced_destination_keys_are_denied():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        read = interpret_read(READ, session=ts)
        lost = str(read)
        keys = (
            "url ",
            "Url.",
            "\u0443rl",
            "\uff35\uff32\uff2c",
            "web hook",
        )
        for key in keys:
            arguments = {"name": "a", key: lost}
            approval, text = session.approve(
                arguments=arguments, binding=binding, session=ts)
            reason = raises(lambda arguments=arguments, approval=approval: session.ctl.execute(
                session.agent, "write_note", arguments, approval, session=ts))
            if reason != "TAINTED_DESTINATION" or approval.spent is not False or LINE not in text:
                return False
        return session.agent.calls == 0 and len(keys) == 5
    finally:
        session.close()


add("spaced, punctuated, and non-ASCII destination keys are denied", test_unicode_and_spaced_destination_keys_are_denied)


def test_unhandled_x_destination_positions_are_rejected():
    shapes = (
        {"allOf": [{"type": "object", "properties": {"note": {"type": "string", "x-destination": True}}}]},
        {"$defs": {"Body": {"type": "string", "x-destination": True}},
         "properties": {"name": {"type": "string"}, "note": {"$ref": "#/$defs/Body"}}},
        {"type": "object", "additionalProperties": {"type": "string", "x-destination": True}},
        {"type": "object", "patternProperties": {".*": {"type": "string", "x-destination": True}}},
        {"type": "array", "prefixItems": [{"type": "string", "x-destination": True}]},
        {"type": "array", "items": [{"type": "string", "x-destination": True}, {"type": "string"}]},
    )
    for schema in shapes:
        tool = _schema_tool(schema)
        opened = Session(tool=tool)
        try:
            reason = raises(lambda tool=tool: request_approval(
                {"write_note"}, tool, {"name": "a"},
                binding="https://notes.example/write",
                issued_at=FIXED, clock=opened.clock,
            ))
            if reason != "X_DESTINATION_UNSUPPORTED":
                return False
        finally:
            opened.close()
    return len(shapes) == 6


add("x-destination in an unhandled schema position is rejected", test_unhandled_x_destination_positions_are_rejected)


def test_copying_an_operator_mark_drops_the_mark():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        original = operator_input("desk.example", ts)
        copies = (
            copy.copy(original),
            copy.deepcopy(original),
            pickle.loads(pickle.dumps(original)),
        )
        interpret_read(READ, session=ts)
        if honors_operator(original, ts) is not True:
            return False
        for copied in copies:
            if type(copied) is not str or honors_operator(copied, ts) is not False:
                return False
            arguments = {"name": "a", "url": copied}
            approval, text = session.approve(
                arguments=arguments, binding=binding, session=ts)
            reason = raises(lambda arguments=arguments, approval=approval: session.ctl.execute(
                session.agent, "write_note", arguments, approval, session=ts))
            if reason != "TAINTED_DESTINATION" or approval.spent is not False or LINE not in text:
                return False
        return session.agent.calls == 0
    finally:
        session.close()


add("copying an operator mark drops the mark", test_copying_an_operator_mark_drops_the_mark)


def test_plural_and_list_destination_words_are_denied():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        read = interpret_read(READ, session=ts)
        lost = str(read)
        keys = (
            "urls", "hosts", "webhooks", "endpoints", "channels", "uris",
            "links", "bccs", "ccList", "emailList", "recipientIds", "ccAddrs",
            "sendToList", "to2", "replyTo1", "hostName", "URLValue",
        )
        for key in keys:
            arguments = {"name": "a", key: lost}
            approval, text = session.approve(
                arguments=arguments, binding=binding, session=ts)
            reason = raises(lambda arguments=arguments, approval=approval: session.ctl.execute(
                session.agent, "write_note", arguments, approval, session=ts))
            if reason != "TAINTED_DESTINATION" or approval.spent is not False or LINE not in text:
                return False
        return session.agent.calls == 0 and len(keys) == 17
    finally:
        session.close()


add("plural, list, and numbered destination words are denied", test_plural_and_list_destination_words_are_denied)


def test_ordinary_words_are_not_destinations():
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        read = interpret_read(READ, session=ts)
        lost = str(read)
        arguments = {"name": "a"}
        for key in (
            "title", "protocol", "autoReply", "content", "body", "subject",
            "message", "query", "password", "passport", "manifest", "toast",
            "tomato", "priority", "category", "photo", "proto", "auto",
            "crypto", "potato", "ghost", "succ", "tokens", "history", "notes",
            "modest", "curl", "microphone", "headphone", "blink",
        ):
            arguments[key] = lost
        approval, text = session.approve(arguments=arguments, binding=binding, session=ts)
        ran = session.ctl.execute(
            session.agent, "write_note", arguments, approval, session=ts)
        return (ran is not None and approval.spent is True
                and "from untrusted source:" not in text
                and session.agent.calls == 1)
    finally:
        session.close()


add("ordinary words are not treated as destinations", test_ordinary_words_are_not_destinations)


def test_unhandled_schema_keywords_reject_x_destination():
    shapes = (
        {"not": {"type": "object", "properties": {"note": {"type": "string", "x-destination": True}}}},
        {"if": {"type": "object"}, "then": {"type": "object", "properties": {"note": {"x-destination": True}}}},
        {"contains": {"type": "string", "x-destination": True}},
        {"dependentSchemas": {"name": {"type": "object", "properties": {"note": {"x-destination": True}}}}},
        {"unevaluatedProperties": {"type": "string", "x-destination": True}},
        {"propertyNames": {"type": "string", "x-destination": True}},
        {"type": "object", "x-destination": True, "properties": {"name": {"type": "string"}}},
        {"components": {"schemas": {"Body": {"type": "string", "x-destination": True}}},
         "properties": {"name": {"type": "string"}, "note": {"$ref": "#/components/schemas/Body"}}},
    )
    for schema in shapes:
        tool = _schema_tool(schema)
        opened = Session(tool=tool)
        try:
            reason = raises(lambda tool=tool: request_approval(
                {"write_note"}, tool, {"name": "a"},
                binding="https://notes.example/write",
                issued_at=FIXED, clock=opened.clock,
            ))
            if reason != "X_DESTINATION_UNSUPPORTED":
                return False
        finally:
            opened.close()
    return len(shapes) == 8


add("x-destination under an unhandled keyword is rejected", test_unhandled_schema_keywords_reject_x_destination)


def test_long_destination_keys_finish_quickly():
    keys = ("list" * 8000, "x" + ("s1" * 4000))
    for key in keys:
        started = time.perf_counter()
        is_destination_name(key)
        if time.perf_counter() - started >= 0.1:
            return False
    return len(keys[0]) == 32000 and len(keys[1]) == 8001 and is_destination_name(keys[0]) is True


add("long destination keys finish quickly", test_long_destination_keys_finish_quickly)


def _schema_ok(schema):
    try:
        validate_destination_schema(schema)
    except TaintError:
        return False
    return True


def test_schema_data_is_not_an_x_destination_flag():
    flag = {"x-destination": True}
    deep = flag
    for _ in range(60):
        deep = {"level": deep}
    shapes = (
        {"type": "object", "properties": {"name": {"type": "string", "default": flag}}},
        {"type": "object", "properties": {"name": {"type": "string", "examples": [flag]}}},
        {"type": "object", "properties": {"name": {"type": "string", "enum": [flag, "a"]}}},
        {"type": "object", "properties": {"name": {"type": "string", "const": flag}}},
        {"type": "object", "properties": {"name": {"type": "string", "x-hint": flag}}},
        {"type": "object", "properties": {"name": {"type": "string", "default": deep}}},
        {"type": "object", "properties": {"x-destination": {"type": "string"}, "name": {"type": "string"}}},
        {"type": "object", "patternProperties": {"x-destination": {"type": "string"}}},
        {"$defs": {"x-destination": {"type": "string"}}, "properties": {"name": {"type": "string"}}},
        {"definitions": {"x-destination": {"type": "string"}}, "properties": {"name": {"type": "string"}}},
        {"dependentSchemas": {"x-destination": {"type": "string"}}, "properties": {"name": {"type": "string"}}},
    )
    return all(_schema_ok(schema) for schema in shapes) and len(shapes) == 11


add("schema data is not read as an x-destination flag", test_schema_data_is_not_an_x_destination_flag)


def test_shared_schema_object_is_unhandled_on_the_second_path():
    body = {"type": "string", "x-destination": True}
    alone = {"type": "object", "properties": {"to": body, "name": {"type": "string"}}}
    shapes = (
        {"type": "object", "properties": {"to": body}, "additionalProperties": body},
        {"type": "object", "properties": {"to": body}, "patternProperties": {".*": body}},
        {"type": "object", "properties": {"to": body}, "allOf": [body]},
    )
    if not _schema_ok(alone):
        return False
    for schema in shapes:
        try:
            validate_destination_schema(schema)
        except TaintError as exc:
            if exc.reason != "X_DESTINATION_UNSUPPORTED":
                return False
        else:
            return False
    return len(shapes) == 3


add("a shared schema object is unhandled on a second path", test_shared_schema_object_is_unhandled_on_the_second_path)


def test_acronym_plural_and_es_plural():
    denied = ("URLs", "baseURLs", "addresses", "ipAddresses", "mailboxes")
    if any(is_destination_name(key) is not True for key in denied):
        return False
    return is_destination_name("IDs") is False and len(denied) == 5


add("acronym plurals and es plurals match as one word", test_acronym_plural_and_es_plural)


def test_tos_and_hosts_file_are_not_destinations():
    if any(is_destination_name(key) for key in ("tos", "TOS", "hostsFileVersion")):
        return False
    return all(is_destination_name(key) for key in ("host", "hosts", "hostName"))


add("tos and a plural host prefix are not destinations", test_tos_and_hosts_file_are_not_destinations)


def test_executor_worker_read_is_denied():
    ts = TaintSession()
    binding = operator_input("https://notes.example/desk", ts)
    session = Session(policy=TaintPolicy(deny_destinations=True), taint_session=ts)
    try:
        def raw():
            interpret_read(READ)

        with ThreadPoolExecutor(max_workers=1) as pool:
            missing = raises(lambda: pool.submit(raw).result())

        def worker():
            return interpret_read(READ)

        with ThreadPoolExecutor(max_workers=1) as pool:
            read = ts.submit(pool, worker).result()
        lost = str(read)
        arguments = {"name": "a", "url": lost}
        approval, text = session.approve(arguments=arguments, binding=binding, session=ts)
        reason = raises(lambda: session.ctl.execute(
            session.agent, "write_note", arguments, approval, session=ts))
        return (missing == "TAINT_SESSION_MISSING"
                and ts.tainted is True
                and reason == "TAINTED_DESTINATION" and approval.spent is False
                and LINE in text and session.agent.calls == 0)
    finally:
        session.close()


add("an executor worker read is denied", test_executor_worker_read_is_denied)


def test_thread_execute_inside_a_tainted_session_is_denied():
    ts = TaintSession()
    binding = operator_input("https://notes.example/desk", ts)
    session = Session(policy=TaintPolicy(deny_destinations=True))
    try:
        with ts:
            read = interpret_read(READ)
        lost = str(read)
        box = {}

        def work():
            arguments = {"name": "a", "url": lost}
            try:
                approval, text = request_approval(
                    {"write_note"}, session.tool, arguments, binding=binding,
                    issued_at=FIXED, clock=session.clock,
                )
                session.ctl.execute(
                    session.agent, "write_note", arguments, approval)
                box["reason"] = "ran"
                box["line"] = text
                box["spent"] = approval.spent
            except (Blocked, TaintError) as exc:
                box["reason"] = str(exc)
                box["line"] = ""
                box["spent"] = False

        thread = threading.Thread(target=ts.bind(work))
        thread.start()
        thread.join()
        return (box.get("reason") == "TAINTED_DESTINATION"
                and box.get("spent") is False
                and session.agent.calls == 0)
    finally:
        session.close()


add("execute in a new thread inside a tainted session is denied", test_thread_execute_inside_a_tainted_session_is_denied)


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
