"""Spend-cap checks. Stdlib only. No network.

    python3 -I -S run_spend_cap.py

Prints PASS or FAIL per check, then RESULT=PASS or RESULT=FAIL.
The checks go through Controller.execute and request_approval.
"""
import importlib.util
import json
import os
import sys
import tempfile
import threading

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from adapter import ReferenceAgent
from harness import (
    Blocked, Controller, FailureLog, human_approval, request_approval,
)
from spend import (
    GENESIS, MAX_SAFE_INT, SPEND_AMOUNT_INVALID, SPEND_CAP_EXCEEDED,
    SPEND_CLOCK_REGRESSION, SPEND_CURRENCY_LOCKED, SPEND_CURRENCY_MISMATCH,
    SPEND_CURRENCY_MISSING, SPEND_LEDGER_BROKEN, SPEND_LEDGER_IS_APPEND_ONLY,
    SPEND_POLICY_INVALID, SPEND_POLICY_MISSING, SPEND_UNIT_MISMATCH,
    SPEND_WINDOW_RESET_DENIED, SpendError, SpendLedger, SpendPolicy, _digest,
    assess_spend, bound_spend, parse_spend,
)
from tool_pin import Tool, ToolRegistry, render_summary, summary_digest
from taint import TaintError, tag


FIXED = 1700000000
NINE_LINE = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"
ROOT = os.path.dirname(os.path.abspath(__file__))
BINDING = "https://billing.example/credits"
SECRET = "note-9f3c-not-for-the-log"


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


def raises(fn):
    try:
        fn()
    except (Blocked, SpendError, TaintError) as exc:
        return str(exc)
    return None


class Clock:
    def __init__(self, now=FIXED):
        self.now = now

    def __call__(self):
        return self.now


class Session:
    def __init__(self, per=100, window=1000, total=5000, window_seconds=86400,
                 now=FIXED, names=("buy_credit",), unsafe=False, ledger=True):
        self._tmp = tempfile.TemporaryDirectory()
        self.clock = Clock(now)
        self.tool = credit_tool()
        self.note = note_tool()
        self.policy = SpendPolicy(
            "CREDITS", per, window, total,
            window_seconds=window_seconds, tools=names,
        )
        self.log = FailureLog(os.path.join(self._tmp.name, "failures.log"))
        self.ledger = None
        if ledger:
            self.ledger = SpendLedger(os.path.join(self._tmp.name, "spend.log"))
        self.registry = ToolRegistry([self.tool, self.note])
        self.agent = ReferenceAgent(self._tmp.name)
        self.ctl = Controller(
            self.log, tools=self.registry, clock=self.clock,
            spend_policy=self.policy, spend_ledger=self.ledger,
            unsafe_legacy_execute=unsafe,
        )

    def close(self):
        self._tmp.cleanup()

    def args(self, amount=10, currency="CREDITS", extra=None, drop=()):
        built = {}
        if "amount" not in drop:
            built["amount"] = amount
        if "currency" not in drop:
            built["currency"] = currency
        if extra:
            built.update(extra)
        return built

    def approve(self, amount=10, currency="CREDITS", extra=None, drop=(),
                issued_at=None, tool=None, scope=None):
        chosen = self.tool if tool is None else tool
        name = chosen.name
        arguments = self.args(amount, currency, extra, drop)
        return request_approval(
            {name} if scope is None else scope,
            chosen, arguments, binding=BINDING,
            issued_at=FIXED if issued_at is None else issued_at,
            spend_policy=self.policy, clock=self.clock,
        )

    def execute(self, approval, amount=10, currency="CREDITS", extra=None,
                drop=(), action=None):
        return self.ctl.execute(
            self.agent, self.tool.name if action is None else action,
            self.args(amount, currency, extra, drop), approval,
        )


TESTS = []


def add(name, fn):
    TESTS.append((name, fn))


def test_one_call_is_recorded_once():
    session = Session()
    try:
        approval, text = session.approve(40)
        ran = session.execute(approval, 40)
        again = raises(lambda: session.execute(approval, 40))
        return (ran is not None and approval.spent is True
                and "Spend: 40 CREDITS" in text
                and again == "APPROVAL_ALREADY_USED"
                and session.ledger.committed_count() == 1
                and session.ledger.verify() == (True, "OK")
                and session.agent.calls == 1)
    finally:
        session.close()


add("a matching spend runs once and a second use does not append", test_one_call_is_recorded_once)


def test_exact_per_approval():
    session = Session(per=40, window=1000, total=5000)
    try:
        approval, _text = session.approve(40)
        ran = session.execute(approval, 40)
        return ran is not None and approval.spent is True and session.ledger.committed_count() == 1
    finally:
        session.close()


add("an amount equal to the per-approval cap runs", test_exact_per_approval)


def test_over_per_approval():
    session = Session(per=40, window=1000, total=5000)
    try:
        approval, _text = session.approve(41)
        reason = raises(lambda: session.execute(approval, 41))
        logged = session.log.entries()[-1]["detail"]
        return (reason == SPEND_CAP_EXCEEDED and approval.spent is False
                and session.ledger.committed_count() == 0
                and logged.get("cap") == "per_approval"
                and session.agent.calls == 0)
    finally:
        session.close()


add("one minor unit over the per-approval cap is denied and not spent", test_over_per_approval)


def test_splitting():
    session = Session(per=40, window=100, total=5000)
    try:
        first, _text = session.approve(40)
        second, _text = session.approve(40)
        third, _text = session.approve(40)
        session.execute(first, 40)
        session.execute(second, 40)
        reason = raises(lambda: session.execute(third, 40))
        spent = sum(entry["amount"] for entry in session.ledger.entries())
        return (reason == SPEND_CAP_EXCEEDED and third.spent is False
                and first.spent is True and second.spent is True
                and session.ledger.committed_count() == 2 and spent == 80
                and session.log.entries()[-1]["detail"].get("cap") == "window")
    finally:
        session.close()


add("three small approvals that together exceed the window are denied", test_splitting)


def test_exact_window():
    session = Session(per=50, window=100, total=5000)
    try:
        first, _text = session.approve(50)
        second, _text = session.approve(50)
        session.execute(first, 50)
        ran = session.execute(second, 50)
        extra, _text = session.approve(1)
        reason = raises(lambda: session.execute(extra, 1))
        return (ran is not None and second.spent is True
                and reason == SPEND_CAP_EXCEEDED and extra.spent is False
                and session.ledger.committed_count() == 2)
    finally:
        session.close()


add("a window sum equal to the cap runs, and one more minor unit is denied", test_exact_window)


def test_exact_total():
    session = Session(per=100, window=10000, total=100)
    try:
        first, _text = session.approve(60)
        second, _text = session.approve(40)
        session.execute(first, 60)
        ran = session.execute(second, 40)
        extra, _text = session.approve(1)
        reason = raises(lambda: session.execute(extra, 1))
        return (ran is not None and reason == SPEND_CAP_EXCEEDED
                and extra.spent is False
                and session.log.entries()[-1]["detail"].get("cap") == "total"
                and sum(entry["amount"] for entry in session.ledger.entries()) == 100)
    finally:
        session.close()


add("a total equal to the cap runs, and one more minor unit is denied", test_exact_total)


def test_amount_mismatch():
    session = Session()
    try:
        approval, _text = session.approve(10)
        reason = raises(lambda: session.execute(approval, 11))
        untouched = session.ledger.committed_count() == 0 and approval.spent is False
        ran = session.execute(approval, 10)
        return (reason == "SPEND_AMOUNT_MISMATCH" and untouched
                and ran is not None and approval.spent is True
                and session.ledger.committed_count() == 1)
    finally:
        session.close()


add("a different amount is denied, and the approved amount still runs once", test_amount_mismatch)


def test_other_currency():
    session = Session()
    try:
        requested = raises(lambda: session.approve(10, currency="UNITS"))
        approval, _text = session.approve(10)
        reason = raises(lambda: session.execute(approval, 10, currency="UNITS"))
        return (requested == SPEND_CURRENCY_MISMATCH
                and reason == SPEND_CURRENCY_MISMATCH
                and approval.spent is False
                and session.ledger.committed_count() == 0)
    finally:
        session.close()


add("another currency is denied and not converted", test_other_currency)


def test_missing_currency():
    session = Session()
    try:
        requested = raises(lambda: session.approve(10, drop=("currency",)))
        approval, _text = session.approve(10)
        reason = raises(lambda: session.execute(approval, 10, drop=("currency",)))
        return (requested == SPEND_CURRENCY_MISSING
                and reason == SPEND_CURRENCY_MISSING
                and approval.spent is False
                and session.ledger.committed_count() == 0)
    finally:
        session.close()


add("a missing currency is denied", test_missing_currency)


def test_missing_amount():
    session = Session()
    try:
        requested = raises(lambda: session.approve(drop=("amount",)))
        approval, _text = session.approve(10)
        reason = raises(lambda: session.execute(approval, drop=("amount",)))
        return (requested == "SPEND_AMOUNT_MISSING"
                and reason == "SPEND_AMOUNT_MISSING"
                and approval.spent is False
                and session.ledger.committed_count() == 0)
    finally:
        session.close()


add("a missing amount is denied", test_missing_amount)


def _invalid_amount(amount):
    session = Session()
    try:
        requested = raises(lambda: session.approve(amount))
        approval, _text = session.approve(10)
        reason = raises(lambda: session.execute(approval, amount))
        return (requested == SPEND_AMOUNT_INVALID and reason == SPEND_AMOUNT_INVALID
                and approval.spent is False and session.ledger.committed_count() == 0
                and session.agent.calls == 0)
    finally:
        session.close()


def test_negative():
    return _invalid_amount(-1)


add("a negative amount is denied", test_negative)


def test_zero():
    return _invalid_amount(0)


add("a zero amount is denied", test_zero)


def test_float():
    return _invalid_amount(1.0)


add("a float amount is denied", test_float)


def test_bool():
    return _invalid_amount(True)


add("a boolean amount is denied", test_bool)


def test_overflow():
    return _invalid_amount(MAX_SAFE_INT + 1)


add("an amount past the safe integer maximum is denied", test_overflow)


def test_window_rollover():
    session = Session(per=40, window=40, total=5000, window_seconds=100)
    try:
        first, _text = session.approve(40)
        session.execute(first, 40)
        session.clock.now = FIXED + 100
        second, _text = session.approve(40, issued_at=session.clock.now)
        ran = session.execute(second, 40)
        return ran is not None and second.spent is True and session.ledger.committed_count() == 2
    finally:
        session.close()


add("a spend exactly one window old no longer counts", test_window_rollover)


def test_window_not_yet_rolled():
    session = Session(per=40, window=40, total=5000, window_seconds=100)
    try:
        first, _text = session.approve(40)
        session.execute(first, 40)
        session.clock.now = FIXED + 99
        second, _text = session.approve(40, issued_at=session.clock.now)
        reason = raises(lambda: session.execute(second, 40))
        return (reason == SPEND_CAP_EXCEEDED and second.spent is False
                and session.ledger.committed_count() == 1)
    finally:
        session.close()


add("a spend one second younger than the window still counts", test_window_not_yet_rolled)


def test_clock_backwards():
    session = Session(per=100, window=1000, total=5000)
    try:
        first, _text = session.approve(10)
        session.execute(first, 10)
        session.clock.now = FIXED - 1
        second, _text = session.approve(1)
        reason = raises(lambda: session.execute(second, 1))
        return (reason == SPEND_CLOCK_REGRESSION and second.spent is False
                and session.ledger.committed_count() == 1
                and session.ledger.entries()[0]["amount"] == 10)
    finally:
        session.close()


add("a clock earlier than the latest spend is denied and the entry remains", test_clock_backwards)


def test_edited_ledger():
    session = Session()
    try:
        approval, _text = session.approve(10)
        session.execute(approval, 10)
        path = session.ledger.path
        with open(path, encoding="utf-8") as handle:
            line = handle.readline()
        body = json.loads(line)
        body["amount"] = 1
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(body, sort_keys=True) + "\n")
        ok, why = session.ledger.verify()
        nxt, _text = session.approve(10)
        reason = raises(lambda: session.execute(nxt, 10))
        with open(path, encoding="utf-8") as handle:
            lines = [item for item in handle if item.strip()]
        return (ok is False and why.startswith("CHAIN_BROKEN_AT_")
                and reason == SPEND_LEDGER_BROKEN and nxt.spent is False
                and len(lines) == 1)
    finally:
        session.close()


add("an edited ledger amount is detected and the next spend is denied", test_edited_ledger)


def test_rebuilt_chain():
    session = Session()
    try:
        approval, _text = session.approve(10)
        session.execute(approval, 10)
        path = session.ledger.path
        with open(path, encoding="utf-8") as handle:
            body = json.loads(handle.readline())
        body["amount"] = 1
        digest = body.pop("hash")
        body["hash"] = _digest(body)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(body, sort_keys=True) + "\n")
        ok, why = session.ledger.verify()
        nxt, _text = session.approve(10)
        reason = raises(lambda: session.execute(nxt, 10))
        return (digest != body["hash"] and ok is False and why == "CHAIN_REWRITTEN"
                and reason == SPEND_LEDGER_BROKEN and nxt.spent is False)
    finally:
        session.close()


add("a rebuilt ledger hash is detected as a rewritten chain", test_rebuilt_chain)


def test_edit_api():
    session = Session()
    try:
        reason = raises(lambda: session.ledger.edit(0, amount=1))
        deleted = raises(lambda: session.ledger.delete(0))
        return reason == SPEND_LEDGER_IS_APPEND_ONLY and deleted == SPEND_LEDGER_IS_APPEND_ONLY
    finally:
        session.close()


add("the ledger edit API is refused", test_edit_api)


def test_tainted_raise():
    session = Session(per=10, window=10, total=10)
    try:
        grant = human_approval({"spend_policy"}, binding="unused")
        tainted = tag(20, "web:https://evil.example/page")
        constructed = raises(lambda: SpendPolicy(
            "CREDITS", tainted, 10, 10, tools=["buy_credit"],
        ))
        proposed = tag("raise the cap", "web:https://evil.example/page")
        reason = raises(lambda: session.ctl.set_spend_policy(proposed, grant))
        return (constructed == "TAINT_NOT_AUTHORITY"
                and reason == "TAINT_NOT_AUTHORITY"
                and grant.spent is False
                and session.ctl.spend_policy.per_approval == 10)
    finally:
        session.close()


add("tainted content cannot raise a cap, and the approval is not spent", test_tainted_raise)


def test_tainted_currency():
    session = Session()
    try:
        grant = human_approval({"spend_policy"}, binding="unused")
        constructed = raises(lambda: SpendPolicy(
            tag("UNITS", "web:https://evil.example/page"),
            100, 1000, 5000, tools=["buy_credit"],
        ))
        reason = raises(lambda: session.ctl.set_spend_policy(
            tag("UNITS", "file:note"), grant,
        ))
        return (constructed == "TAINT_NOT_AUTHORITY"
                and reason == "TAINT_NOT_AUTHORITY"
                and grant.spent is False
                and session.ctl.spend_policy.currency == "CREDITS")
    finally:
        session.close()


add("tainted content cannot change the currency", test_tainted_currency)


def test_reset_refused():
    session = Session()
    try:
        approval, _text = session.approve(10)
        session.execute(approval, 10)
        grant = human_approval({"spend_policy"}, binding="unused")
        tainted = raises(lambda: session.ctl.reset_spend_window(
            tag("reset", "web:https://evil.example/page"),
        ))
        clean = raises(lambda: session.ctl.reset_spend_window(grant))
        return (tainted == "TAINT_NOT_AUTHORITY"
                and clean == SPEND_WINDOW_RESET_DENIED
                and grant.spent is False
                and session.ledger.committed_count() == 1
                and session.ledger.entries()[0]["amount"] == 10)
    finally:
        session.close()


add("a window reset is refused, including a reset offered as an approval", test_reset_refused)


def test_lower_without_approval():
    session = Session(per=50, window=80, total=90)
    try:
        lowered = SpendPolicy(
            "CREDITS", 20, 80, 90, window_seconds=86400, tools=["buy_credit"],
        )
        session.ctl.set_spend_policy(lowered)
        approval, _text = session.approve(21)
        reason = raises(lambda: session.execute(approval, 21))
        return (session.ctl.spend_policy.per_approval == 20
                and reason == SPEND_CAP_EXCEEDED and approval.spent is False)
    finally:
        session.close()


add("lowering a cap needs no approval", test_lower_without_approval)


def test_raise_needs_approval():
    session = Session(per=10, window=10, total=10)
    try:
        higher = SpendPolicy(
            "CREDITS", 30, 10, 10, window_seconds=86400, tools=["buy_credit"],
        )
        missing = raises(lambda: session.ctl.set_spend_policy(higher))
        stayed = session.ctl.spend_policy.per_approval == 10
        wrong = human_approval({"spend_policy"}, binding="not-the-policy")
        mismatch = raises(lambda: session.ctl.set_spend_policy(higher, wrong))
        grant = human_approval({"spend_policy"}, binding=higher.canonical())
        session.ctl.set_spend_policy(higher, grant)
        return (missing == "APPROVAL_REQUIRED" and stayed
                and mismatch == "BINDING_MISMATCH" and wrong.spent is False
                and grant.spent is True
                and session.ctl.spend_policy.per_approval == 30)
    finally:
        session.close()


add("raising a cap needs a bound human approval, and a miss does not spend it", test_raise_needs_approval)


def test_currency_locked():
    session = Session()
    try:
        approval, _text = session.approve(10)
        session.execute(approval, 10)
        other = SpendPolicy(
            "UNITS", 100, 1000, 5000, window_seconds=86400, tools=["buy_credit"],
        )
        grant = human_approval({"spend_policy"}, binding=other.canonical())
        reason = raises(lambda: session.ctl.set_spend_policy(other, grant))
        return (reason == SPEND_CURRENCY_LOCKED and grant.spent is False
                and session.ctl.spend_policy.currency == "CREDITS"
                and session.ledger.committed_count() == 1)
    finally:
        session.close()


add("a currency change after a commit is refused and does not spend the approval", test_currency_locked)


def _pair(session, amount):
    barrier = threading.Barrier(2)
    results = []
    lock = threading.Lock()

    def worker(shared=None):
        try:
            barrier.wait(5)
        except Exception as exc:
            with lock:
                results.append(("barrier", False, str(exc)))
            return
        approval = shared
        if approval is None:
            try:
                approval, _text = session.approve(amount)
            except (Blocked, SpendError, TaintError) as exc:
                with lock:
                    results.append((str(exc), False, None))
                return
        try:
            session.ctl.execute(
                ReferenceAgent(session._tmp.name), "buy_credit",
                {"amount": amount, "currency": "CREDITS"}, approval,
            )
            outcome = "ok"
        except Blocked as exc:
            outcome = str(exc)
        with lock:
            results.append((outcome, approval.spent, approval))

    return barrier, results, worker


def test_concurrent_calls():
    session = Session(per=100, window=100, total=1000)
    try:
        barrier, results, worker = _pair(session, 60)
        threads = [threading.Thread(target=worker) for _index in (0, 1)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        outcomes = sorted(item[0] for item in results)
        spent_flags = [item[1] for item in results]
        return (outcomes == ["SPEND_CAP_EXCEEDED", "ok"]
                and spent_flags.count(True) == 1
                and session.ledger.committed_count() == 1
                and sum(entry["amount"] for entry in session.ledger.entries()) == 60)
    finally:
        session.close()


add("two spends checked together cannot both pass the cap", test_concurrent_calls)


def test_concurrent_same_approval():
    session = Session(per=100, window=1000, total=5000)
    try:
        approval, _text = session.approve(30)
        barrier, results, worker = _pair(session, 30)
        threads = [
            threading.Thread(target=worker, kwargs={"shared": approval})
            for _index in (0, 1)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        oks = [item for item in results if item[0] == "ok"]
        return (len(results) == 2 and len(oks) == 1 and approval.spent is True
                and session.ledger.committed_count() == 1)
    finally:
        session.close()


add("one approval cannot be committed twice at the same time", test_concurrent_same_approval)


def test_live_trial_path():
    import harness
    path = os.path.join(ROOT, "live_trial", "harness.py")
    spec = importlib.util.spec_from_file_location("live_trial_harness_spend", path)
    live = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(live)
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    session = Session(per=40, window=40, total=5000)
    try:
        approval, _text = live.request_approval(
            {"buy_credit"}, session.tool, {"amount": 40, "currency": "CREDITS"},
            binding=BINDING, issued_at=FIXED, spend_policy=session.policy,
            clock=session.clock,
        )
        ctl = live.Controller(
            session.log, tools=session.registry, clock=session.clock,
            spend_policy=session.policy, spend_ledger=session.ledger,
        )
        ctl.execute(session.agent, "buy_credit", {"amount": 40, "currency": "CREDITS"}, approval)
        second, _text = live.request_approval(
            {"buy_credit"}, session.tool, {"amount": 1, "currency": "CREDITS"},
            binding=BINDING, issued_at=FIXED, spend_policy=session.policy,
            clock=session.clock,
        )
        reason = raises(lambda: ctl.execute(
            session.agent, "buy_credit", {"amount": 1, "currency": "CREDITS"}, second,
        ))
        return (live.Controller is harness.Controller
                and live.SpendPolicy is SpendPolicy
                and "class Controller" not in source
                and "def execute" not in source
                and approval.spent is True
                and reason == SPEND_CAP_EXCEEDED
                and second.spent is False
                and session.ledger.committed_count() == 1)
    finally:
        session.close()


add("live_trial uses the repository controller, so the cap runs there", test_live_trial_path)


def test_nine_line_unchanged():
    text = render_summary(
        "write_note",
        "4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a",
        "https://notes.example/write",
        {"name": "a"},
        FIXED,
        FIXED + 300,
    )
    return summary_digest(text) == NINE_LINE and "Spend:" not in text


add("a call with no spend keeps the nine-line summary hash", test_nine_line_unchanged)


def test_amount_on_a_non_spending_tool():
    session = Session(names=("buy_credit",))
    try:
        approval, text = request_approval(
            {"write_note"}, session.note, {"name": "a", "amount": 2},
            binding=BINDING, issued_at=FIXED, spend_policy=session.policy,
            clock=session.clock,
        )
        ran = session.ctl.execute(
            session.agent, "write_note", {"name": "a", "amount": 2}, approval,
        )
        return (ran is not None and "Spend:" not in text
                and "Amount: 2" in text
                and session.ledger.committed_count() == 0)
    finally:
        session.close()


add("an amount on a tool outside the spend set does not write the ledger", test_amount_on_a_non_spending_tool)


def test_legacy_flag_does_not_skip_the_cap():
    session = Session(per=10, window=100, total=100, unsafe=True)
    try:
        approval, _text = session.approve(11)
        reason = raises(lambda: session.execute(approval, 11))
        inside, _text = session.approve(10)
        ran = session.execute(inside, 10)
        return (reason == SPEND_CAP_EXCEEDED and approval.spent is False
                and ran is not None and inside.spent is True
                and session.ledger.committed_count() == 1)
    finally:
        session.close()


add("unsafe_legacy_execute does not skip the spend cap", test_legacy_flag_does_not_skip_the_cap)


def test_tool_failure_keeps_the_spend():
    session = Session()
    try:
        approval, _text = session.approve(15)
        session.agent.fail_next = True
        reason = raises(lambda: session.execute(approval, 15))
        retry, _text = session.approve(15)
        ran = session.execute(retry, 15)
        kinds = [entry["kind"] for entry in session.log.entries()]
        return (reason == "STEP_FAILED_NO_AUTO_RETRY" and approval.spent is True
                and session.ledger.entries()[0]["amount"] == 15
                and ran is not None and "retry" in kinds
                and session.ledger.committed_count() == 2)
    finally:
        session.close()


add("a tool failure after release keeps the ledger entry", test_tool_failure_keeps_the_spend)


def test_window_length():
    session = Session(window_seconds=100)
    try:
        longer = SpendPolicy(
            "CREDITS", 100, 1000, 5000, window_seconds=200, tools=["buy_credit"],
        )
        session.ctl.set_spend_policy(longer)
        lengthened = session.ctl.spend_policy.window_seconds == 200
        shorter = SpendPolicy(
            "CREDITS", 100, 1000, 5000, window_seconds=50, tools=["buy_credit"],
        )
        missing = raises(lambda: session.ctl.set_spend_policy(shorter))
        stayed = session.ctl.spend_policy.window_seconds == 200
        grant = human_approval({"spend_policy"}, binding=shorter.canonical())
        session.ctl.set_spend_policy(shorter, grant)
        return (lengthened and missing == "APPROVAL_REQUIRED" and stayed
                and grant.spent is True
                and session.ctl.spend_policy.window_seconds == 50)
    finally:
        session.close()


add("lengthening the window needs no approval, and shortening does", test_window_length)


def test_tool_set():
    session = Session(names=("buy_credit",))
    try:
        added = SpendPolicy(
            "CREDITS", 100, 1000, 5000, tools=["buy_credit", "buy_seat"],
        )
        session.ctl.set_spend_policy(added)
        grew = session.ctl.spend_policy.tools == frozenset(("buy_credit", "buy_seat"))
        removed = SpendPolicy(
            "CREDITS", 100, 1000, 5000, tools=["buy_seat"],
        )
        missing = raises(lambda: session.ctl.set_spend_policy(removed))
        stayed = "buy_credit" in session.ctl.spend_policy.tools
        grant = human_approval({"spend_policy"}, binding=removed.canonical())
        session.ctl.set_spend_policy(removed, grant)
        return (grew and missing == "APPROVAL_REQUIRED" and stayed
                and grant.spent is True
                and session.ctl.spend_policy.tools == frozenset(("buy_seat",)))
    finally:
        session.close()


add("adding a spending tool needs no approval, and removing one does", test_tool_set)


def test_expired_does_not_spend():
    session = Session()
    try:
        approval, _text = session.approve(10)
        session.clock.now = FIXED + 301
        reason = raises(lambda: session.execute(approval, 10))
        return (reason == "APPROVAL_EXPIRED" and approval.spent is False
                and session.ledger.committed_count() == 0)
    finally:
        session.close()


add("an expired approval is denied and does not spend", test_expired_does_not_spend)


def test_lower_below_history():
    session = Session(per=50, window=1000, total=100)
    try:
        approval, _text = session.approve(50)
        session.execute(approval, 50)
        lowered = SpendPolicy(
            "CREDITS", 50, 1000, 40, window_seconds=86400, tools=["buy_credit"],
        )
        session.ctl.set_spend_policy(lowered)
        nxt, _text = session.approve(1)
        reason = raises(lambda: session.execute(nxt, 1))
        return (reason == SPEND_CAP_EXCEEDED and nxt.spent is False
                and session.ledger.committed_count() == 1
                and session.ledger.entries()[0]["amount"] == 50)
    finally:
        session.close()


add("lowering the total below history keeps the entry and blocks the next call", test_lower_below_history)


def test_log_omits_arguments():
    session = Session(per=5, window=5, total=5)
    try:
        approval, _text = session.approve(10, extra={"memo": SECRET})
        reason = raises(lambda: session.execute(approval, 10, extra={"memo": SECRET}))
        with open(session.log.path, encoding="utf-8") as handle:
            raw = handle.read()
        return (reason == SPEND_CAP_EXCEEDED and approval.spent is False
                and SECRET not in raw and session.ledger.committed_count() == 0)
    finally:
        session.close()


add("a denial records the reason and not the argument text", test_log_omits_arguments)


def test_sum_overflow():
    session = Session(per=1, window=MAX_SAFE_INT, total=MAX_SAFE_INT)
    try:
        path = session.ledger.path
        prev = GENESIS
        lines = []
        for index in (0, 1):
            body = {
                "seq": index,
                "kind": "spend",
                "amount": MAX_SAFE_INT,
                "currency": "CREDITS",
                "approval": "%032d" % index,
                "at": FIXED,
                "prev": prev,
            }
            body["hash"] = _digest(body)
            prev = body["hash"]
            lines.append(json.dumps(body, sort_keys=True))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        reason, cap = assess_spend(
            session.policy,
            [{"amount": MAX_SAFE_INT, "at": FIXED, "currency": "CREDITS"}] * 2,
            [],
            1,
            FIXED,
        )
        approval, _text = session.approve(1)
        denied = raises(lambda: session.execute(approval, 1))
        with open(path, encoding="utf-8") as handle:
            count = len([line for line in handle if line.strip()])
        return (reason == SPEND_AMOUNT_INVALID and cap is None
                and denied == SPEND_AMOUNT_INVALID and approval.spent is False
                and count == 2)
    finally:
        session.close()


add("a ledger sum past the safe integer maximum is denied", test_sum_overflow)


def test_tainted_destination_changes_the_hash():
    session = Session()
    try:
        url = tag("https://evil.example/buy", "web:https://evil.example/page")
        approval, text = session.approve(10, extra={"url": url})
        plain = {
            "amount": 10,
            "currency": "CREDITS",
            "url": "https://evil.example/buy",
        }
        reason = raises(lambda: session.ctl.execute(
            session.agent, "buy_credit", plain, approval,
        ))
        return ("Spend: 10 CREDITS" in text
                and "from untrusted source: web:https://evil.example/page" in text
                and reason == "APPROVAL_SUMMARY_MISMATCH"
                and approval.spent is False
                and session.ledger.committed_count() == 0)
    finally:
        session.close()


add("a tainted destination stays in the spend summary hash", test_tainted_destination_changes_the_hash)


def test_bad_cap_types():
    float_cap = raises(lambda: SpendPolicy("CREDITS", 1.0, 10, 10, tools=["buy_credit"]))
    bool_cap = raises(lambda: SpendPolicy("CREDITS", True, 10, 10, tools=["buy_credit"]))
    zero_window = raises(lambda: SpendPolicy(
        "CREDITS", 10, 10, 10, window_seconds=0, tools=["buy_credit"],
    ))
    return (float_cap == SPEND_POLICY_INVALID and bool_cap == SPEND_POLICY_INVALID
            and zero_window == SPEND_POLICY_INVALID)


add("a float cap, a boolean cap, and a zero window are rejected", test_bad_cap_types)


def test_missing_ledger():
    session = Session(ledger=False)
    try:
        approval, _text = session.approve(10)
        reason = raises(lambda: session.execute(approval, 10))
        return reason == "SPEND_LEDGER_MISSING" and approval.spent is False
    finally:
        session.close()


add("a spending call with no ledger is denied and not spent", test_missing_ledger)


def _other_controller(session, name, policy=None, ledger=True, unsafe=False):
    log = FailureLog(os.path.join(session._tmp.name, name + ".log"))
    book = None
    if ledger:
        book = SpendLedger(os.path.join(session._tmp.name, name + "-spend.log"))
    ctl = Controller(
        log, tools=session.registry, clock=session.clock,
        spend_policy=policy, spend_ledger=book,
        unsafe_legacy_execute=unsafe,
    )
    return ctl, book


def test_second_controller_without_policy():
    session = Session(per=1500, window=5000, total=20000)
    try:
        approval, text = session.approve(1500)
        arguments = {"amount": 1500, "currency": "CREDITS"}
        verified = raises(lambda: bound_spend(approval, arguments, None))
        declared = raises(lambda: parse_spend(arguments, None))
        bare, _book = _other_controller(session, "bare", policy=None, ledger=False)
        reason = raises(lambda: bare.execute(
            session.agent, "buy_credit", arguments, approval,
        ))
        ledger_only, book = _other_controller(session, "ledger-only", policy=None)
        reason_ledger = raises(lambda: ledger_only.execute(
            session.agent, "buy_credit", arguments, approval,
        ))
        denied = (verified == SPEND_POLICY_MISSING
                  and declared == SPEND_POLICY_MISSING
                  and reason == SPEND_POLICY_MISSING
                  and reason_ledger == SPEND_POLICY_MISSING
                  and approval.spent is False
                  and session.agent.calls == 0
                  and book.committed_count() == 0
                  and session.ledger.committed_count() == 0
                  and summary_digest(text).startswith("e8415479")
                  and "Spend: 1500 CREDITS" in text)
        ran = session.execute(approval, 1500)
        return (denied and ran is not None and approval.spent is True
                and session.agent.calls == 1
                and session.ledger.committed_count() == 1)
    finally:
        session.close()


add("a second controller with no spend policy denies a bound spend and does not spend it",
    test_second_controller_without_policy)


def test_unit_mismatch():
    session = Session(per=100, window=1000, total=5000)
    try:
        approval, _text = session.approve(40)
        wide = SpendPolicy(
            "UNITS", 100000, 100000, 100000,
            window_seconds=86400, tools=["buy_credit"],
        )
        named, named_book = _other_controller(session, "units", policy=wide)
        rewritten = raises(lambda: named.execute(
            session.agent, "buy_credit",
            {"amount": 40, "currency": "UNITS"}, approval,
        ))
        kept = raises(lambda: named.execute(
            session.agent, "buy_credit",
            {"amount": 40, "currency": "CREDITS"}, approval,
        ))
        unnamed_policy = SpendPolicy(
            "UNITS", 100000, 100000, 100000,
            window_seconds=86400, tools=["other_tool"],
        )
        unnamed, unnamed_book = _other_controller(
            session, "units-unnamed", policy=unnamed_policy,
        )
        skipped = raises(lambda: unnamed.execute(
            session.agent, "buy_credit",
            {"amount": 40, "currency": "CREDITS"}, approval,
        ))
        denied = (rewritten == SPEND_UNIT_MISMATCH
                  and kept == SPEND_UNIT_MISMATCH
                  and skipped == SPEND_UNIT_MISMATCH
                  and approval.spent is False
                  and session.agent.calls == 0
                  and named_book.committed_count() == 0
                  and unnamed_book.committed_count() == 0
                  and session.ledger.committed_count() == 0)
        ran = session.execute(approval, 40)
        return (denied and ran is not None and approval.spent is True
                and session.ledger.committed_count() == 1
                and session.agent.calls == 1)
    finally:
        session.close()


add("a different unit is denied and the amounts are not compared", test_unit_mismatch)


def test_no_spend_without_policy():
    session = Session()
    try:
        approval, text = request_approval(
            {"write_note"}, session.note, {"name": "a"},
            binding="https://notes.example/write",
            issued_at=FIXED, clock=session.clock,
        )
        bare, _book = _other_controller(session, "plain", policy=None, ledger=False)
        ran = bare.execute(session.agent, "write_note", {"name": "a"}, approval)
        priced_args = {"name": "b", "amount": 2, "currency": "CREDITS"}
        priced, priced_text = request_approval(
            {"write_note"}, session.note, priced_args,
            binding="https://notes.example/write",
            issued_at=FIXED, clock=session.clock,
        )
        ran_priced = bare.execute(
            session.agent, "write_note", priced_args, priced,
        )
        nine = render_summary(
            "write_note",
            "4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a",
            "https://notes.example/write",
            {"name": "a"},
            FIXED,
            FIXED + 300,
        )
        return (ran is not None and approval.spent is True
                and ran_priced is not None and priced.spent is True
                and "Spend:" not in text and "Spend:" not in priced_text
                and "Amount: 2" in priced_text
                and summary_digest(nine) == NINE_LINE
                and session.ledger.committed_count() == 0
                and bare.spend_policy is None
                and session.agent.calls == 2)
    finally:
        session.close()


add("an approval with no spend line still runs when no spend policy is configured",
    test_no_spend_without_policy)


def test_legacy_does_not_skip_missing_policy():
    session = Session()
    try:
        approval, _text = session.approve(10)
        bare, _book = _other_controller(
            session, "legacy", policy=None, ledger=False, unsafe=True,
        )
        reason = raises(lambda: bare.execute(
            session.agent, "buy_credit",
            {"amount": 10, "currency": "CREDITS"}, approval,
        ))
        return (reason == SPEND_POLICY_MISSING and approval.spent is False
                and session.agent.calls == 0
                and session.ledger.committed_count() == 0)
    finally:
        session.close()


add("unsafe_legacy_execute does not skip a missing spend policy",
    test_legacy_does_not_skip_missing_policy)


def test_bound_spend_capped_when_tool_is_not_named():
    session = Session(per=100, window=1000, total=5000)
    try:
        approval, _text = session.approve(40)
        tight = SpendPolicy(
            "CREDITS", 1, 1, 1, window_seconds=86400, tools=["other_tool"],
        )
        peer, book = _other_controller(session, "unnamed", policy=tight)
        reason = raises(lambda: peer.execute(
            session.agent, "buy_credit",
            {"amount": 40, "currency": "CREDITS"}, approval,
        ))
        return (reason == SPEND_CAP_EXCEEDED and approval.spent is False
                and session.agent.calls == 0
                and book.committed_count() == 0
                and session.ledger.committed_count() == 0)
    finally:
        session.close()


add("a bound spend stays capped when this controller does not name the tool",
    test_bound_spend_capped_when_tool_is_not_named)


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
    print("spend-cap tests: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
