"""Recompute spend-cap/1 vectors. Stdlib only.

    python3 -I -S vectors/spend-cap/run_vectors.py

Another implementation can read spend_cap_vectors.json and check the same
summary text, the same SHA-256, and the same allow or deny. This runner
checks the reference against that file.
"""
import json
import os
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from harness import Controller, FailureLog, human_approval, request_approval
from spend import (
    SpendError, SpendLedger, SpendPolicy, _digest, assess_spend, parse_spend,
)
from tool_pin import (
    SummaryError, ToolRegistry, render_summary, summary_digest, tool_digest,
)
from taint import TaintError, label, tag


HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(HERE, "spend_cap_vectors.json")
NINE_LINE = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"
FIXED = 1700000000
BINDING = "https://billing.example/credits"


def credit_tool():
    from tool_pin import Tool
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


def worked_policy():
    return SpendPolicy(
        "CREDITS", 1500, 5000, 20000, window_seconds=86400, tools=["buy_credit"],
    )


def rebuild(arguments, field_sources):
    out = {}
    for key, value in arguments.items():
        sources = (field_sources or {}).get(key)
        if sources:
            out[key] = label(value, sources, "untrusted")
        else:
            out[key] = value
    return out


def spend_of(item):
    raw = item.get("spend")
    if not raw:
        return None
    return (raw[0], raw[1])


def render_case(item):
    arguments = rebuild(item["arguments"], item.get("field_sources"))
    return render_summary(
        item["tool_name"], item["tool_hash"], item["binding"], arguments,
        item["issued_at"], item["expires_at"], (), spend_of(item),
    )


def declaration_result(arguments):
    try:
        amount, currency = parse_spend(arguments, worked_policy())
    except SpendError as exc:
        return {"allow": False, "reason": exc.reason, "amount": None, "currency": None}
    return {"allow": True, "reason": None, "amount": amount, "currency": currency}


def cap_result(item):
    policy = SpendPolicy(
        "CREDITS", item["per_approval"], item["window_cap"], item["total_cap"],
        window_seconds=item["window_seconds"], tools=["buy_credit"],
    )
    reason, cap = assess_spend(
        policy, item["entries"], item["held"], item["amount"], item["now"],
    )
    if reason is None:
        return {"verdict": "allow", "reason": None, "cap": None}
    return {"verdict": "deny", "reason": reason, "cap": cap}


def authority_result(op):
    """Run one policy operation. Returns reason, currency, per_approval, spent."""
    tool = credit_tool()
    directory = tempfile.mkdtemp()
    try:
        log = FailureLog(os.path.join(directory, "failures.log"))
        ledger = SpendLedger(os.path.join(directory, "spend.log"))
        policy = SpendPolicy(
            "CREDITS", 10, 10, 10, window_seconds=86400, tools=["buy_credit"],
        )
        ctl = Controller(
            log, tools=ToolRegistry([tool]), clock=lambda: FIXED,
            spend_policy=policy, spend_ledger=ledger,
        )
        spent = False
        reason = None
        if op == "tainted_raise":
            grant = human_approval({"spend_policy"}, binding=policy.canonical())
            try:
                ctl.set_spend_policy(tag("raise", "web:https://evil.example/page"), grant)
            except Exception as exc:
                reason = str(exc)
            spent = grant.spent
        elif op == "tainted_currency":
            try:
                SpendPolicy(
                    tag("UNITS", "web:https://evil.example/page"),
                    10, 10, 10, tools=["buy_credit"],
                )
            except (SpendError, TaintError) as exc:
                reason = str(exc)
        elif op == "tainted_reset":
            try:
                ctl.reset_spend_window(tag("reset", "web:https://evil.example/page"))
            except Exception as exc:
                reason = str(exc)
        elif op == "clean_reset":
            grant = human_approval({"spend_policy"}, binding=policy.canonical())
            try:
                ctl.reset_spend_window(grant)
            except Exception as exc:
                reason = str(exc)
            spent = grant.spent
        elif op == "lower":
            lowered = SpendPolicy(
                "CREDITS", 4, 10, 10, window_seconds=86400, tools=["buy_credit"],
            )
            ctl.set_spend_policy(lowered)
        elif op == "raise_without":
            higher = SpendPolicy(
                "CREDITS", 30, 10, 10, window_seconds=86400, tools=["buy_credit"],
            )
            try:
                ctl.set_spend_policy(higher)
            except Exception as exc:
                reason = str(exc)
        elif op == "raise_with":
            higher = SpendPolicy(
                "CREDITS", 30, 10, 10, window_seconds=86400, tools=["buy_credit"],
            )
            grant = human_approval({"spend_policy"}, binding=higher.canonical())
            ctl.set_spend_policy(higher, grant)
            spent = grant.spent
        else:
            raise SpendError("SPEND_POLICY_INVALID")
        return {
            "reason": reason,
            "currency": ctl.spend_policy.currency,
            "per_approval": ctl.spend_policy.per_approval,
            "spent": spent,
        }
    finally:
        for name in os.listdir(directory):
            os.remove(os.path.join(directory, name))
        os.rmdir(directory)


def _quiet_agent():
    class Agent:
        def __init__(self):
            self.calls = 0

        def act(self, action, params):
            self.calls += 1
            return action

    return Agent()


def _note_tool():
    from tool_pin import Tool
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


def gate_result(op):
    """Run one bound spend, or one call with no spend, on a controller.

    reason is the denial, or null when the call runs. spent is the approval
    flag immediately after that decision. ran is how many times the agent
    was called, including a later run on the issuing controller. replay_spent
    is that later approval flag, or null when there is no later run.
    """
    directory = tempfile.mkdtemp()
    try:
        tool = credit_tool()
        note = _note_tool()
        policy = worked_policy()
        registry = ToolRegistry([tool, note])
        clock = lambda: FIXED
        agent = _quiet_agent()
        log = FailureLog(os.path.join(directory, "failures.log"))
        if op == "no_spend":
            approval, _text = request_approval(
                {"write_note"}, note, {"name": "a"},
                binding="https://notes.example/write",
                issued_at=FIXED, clock=clock,
            )
            bare = Controller(log, tools=registry, clock=clock)
            bare.execute(agent, "write_note", {"name": "a"}, approval)
            return {
                "reason": None,
                "spent": approval.spent,
                "ran": agent.calls,
                "replay_spent": None,
            }
        approval, _text = request_approval(
            {"buy_credit"}, tool, {"amount": 1500, "currency": "CREDITS"},
            binding=BINDING, issued_at=FIXED, spend_policy=policy, clock=clock,
        )
        arguments = {"amount": 1500, "currency": "CREDITS"}
        reason = None
        if op == "no_policy":
            bare = Controller(log, tools=registry, clock=clock)
            try:
                bare.execute(agent, "buy_credit", arguments, approval)
            except Exception as exc:
                reason = str(exc)
        elif op == "unit_mismatch":
            other = SpendPolicy(
                "UNITS", 100000, 100000, 100000,
                window_seconds=86400, tools=["buy_credit"],
            )
            ledger = SpendLedger(os.path.join(directory, "spend.log"))
            ctl = Controller(
                log, tools=registry, clock=clock,
                spend_policy=other, spend_ledger=ledger,
            )
            try:
                ctl.execute(
                    agent, "buy_credit",
                    {"amount": 1500, "currency": "UNITS"}, approval,
                )
            except Exception as exc:
                reason = str(exc)
        elif op == "denial_unspent":
            bare = Controller(log, tools=registry, clock=clock)
            try:
                bare.execute(agent, "buy_credit", arguments, approval)
            except Exception as exc:
                reason = str(exc)
            spent_after = approval.spent
            issuer = Controller(
                FailureLog(os.path.join(directory, "issuer.log")),
                tools=registry, clock=clock,
                spend_policy=policy,
                spend_ledger=SpendLedger(os.path.join(directory, "issuer-spend.log")),
            )
            issuer.execute(agent, "buy_credit", arguments, approval)
            return {
                "reason": reason,
                "spent": spent_after,
                "ran": agent.calls,
                "replay_spent": approval.spent,
            }
        else:
            raise SpendError("SPEND_POLICY_INVALID")
        return {
            "reason": reason,
            "spent": approval.spent,
            "ran": agent.calls,
            "replay_spent": None,
        }
    finally:
        for name in os.listdir(directory):
            os.remove(os.path.join(directory, name))
        os.rmdir(directory)


def ledger_result(op):
    directory = tempfile.mkdtemp()
    try:
        path = os.path.join(directory, "spend.log")
        ledger = SpendLedger(path)
        tool = credit_tool()
        policy = SpendPolicy(
            "CREDITS", 100, 1000, 5000, tools=["buy_credit"],
        )
        approval, _text = request_approval(
            {"buy_credit"}, tool, {"amount": 10, "currency": "CREDITS"},
            binding=BINDING, issued_at=FIXED, spend_policy=policy,
            clock=lambda: FIXED,
        )
        from tool_pin import ToolRegistry
        log = FailureLog(os.path.join(directory, "failures.log"))
        ctl = Controller(
            log, tools=ToolRegistry([tool]), clock=lambda: FIXED,
            spend_policy=policy, spend_ledger=ledger,
        )
        class Agent:
            def act(self, action, params):
                return action
        ctl.execute(Agent(), "buy_credit", {"amount": 10, "currency": "CREDITS"}, approval)
        if op == "intact":
            ok, why = ledger.verify()
            return {"ok": ok, "reason": why}
        with open(path, encoding="utf-8") as handle:
            body = json.loads(handle.readline())
        body["amount"] = 1
        if op == "rebuild":
            body.pop("hash")
            body["hash"] = _digest(body)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(body, sort_keys=True) + "\n")
        ok, why = ledger.verify()
        return {"ok": ok, "reason": why}
    finally:
        for name in os.listdir(directory):
            os.remove(os.path.join(directory, name))
        os.rmdir(directory)


def fail(message):
    print("FAIL " + message)
    return False


def check_summary(item):
    case_id = item["id"]
    try:
        text = render_case(item)
    except SummaryError as exc:
        return fail("%s raised %s" % (case_id, exc.reason))
    digest = summary_digest(text)
    if text != item["summary"] or digest != item["sha256"]:
        return fail("%s hash %s" % (case_id, digest))
    if text.count("\n") != item["lines"]:
        return fail("%s lines" % case_id)
    if case_id == "SC-S00" and digest != NINE_LINE:
        return fail("SC-S00 drifted from the nine-line summary")
    if case_id == "SC-S01" and "Spend: 1500 CREDITS\n" not in text:
        return fail("SC-S01 spend line")
    print("PASS " + case_id)
    return True


def check_declaration(item):
    case_id = item["id"]
    got = declaration_result(item["arguments"])
    if (got["allow"] != item["allow"] or got["reason"] != item["reason"]
            or got["amount"] != item["amount"] or got["currency"] != item["currency"]):
        return fail("%s %s" % (case_id, got["reason"]))
    print("PASS " + case_id)
    return True


def check_cap(item):
    case_id = item["id"]
    got = cap_result(item)
    if (got["verdict"] != item["verdict"] or got["reason"] != item["reason"]
            or got["cap"] != item["cap"]):
        return fail("%s %s" % (case_id, got))
    print("PASS " + case_id)
    return True


def check_authority(item):
    case_id = item["id"]
    got = authority_result(item["op"])
    if (got["reason"] != item["reason"] or got["currency"] != item["currency"]
            or got["per_approval"] != item["per_approval"] or got["spent"] != item["spent"]):
        return fail("%s %s" % (case_id, got))
    print("PASS " + case_id)
    return True


def check_ledger(item):
    case_id = item["id"]
    got = ledger_result(item["op"])
    if got["ok"] != item["ok"] or got["reason"] != item["reason"]:
        return fail("%s %s" % (case_id, got))
    print("PASS " + case_id)
    return True


def check_gate(item):
    case_id = item["id"]
    got = gate_result(item["op"])
    if (got["reason"] != item["reason"] or got["spent"] != item["spent"]
            or got["ran"] != item["ran"]
            or got["replay_spent"] != item["replay_spent"]):
        return fail("%s %s" % (case_id, got))
    print("PASS " + case_id)
    return True


def main():
    with open(PATH, encoding="utf-8") as handle:
        doc = json.load(handle)
    if doc.get("profile") != "spend-cap/1":
        print("FAIL profile")
        return 1
    if doc.get("nine_line_sha256") != NINE_LINE:
        print("FAIL nine-line anchor")
        return 1
    if tool_digest(credit_tool()) != doc.get("tool_hash"):
        print("FAIL tool hash")
        return 1
    if worked_policy().canonical() != doc.get("canonical"):
        print("FAIL canonical policy")
        return 1
    groups = (
        ("summaries", check_summary),
        ("declarations", check_declaration),
        ("caps", check_cap),
        ("authority", check_authority),
        ("ledger", check_ledger),
        ("gates", check_gate),
    )
    passed = 0
    total = 0
    for name, check in groups:
        for item in doc[name]:
            total += 1
            passed += int(bool(check(item)))
    print("spend-cap vectors: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
