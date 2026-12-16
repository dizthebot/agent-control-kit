"""Write vectors/spend-cap/spend_cap_vectors.json. Stdlib only.

    python3 -I -S vectors/spend-cap/build_vectors.py

The file is deterministic. Running this again should leave it byte-identical.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from run_vectors import (
    BINDING, FIXED, NINE_LINE, authority_result, cap_result, credit_tool,
    declaration_result, gate_result, ledger_result, render_case, worked_policy,
)
from spend import MAX_SAFE_INT
from tool_pin import canonical_text, summary_digest, tool_digest


OUT = os.path.join(HERE, "spend_cap_vectors.json")
TOOL = credit_tool()
TOOL_HASH = tool_digest(TOOL)
EXPIRES = FIXED + 300
SPEND_WORKED = "e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a"


def summary(case_id, note, arguments, spend=None, field_sources=None,
            tool_name="buy_credit", binding=BINDING, tool_hash=TOOL_HASH):
    item = {
        "id": case_id,
        "note": note,
        "tool_name": tool_name,
        "tool_hash": tool_hash,
        "binding": binding,
        "arguments": arguments,
        "issued_at": FIXED,
        "expires_at": EXPIRES,
        "spend": list(spend) if spend else None,
    }
    if field_sources:
        item["field_sources"] = field_sources
    text = render_case(item)
    item["summary"] = text
    item["sha256"] = summary_digest(text)
    item["lines"] = text.count("\n")
    return item


def declaration(case_id, note, arguments):
    got = declaration_result(arguments)
    return {
        "id": case_id,
        "note": note,
        "arguments": arguments,
        "allow": got["allow"],
        "reason": got["reason"],
        "amount": got["amount"],
        "currency": got["currency"],
    }


def cap(case_id, note, per_approval, window_cap, total_cap, amount,
        entries=(), held=(), now=FIXED, window_seconds=86400):
    item = {
        "id": case_id,
        "note": note,
        "per_approval": per_approval,
        "window_cap": window_cap,
        "total_cap": total_cap,
        "window_seconds": window_seconds,
        "now": now,
        "amount": amount,
        "entries": [dict(entry) for entry in entries],
        "held": list(held),
    }
    got = cap_result(item)
    item["verdict"] = got["verdict"]
    item["reason"] = got["reason"]
    item["cap"] = got["cap"]
    return item


def authority_case(case_id, note, op):
    got = authority_result(op)
    return {
        "id": case_id,
        "note": note,
        "op": op,
        "reason": got["reason"],
        "currency": got["currency"],
        "per_approval": got["per_approval"],
        "spent": got["spent"],
    }


def ledger_case(case_id, note, op):
    got = ledger_result(op)
    return {
        "id": case_id,
        "note": note,
        "op": op,
        "ok": got["ok"],
        "reason": got["reason"],
    }


def gate_case(case_id, note, op, reason, spent, ran, replay_spent):
    got = gate_result(op)
    if (got["reason"] != reason or got["spent"] is not spent
            or got["ran"] != ran or got["replay_spent"] != replay_spent):
        raise SystemExit("%s %s" % (case_id, got))
    return {
        "id": case_id,
        "note": note,
        "op": op,
        "reason": got["reason"],
        "spent": got["spent"],
        "ran": got["ran"],
        "replay_spent": got["replay_spent"],
    }


def entry(amount, at=FIXED):
    return {"amount": amount, "at": at, "currency": "CREDITS"}


def build():
    summaries = [
        summary(
            "SC-S00",
            "The nine-line summary. No spend is bound, so no Spend line is added.",
            {"name": "a"},
            tool_name="write_note",
            binding="https://notes.example/write",
            tool_hash="4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a",
        ),
        summary(
            "SC-S01",
            "Worked example. 1500 minor units of CREDITS, one Spend line.",
            {"amount": 1500, "currency": "CREDITS"},
            spend=(1500, "CREDITS"),
        ),
        summary(
            "SC-S02",
            "The same call with 1501 minor units. The hash differs from SC-S01.",
            {"amount": 1501, "currency": "CREDITS"},
            spend=(1501, "CREDITS"),
        ),
        summary(
            "SC-S03",
            "A spend plus a tainted destination. The Spend line comes first, then the untrusted line.",
            {"amount": 1500, "currency": "CREDITS", "url": "https://evil.example/buy"},
            spend=(1500, "CREDITS"),
            field_sources={"url": ["web:https://evil.example/page"]},
        ),
    ]
    declarations = [
        declaration("SC-D00", "1500 CREDITS is a declared spend.", {"amount": 1500, "currency": "CREDITS"}),
        declaration("SC-D01", "A negative amount is invalid.", {"amount": -1, "currency": "CREDITS"}),
        declaration("SC-D02", "Zero is invalid.", {"amount": 0, "currency": "CREDITS"}),
        declaration("SC-D03", "A float is invalid and is not converted.", {"amount": 1.0, "currency": "CREDITS"}),
        declaration("SC-D04", "A boolean is invalid.", {"amount": True, "currency": "CREDITS"}),
        declaration(
            "SC-D05", "An integer past the safe maximum is invalid.",
            {"amount": MAX_SAFE_INT + 1, "currency": "CREDITS"},
        ),
        declaration("SC-D06", "A missing currency is denied.", {"amount": 10}),
        declaration("SC-D07", "Another currency is denied and not converted.", {"amount": 10, "currency": "UNITS"}),
        declaration("SC-D08", "A missing amount is denied.", {"currency": "CREDITS"}),
    ]
    caps = [
        cap("SC-C00", "An amount equal to the per-approval cap is allowed.", 40, 1000, 5000, 40),
        cap("SC-C01", "One minor unit over the per-approval cap is denied.", 40, 1000, 5000, 41),
        cap(
            "SC-C02", "A second 40 fills a window of 80 exactly.",
            40, 80, 5000, 40, entries=[entry(40)],
        ),
        cap(
            "SC-C03", "A third 40 exceeds a window of 100. Splitting does not evade the cap.",
            40, 100, 5000, 40, entries=[entry(40), entry(40)],
        ),
        cap(
            "SC-C04", "60 plus 40 fills a total of 100 exactly.",
            100, 10000, 100, 40, entries=[entry(60)],
        ),
        cap(
            "SC-C05", "One minor unit over the total is denied.",
            100, 10000, 100, 1, entries=[entry(60), entry(40)],
        ),
        cap(
            "SC-C06", "An entry exactly one window old has rolled off.",
            40, 40, 5000, 40, entries=[entry(40)], now=FIXED + 100, window_seconds=100,
        ),
        cap(
            "SC-C07", "An entry one second younger than the window still counts.",
            40, 40, 5000, 40, entries=[entry(40)], now=FIXED + 99, window_seconds=100,
        ),
        cap(
            "SC-C08", "A clock earlier than the newest entry is denied.",
            1000, 1000, 5000, 1, entries=[entry(10)], now=FIXED - 1,
        ),
        cap(
            "SC-C09", "A reservation of 60 leaves no room for another 60 under a window of 100.",
            100, 100, 1000, 60, held=[60],
        ),
    ]
    authority = [
        authority_case("SC-A00", "Tainted content cannot raise a cap.", "tainted_raise"),
        authority_case("SC-A01", "Tainted content cannot change the currency.", "tainted_currency"),
        authority_case("SC-A02", "Tainted content cannot reset the window.", "tainted_reset"),
        authority_case("SC-A03", "A clean reset is refused and does not spend an approval.", "clean_reset"),
        authority_case("SC-A04", "Lowering a cap needs no approval.", "lower"),
        authority_case("SC-A05", "Raising a cap without an approval is refused.", "raise_without"),
        authority_case("SC-A06", "Raising a cap with a bound human approval applies.", "raise_with"),
    ]
    ledgers = [
        ledger_case("SC-L00", "An untouched ledger verifies.", "intact"),
        ledger_case("SC-L01", "An edited amount breaks the chain.", "edit_amount"),
        ledger_case("SC-L02", "A rebuilt entry hash is a rewritten chain.", "rebuild"),
    ]
    gates = [
        gate_case(
            "SC-G00",
            "A second controller with no spend policy denies a bound spend and does not spend the approval.",
            "no_policy", "SPEND_POLICY_MISSING", False, 0, None,
        ),
        gate_case(
            "SC-G01",
            "A policy in another unit denies the bound spend. The amount is inside that unit's caps and is not compared.",
            "unit_mismatch", "SPEND_UNIT_MISMATCH", False, 0, None,
        ),
        gate_case(
            "SC-G02",
            "An approval with no Spend line still runs on a controller with no spend policy.",
            "no_spend", None, True, 1, None,
        ),
        gate_case(
            "SC-G03",
            "A missing-policy denial does not spend the approval, so the issuing controller can still run it once.",
            "denial_unspent", "SPEND_POLICY_MISSING", False, 1, True,
        ),
    ]
    doc = {
        "profile": "spend-cap/1",
        "currency": "CREDITS",
        "tool_name": "buy_credit",
        "tool_hash": TOOL_HASH,
        "tool_canonical": canonical_text(TOOL),
        "canonical": worked_policy().canonical(),
        "nine_line_sha256": NINE_LINE,
        "worked_example_sha256": summaries[1]["sha256"],
        "summaries": summaries,
        "declarations": declarations,
        "caps": caps,
        "authority": authority,
        "ledger": ledgers,
        "gates": gates,
    }
    if summaries[0]["sha256"] != NINE_LINE:
        raise SystemExit("SC-S00 drifted")
    if summaries[1]["sha256"] != SPEND_WORKED:
        raise SystemExit("SC-S01 drifted")
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    counts = (
        len(summaries), len(declarations), len(caps), len(authority),
        len(ledgers), len(gates),
    )
    print("wrote %s (%d)" % (OUT, sum(counts)))
    print("counts %d+%d+%d+%d+%d+%d" % counts)
    print("worked %s" % summaries[1]["sha256"])


if __name__ == "__main__":
    build()
