"""Single-use conformance vectors. Stdlib only. No network.

    python3 -I -S vectors/single-use/run_vectors.py

Recomputes every published decision. A passing run prints
`single-use vectors: N/N` and `RESULT=PASS`.
"""
import json
import os
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from adapter import ReferenceAgent
from egress import EgressBlocked, EgressGate, bind_egress_expiry
from harness import Blocked, Controller, FailureLog, human_approval
from single_use import (
    LEDGER_INVALID, STORE_INVALID, USED_STORE_IS_APPEND_ONLY,
    UsedApprovalStore, UsedStoreError, WitnessError, check_witness,
    record_witness,
)
from spend import SpendError, SpendLedger, SpendPolicy
from taint import TaintError, tag
from tool_pin import render_summary, summary_digest


PATH = os.path.join(HERE, "single_use_vectors.json")
FIXED = 1700000000
NINE_LINE = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"
SPEND_LINE = "e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a"
NOTE_HASH = "4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a"
ATTACK = "https://attacker.example/x"


def outcome(verdict, reason, spent, head=None):
    return {
        "head": head,
        "reason": reason,
        "spent": spent,
        "verdict": verdict,
    }


def _approval(ident, nonce=None):
    approval = human_approval({"write_note"})
    approval.id = ident
    if nonce is not None:
        approval.nonce = nonce
    return approval


def _run(directory, store, approval):
    log = FailureLog(os.path.join(directory, "log-%s.jsonl" % approval.id))
    ctl = Controller(log, used_store=store, unsafe_legacy_execute=True)
    try:
        ctl.execute(
            ReferenceAgent(directory), "write_note", {"name": "a"}, approval,
        )
        return outcome("allow", None, approval.spent is True, store.head_hash())
    except Blocked as exc:
        return outcome("deny", str(exc), approval.spent is True, _safe_head(store))


def _safe_head(store):
    try:
        return store.head_hash()
    except UsedStoreError:
        return None


def _policy():
    return SpendPolicy(
        "CREDITS", 100, 50, 50, window_seconds=86400, tools=["buy_credit"],
    )


def decide(op):
    if op == "anchors":
        nine = render_summary(
            "write_note", NOTE_HASH, "https://notes.example/write",
            {"name": "a"}, FIXED, FIXED + 300,
        )
        spend = render_summary(
            "buy_credit",
            "d4efc2e515d9a567d85c152b1c60fcee41d7b9afda5b29278edb9504baa1cc40",
            "https://billing.example/credits",
            {"amount": 1500, "currency": "CREDITS"},
            FIXED, FIXED + 300, spend=(1500, "CREDITS"),
        )
        nine_hash = summary_digest(nine)
        spend_hash = summary_digest(spend)
        if (nine_hash != NINE_LINE or spend_hash != SPEND_LINE
                or nine.count("\n") != 9):
            return outcome("deny", "ANCHOR_DRIFT", False)
        return outcome("allow", None, False)

    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        if op == "second_object":
            store = UsedApprovalStore(path)
            first = _approval("su-second")
            _run(directory, store, first)
            other = _approval("su-second")
            got = _run(directory, UsedApprovalStore(path), other)
            got["spent"] = other.spent is True
            return got
        if op == "legacy_second":
            store = UsedApprovalStore(path)
            log = FailureLog(os.path.join(directory, "legacy.log"))
            ctl = Controller(log, used_store=store, unsafe_legacy_execute=True)
            approval = _approval("su-legacy")
            ctl.execute(ReferenceAgent(directory), "write_note", {"name": "a"}, approval)
            other = _approval("su-legacy")
            try:
                ctl.execute(
                    ReferenceAgent(directory), "write_note", {"name": "b"}, other,
                )
                return outcome("allow", None, other.spent is True, store.head_hash())
            except Blocked as exc:
                return outcome("deny", str(exc), other.spent is True, store.head_hash())
        if op == "other_id":
            store = UsedApprovalStore(path)
            _run(directory, store, _approval("su-other-a"))
            return _run(directory, store, _approval("su-other-b"))
        if op == "nonce":
            store = UsedApprovalStore(path)
            _run(directory, store, _approval("su-nonce-a", "nonce-su"))
            other = _approval("su-nonce-b", "nonce-su")
            got = _run(directory, UsedApprovalStore(path), other)
            got["spent"] = other.spent is True
            return got
        if op == "egress_second":
            store = UsedApprovalStore(path)
            log = FailureLog(os.path.join(directory, "egress-a.log"))
            gate = EgressGate.create(
                log, os.path.join(directory, "allow-a.json"), ["allowed.example"],
                clock=lambda: FIXED, used_store=store,
            )
            binding = gate.canonical_url(ATTACK)
            approval = bind_egress_expiry(
                human_approval({"egress_fetch"}, binding=binding), FIXED,
            )
            approval.id = "su-egress"
            gate.fetch(ATTACK, approval=approval)
            other = human_approval({"egress_fetch"}, binding=binding)
            other.id = "su-egress"
            bind_ok = bind_egress_expiry(other, FIXED)
            fresh = EgressGate.create(
                FailureLog(os.path.join(directory, "egress-b.log")),
                os.path.join(directory, "allow-b.json"), ["allowed.example"],
                clock=lambda: FIXED, used_store=UsedApprovalStore(path),
            )
            try:
                fresh.fetch(ATTACK, approval=bind_ok)
                return outcome("allow", None, bind_ok.spent is True, store.head_hash())
            except EgressBlocked as exc:
                return outcome("deny", str(exc), bind_ok.spent is True, store.head_hash())
        if op == "spend_second":
            store = UsedApprovalStore(path)
            wide = SpendPolicy(
                "CREDITS", 100, 1000, 5000, window_seconds=86400,
                tools=["buy_credit"],
            )
            ledger = SpendLedger(os.path.join(directory, "spend.jsonl"), used_store=store)
            approval = human_approval({"buy_credit"})
            approval.id = "su-spend"
            approval.spend_amount = 40
            approval.spend_currency = "CREDITS"
            ledger.reserve(approval, 40, "CREDITS", FIXED, wide)
            ledger.commit(approval, 40, "CREDITS", FIXED, wide)
            other = human_approval({"buy_credit"})
            other.id = "su-spend"
            other.spend_amount = 40
            other.spend_currency = "CREDITS"
            fresh = SpendLedger(
                os.path.join(directory, "other.jsonl"),
                used_store=UsedApprovalStore(path),
            )
            try:
                fresh.reserve(other, 40, "CREDITS", FIXED, wide)
                fresh.commit(other, 40, "CREDITS", FIXED, wide)
                return outcome("allow", None, other.spent is True, store.head_hash())
            except SpendError as exc:
                fresh.release(other.id)
                return outcome(
                    "deny", exc.reason, other.spent is True, store.head_hash(),
                )
        if op == "cap_denial":
            store = UsedApprovalStore(path)
            policy = _policy()
            ledger = SpendLedger(os.path.join(directory, "spend.jsonl"), used_store=store)
            approval = human_approval({"buy_credit"})
            approval.id = "su-cap-a"
            approval.spend_amount = 40
            approval.spend_currency = "CREDITS"
            ledger.reserve(approval, 40, "CREDITS", FIXED, policy)
            ledger.commit(approval, 40, "CREDITS", FIXED, policy)
            other = human_approval({"buy_credit"})
            other.id = "su-cap-b"
            other.spend_amount = 40
            other.spend_currency = "CREDITS"
            try:
                ledger.reserve(other, 40, "CREDITS", FIXED, policy)
                return outcome("allow", None, other.spent is True, store.head_hash())
            except SpendError as exc:
                lines = len(store.entries())
                if lines != 1:
                    return outcome("deny", "STORE_GREW", other.spent is True, None)
                return outcome("deny", exc.reason, other.spent is True, store.head_hash())
        if op == "tamper":
            store = UsedApprovalStore(path)
            store.consume(_approval("su-tamper"))
            with open(path, encoding="utf-8") as handle:
                raw = handle.read()
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(raw.replace('"used"', '"gone"', 1))
            other = _approval("su-tamper-b")
            try:
                store.consume(other)
                return outcome("allow", None, other.spent is True, None)
            except UsedStoreError as exc:
                return outcome("deny", exc.reason, other.spent is True, None)
        if op == "truncate":
            store = UsedApprovalStore(path)
            store.consume(_approval("su-truncate"))
            witness = os.path.join(directory, "witness.json")
            record_witness(witness, store=store)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("")
            other = _approval("su-truncate-b")
            try:
                store.consume(other)
                consume_reason = None
            except UsedStoreError as exc:
                consume_reason = exc.reason
            try:
                check_witness(witness, store=store)
                witness_reason = None
            except WitnessError as exc:
                witness_reason = exc.reason
            if consume_reason != STORE_INVALID or witness_reason != STORE_INVALID:
                return outcome("deny", consume_reason or witness_reason, other.spent is True, None)
            return outcome("deny", STORE_INVALID, other.spent is True, None)
        if op == "store_rollback":
            store = UsedApprovalStore(path)
            store.consume(_approval("su-roll-1"))
            store.consume(_approval("su-roll-2"))
            witness = os.path.join(directory, "witness.json")
            record_witness(witness, store=store)
            with open(path, encoding="utf-8") as handle:
                first_line = handle.readline()
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(first_line)
            fresh = UsedApprovalStore(path)
            if fresh.verify()[0] is not True:
                return outcome("deny", "PREFIX_NOT_VALID", False, None)
            try:
                check_witness(witness, store=fresh)
                return outcome("allow", None, False, fresh.head_hash())
            except WitnessError as exc:
                return outcome("deny", exc.reason, False, None)
        if op == "ledger_rollback":
            ledger_path = os.path.join(directory, "spend.jsonl")
            wide = SpendPolicy(
                "CREDITS", 100, 1000, 5000, window_seconds=86400,
                tools=["buy_credit"],
            )
            ledger = SpendLedger(ledger_path)
            for amount, ident in ((10, "su-led-1"), (15, "su-led-2")):
                approval = human_approval({"buy_credit"})
                approval.id = ident
                approval.spend_amount = amount
                approval.spend_currency = "CREDITS"
                ledger.reserve(approval, amount, "CREDITS", FIXED, wide)
                ledger.commit(approval, amount, "CREDITS", FIXED, wide)
            witness = os.path.join(directory, "witness.json")
            record_witness(witness, ledger=ledger)
            with open(ledger_path, encoding="utf-8") as handle:
                first_line = handle.readline()
            with open(ledger_path, "w", encoding="utf-8") as handle:
                handle.write(first_line)
            fresh = SpendLedger(ledger_path)
            if fresh.verify()[0] is not True:
                return outcome("deny", "PREFIX_NOT_VALID", False, None)
            try:
                check_witness(witness, ledger=fresh)
                return outcome("allow", None, False, fresh.head_hash())
            except WitnessError as exc:
                return outcome("deny", exc.reason, False, None)
        if op == "ledger_garbage":
            ledger_path = os.path.join(directory, "spend.jsonl")
            wide = SpendPolicy(
                "CREDITS", 100, 1000, 5000, window_seconds=86400,
                tools=["buy_credit"],
            )
            ledger = SpendLedger(ledger_path)
            approval = human_approval({"buy_credit"})
            approval.id = "su-garbage"
            approval.spend_amount = 10
            approval.spend_currency = "CREDITS"
            ledger.reserve(approval, 10, "CREDITS", FIXED, wide)
            ledger.commit(approval, 10, "CREDITS", FIXED, wide)
            witness = os.path.join(directory, "witness.json")
            record_witness(witness, ledger=ledger)
            with open(ledger_path, "w", encoding="utf-8") as handle:
                handle.write("{not-json}\n")
            fresh = SpendLedger(ledger_path)
            other = human_approval({"buy_credit"})
            other.id = "su-garbage-b"
            other.spend_amount = 10
            other.spend_currency = "CREDITS"
            try:
                check_witness(witness, ledger=fresh)
                return outcome("allow", None, other.spent is True, None)
            except WitnessError as exc:
                if exc.reason != LEDGER_INVALID:
                    return outcome("deny", exc.reason, other.spent is True, None)
            try:
                fresh.reserve(other, 10, "CREDITS", FIXED, wide)
                return outcome("allow", None, other.spent is True, None)
            except SpendError as exc:
                if exc.reason != "SPEND_LEDGER_BROKEN" or other.spent is not False:
                    return outcome("deny", exc.reason, other.spent is True, None)
                return outcome("deny", LEDGER_INVALID, False, None)
        if op == "no_store":
            approval = _approval("su-nostore")
            log = FailureLog(os.path.join(directory, "nostore-a.log"))
            ctl = Controller(log, unsafe_legacy_execute=True)
            ctl.execute(ReferenceAgent(directory), "write_note", {"name": "a"}, approval)
            other = _approval("su-nostore")
            second = Controller(
                FailureLog(os.path.join(directory, "nostore-b.log")),
                unsafe_legacy_execute=True,
            )
            second.execute(
                ReferenceAgent(directory), "write_note", {"name": "b"}, other,
            )
            return outcome("allow", None, other.spent is True, None)
        if op == "append_only":
            store = UsedApprovalStore(path)
            store.consume(_approval("su-append"))
            try:
                store.edit(0, {})
                return outcome("allow", None, False, store.head_hash())
            except UsedStoreError as exc:
                if exc.reason != USED_STORE_IS_APPEND_ONLY:
                    return outcome("deny", exc.reason, False, None)
            try:
                store.delete(0)
            except UsedStoreError as exc:
                return outcome("deny", exc.reason, False, store.head_hash())
            return outcome("allow", None, False, None)
        if op == "replace_store":
            store = UsedApprovalStore(path)
            store.consume(_approval("su-replace-store"))
            if not store._os.acquire():
                return outcome("deny", "LOCK", False, None)
            try:
                with open(path, "rb") as handle:
                    data = handle.read()
                tmp = path + ".repl"
                with open(tmp, "wb") as handle:
                    handle.write(data)
                os.replace(tmp, path)
                other = _approval("su-replace-store-b")
                try:
                    store.consume(other)
                    return outcome("allow", None, other.spent is True, None)
                except UsedStoreError as exc:
                    fresh = UsedApprovalStore(path)
                    if fresh.verify()[0] is not True or len(fresh.entries()) != 1:
                        return outcome("deny", "CHAIN", other.spent is True, None)
                    return outcome(
                        "deny", exc.reason, other.spent is True, fresh.head_hash(),
                    )
            finally:
                store._os.release()
        if op == "replace_ledger":
            ledger_path = os.path.join(directory, "spend.jsonl")
            wide = SpendPolicy(
                "CREDITS", 100, 1000, 5000, window_seconds=86400,
                tools=["buy_credit"],
            )
            ledger = SpendLedger(ledger_path)
            first = human_approval({"buy_credit"})
            first.id = "su-replace-ledger"
            first.spend_amount = 10
            first.spend_currency = "CREDITS"
            ledger.reserve(first, 10, "CREDITS", FIXED, wide)
            ledger.commit(first, 10, "CREDITS", FIXED, wide)
            second = human_approval({"buy_credit"})
            second.id = "su-replace-ledger-b"
            second.spend_amount = 10
            second.spend_currency = "CREDITS"
            ledger.reserve(second, 10, "CREDITS", FIXED, wide)
            with open(ledger_path, "rb") as handle:
                data = handle.read()
            tmp = ledger_path + ".repl"
            with open(tmp, "wb") as handle:
                handle.write(data)
            os.replace(tmp, ledger_path)
            try:
                ledger.commit(second, 10, "CREDITS", FIXED, wide)
                return outcome("allow", None, second.spent is True, None)
            except SpendError as exc:
                ledger.release(second.id)
                fresh = SpendLedger(ledger_path)
                if (fresh.verify()[0] is not True or fresh.committed_count() != 1
                        or second.spent is not False):
                    return outcome("deny", exc.reason, second.spent is True, None)
                return outcome("deny", exc.reason, False, fresh.head_hash())
        if op == "symlink":
            store = UsedApprovalStore(path)
            store.consume(_approval("su-symlink"))
            alias = os.path.join(directory, "alias.jsonl")
            os.symlink(os.path.basename(path), alias)
            other = _approval("su-symlink")
            fresh = UsedApprovalStore(alias)
            try:
                fresh.consume(other)
                return outcome("allow", None, other.spent is True, fresh.head_hash())
            except UsedStoreError as exc:
                return outcome("deny", exc.reason, other.spent is True, fresh.head_hash())
        if op == "tainted_id":
            store = UsedApprovalStore(path)
            approval = _approval("su-taint")
            approval.id = tag("su-taint", "unknown", "ingest")
            log = FailureLog(os.path.join(directory, "taint.log"))
            ctl = Controller(log, used_store=store, unsafe_legacy_execute=True)
            try:
                ctl.execute(
                    ReferenceAgent(directory), "write_note", {"name": "a"}, approval,
                )
                return outcome("allow", None, approval.spent is True, None)
            except (Blocked, TaintError) as exc:
                if store.entries() != []:
                    return outcome("deny", "STORE_GREW", approval.spent is True, None)
                return outcome("deny", str(exc), approval.spent is True, None)
    return outcome("deny", "UNKNOWN_OP", False, None)


def fail(message):
    print("FAIL " + message)
    return False


def main():
    with open(PATH, encoding="utf-8") as handle:
        doc = json.load(handle)
    if doc.get("profile") != "single-use/1":
        print("FAIL profile")
        return 1
    if doc.get("nine_line_sha256") != NINE_LINE or doc.get("spend_example_sha256") != SPEND_LINE:
        print("FAIL hash anchor")
        return 1
    passed = 0
    cases = doc.get("cases") or []
    for item in cases:
        got = decide(item["op"])
        if (got["verdict"] != item["verdict"] or got["reason"] != item["reason"]
                or got["spent"] != item["spent"] or got["head"] != item["head"]):
            fail("%s %s" % (item["id"], got))
            continue
        print("PASS " + item["id"])
        passed += 1
    total = len(cases)
    print("single-use vectors: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total and total else "FAIL"))
    return 0 if passed == total and total else 1


if __name__ == "__main__":
    sys.exit(main())
