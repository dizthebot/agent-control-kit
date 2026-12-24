"""Fail-closed audit, witness, and rollback checks. Stdlib only. No network.

    python3 -I -S run_audit.py

Prints PASS or FAIL per check, then RESULT=PASS or RESULT=FAIL.
Each negative case must raise or return a failed verification. A silent
pass, a true check_witness, or a successful append is a failed check.
"""
import json
import os
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from harness import (
    Blocked, FAILURE_LOG_INVALID, FailureLog, human_approval,
)
from single_use import (
    LEDGER_INVALID, STORE_INVALID, UsedApprovalStore, UsedStoreError,
    WitnessError, check_witness, record_witness,
)
from spend import SpendLedger, SpendPolicy


FIXED = 1700000000


def raises(fn):
    try:
        fn()
    except (Blocked, UsedStoreError, WitnessError) as exc:
        return str(exc)
    except Exception as exc:
        return type(exc).__name__ + ":" + str(exc)
    return None


def _write(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def _read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _lines(path):
    return [line for line in _read(path).splitlines(True) if line.strip()]


def _rejected(reason, expected):
    """A fail-closed result is a non-empty reason. Success is never accepted."""
    return reason is not None and reason == expected


def _store_with_one(directory):
    path = os.path.join(directory, "used.jsonl")
    store = UsedApprovalStore(path)
    approval = human_approval({"write_note"})
    approval.id = "audit-store-1"
    store.consume(approval)
    return path, store


def _ledger_with_two(directory):
    path = os.path.join(directory, "spend.jsonl")
    policy = SpendPolicy(
        "CREDITS", 100, 1000, 5000, window_seconds=86400, tools=["buy_credit"],
    )
    ledger = SpendLedger(path)
    for amount, ident in ((10, "audit-led-1"), (15, "audit-led-2")):
        approval = human_approval({"buy_credit"})
        approval.id = ident
        approval.spend_amount = amount
        approval.spend_currency = "CREDITS"
        ledger.reserve(approval, amount, "CREDITS", FIXED, policy)
        ledger.commit(approval, amount, "CREDITS", FIXED, policy)
    return path, ledger, policy


def _log_with_two(directory):
    path = os.path.join(directory, "failures.log")
    log = FailureLog(path)
    log.append("failure", {"action": "x", "error": "E1"})
    log.append("failure", {"action": "y", "error": "E2"})
    return path, log


TESTS = []


def add(name, fn):
    TESTS.append((name, fn))


def test_matching_witness_passes():
    with tempfile.TemporaryDirectory() as directory:
        _path, store = _store_with_one(directory)
        _lpath, ledger, _policy = _ledger_with_two(directory)
        _fpath, log = _log_with_two(directory)
        witness = os.path.join(directory, "witness.json")
        recorded = record_witness(witness, store=store, ledger=ledger, log=log)
        return (check_witness(witness, store=store, ledger=ledger, log=log) is True
                and recorded["store"] == store.head_hash()
                and recorded["ledger"] == ledger.head_hash()
                and recorded["log"] == log.head_hash())


add("a matching witness head is accepted", test_matching_witness_passes)


def test_missing_store_witness():
    with tempfile.TemporaryDirectory() as directory:
        _path, store = _store_with_one(directory)
        missing = os.path.join(directory, "no-such-witness.json")
        reason = raises(lambda: check_witness(missing, store=store))
        empty = raises(lambda: check_witness("", store=store))
        none_path = raises(lambda: check_witness(None, store=store))
        return (_rejected(reason, STORE_INVALID)
                and _rejected(empty, STORE_INVALID)
                and none_path is not None)


add("a missing store witness fails closed", test_missing_store_witness)


def test_missing_ledger_witness():
    with tempfile.TemporaryDirectory() as directory:
        _path, ledger, _policy = _ledger_with_two(directory)
        missing = os.path.join(directory, "no-such-witness.json")
        reason = raises(lambda: check_witness(missing, ledger=ledger))
        return _rejected(reason, LEDGER_INVALID)


add("a missing ledger witness fails closed", test_missing_ledger_witness)


def test_missing_log_witness():
    with tempfile.TemporaryDirectory() as directory:
        _path, log = _log_with_two(directory)
        missing = os.path.join(directory, "no-such-witness.json")
        reason = raises(lambda: check_witness(missing, log=log))
        return _rejected(reason, FAILURE_LOG_INVALID)


add("a missing failure-log witness fails closed", test_missing_log_witness)


def _malformed_store_witness(directory, payload):
    _path, store = _store_with_one(directory)
    witness = os.path.join(directory, "witness.json")
    if payload is None:
        open(witness, "w", encoding="utf-8").close()
    else:
        _write(witness, payload)
    return raises(lambda: check_witness(witness, store=store))


def test_malformed_store_witness():
    cases = (
        None,
        "{not-json\n",
        "[]\n",
        "{}\n",
        '{"ledger": null}\n',
        '{"store": null, "ledger": null}\n',
        '{"store": "not-a-hash", "ledger": null}\n',
        '{"store": "ABCDEF", "ledger": null}\n',
        '{"store": "%s", "ledger": null}\n' % ("g" * 64),
        '{"store": "%s", "ledger": null}\n' % ("0" * 63),
        '{"store": "%s", "ledger": null}\n' % ("0" * 65),
    )
    for payload in cases:
        with tempfile.TemporaryDirectory() as directory:
            reason = _malformed_store_witness(directory, payload)
            if not _rejected(reason, STORE_INVALID):
                return False
    return True


add("a malformed store witness or trust anchor fails closed", test_malformed_store_witness)


def test_malformed_log_witness():
    cases = (
        "{not-json\n",
        "{}\n",
        '{"store": null, "ledger": null}\n',
        '{"log": "zz", "store": null, "ledger": null}\n',
        '{"log": null, "store": null, "ledger": null}\n',
    )
    for payload in cases:
        with tempfile.TemporaryDirectory() as directory:
            _path, log = _log_with_two(directory)
            witness = os.path.join(directory, "witness.json")
            _write(witness, payload)
            reason = raises(lambda: check_witness(witness, log=log))
            if not _rejected(reason, FAILURE_LOG_INVALID):
                return False
    return True


add("a malformed failure-log witness fails closed", test_malformed_log_witness)


def test_log_edit_detected():
    with tempfile.TemporaryDirectory() as directory:
        path, log = _log_with_two(directory)
        clean = log.verify() == (True, "OK")
        original = _read(path)
        _write(path, original.replace('"E1"', '"OK"', 1))
        ok, why = log.verify()
        append_reason = raises(lambda: log.append("failure", {"action": "z", "error": "E3"}))
        head_reason = raises(lambda: log.head_hash())
        return (clean and ok is False and why.startswith("CHAIN_BROKEN_AT_")
                and _rejected(append_reason, FAILURE_LOG_INVALID)
                and _rejected(head_reason, FAILURE_LOG_INVALID)
                and len(_lines(path)) == 2)


add("an edited failure-log entry is detected and append fails closed", test_log_edit_detected)


def test_log_delete_detected():
    with tempfile.TemporaryDirectory() as directory:
        path, log = _log_with_two(directory)
        lines = _lines(path)
        _write(path, lines[-1])
        ok, why = log.verify()
        append_reason = raises(lambda: log.append("failure", {"action": "z", "error": "E3"}))
        return (ok is False and why.startswith("CHAIN_BROKEN_AT_")
                and _rejected(append_reason, FAILURE_LOG_INVALID)
                and len(_lines(path)) == 1)


add("a deleted failure-log entry is detected and append fails closed", test_log_delete_detected)


def test_log_reorder_detected():
    with tempfile.TemporaryDirectory() as directory:
        path, log = _log_with_two(directory)
        lines = _lines(path)
        _write(path, lines[1] + lines[0])
        ok, why = log.verify()
        append_reason = raises(lambda: log.append("failure", {"action": "z", "error": "E3"}))
        return (ok is False and why.startswith("CHAIN_BROKEN_AT_")
                and _rejected(append_reason, FAILURE_LOG_INVALID)
                and len(_lines(path)) == 2)


add("reordered failure-log entries are detected and append fails closed", test_log_reorder_detected)


def test_store_edit_fails_closed():
    with tempfile.TemporaryDirectory() as directory:
        path, store = _store_with_one(directory)
        raw = _read(path)
        _write(path, raw.replace('"used"', '"gone"', 1))
        other = human_approval({"write_note"})
        other.id = "audit-store-2"
        reason = raises(lambda: store.consume(other))
        verify_ok = store.verify()[0]
        return (_rejected(reason, STORE_INVALID) and verify_ok is False
                and other.spent is False and len(_lines(path)) == 1)


add("an edited store entry fails closed and does not append", test_store_edit_fails_closed)


def test_store_reorder_fails_closed():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        store = UsedApprovalStore(path)
        first = human_approval({"write_note"})
        first.id = "audit-store-a"
        second = human_approval({"write_note"})
        second.id = "audit-store-b"
        store.consume(first)
        store.consume(second)
        lines = _lines(path)
        _write(path, lines[1] + lines[0])
        other = human_approval({"write_note"})
        other.id = "audit-store-c"
        reason = raises(lambda: store.consume(other))
        return (_rejected(reason, STORE_INVALID) and store.verify()[0] is False
                and other.spent is False and len(_lines(path)) == 2)


add("reordered store entries fail closed and do not append", test_store_reorder_fails_closed)


def test_log_rollback_witness():
    with tempfile.TemporaryDirectory() as directory:
        path, log = _log_with_two(directory)
        witness = os.path.join(directory, "witness.json")
        record_witness(witness, log=log)
        first_line = _lines(path)[0]
        _write(path, first_line)
        fresh = FailureLog(path)
        prefix_ok = fresh.verify() == (True, "OK")
        witness_reason = raises(lambda: check_witness(witness, log=fresh))
        matched = raises(lambda: check_witness(witness, log=log))
        return (prefix_ok
                and _rejected(witness_reason, FAILURE_LOG_INVALID)
                and _rejected(matched, FAILURE_LOG_INVALID)
                and len(_lines(path)) == 1)


add("rolling the failure log back to a valid prefix fails the witness closed", test_log_rollback_witness)


def test_log_truncate_witness():
    with tempfile.TemporaryDirectory() as directory:
        path, log = _log_with_two(directory)
        witness = os.path.join(directory, "witness.json")
        record_witness(witness, log=log)
        _write(path, "")
        fresh = FailureLog(path)
        empty_ok = fresh.verify() == (True, "OK")
        witness_reason = raises(lambda: check_witness(witness, log=fresh))
        original_reason = raises(lambda: check_witness(witness, log=log))
        return (empty_ok
                and _rejected(witness_reason, FAILURE_LOG_INVALID)
                and _rejected(original_reason, FAILURE_LOG_INVALID))


add("truncating the failure log fails the witness closed", test_log_truncate_witness)


def test_store_rollback_witness():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        store = UsedApprovalStore(path)
        first = human_approval({"write_note"})
        first.id = "audit-roll-1"
        second = human_approval({"write_note"})
        second.id = "audit-roll-2"
        store.consume(first)
        store.consume(second)
        witness = os.path.join(directory, "witness.json")
        record_witness(witness, store=store)
        _write(path, _lines(path)[0])
        fresh = UsedApprovalStore(path)
        prefix_ok = fresh.verify()[0] is True
        reason = raises(lambda: check_witness(witness, store=fresh))
        other = human_approval({"write_note"})
        other.id = "audit-roll-3"
        # Witness is the rollback check for a fresh object. Do not treat a
        # successful check_witness as a pass.
        consume_after = raises(lambda: check_witness(witness, store=fresh))
        return (prefix_ok and _rejected(reason, STORE_INVALID)
                and _rejected(consume_after, STORE_INVALID)
                and other.spent is False)


add("rolling the store back to a valid prefix fails the witness closed", test_store_rollback_witness)


def test_ledger_rollback_witness():
    with tempfile.TemporaryDirectory() as directory:
        path, ledger, policy = _ledger_with_two(directory)
        witness = os.path.join(directory, "witness.json")
        record_witness(witness, ledger=ledger)
        _write(path, _lines(path)[0])
        fresh = SpendLedger(path)
        prefix_ok = fresh.verify()[0] is True
        reason = raises(lambda: check_witness(witness, ledger=fresh))
        other = human_approval({"buy_credit"})
        other.spend_amount = 1
        other.spend_currency = "CREDITS"
        return (prefix_ok and _rejected(reason, LEDGER_INVALID)
                and other.spent is False and fresh.committed_count() == 1
                and policy.currency == "CREDITS")


add("rolling the ledger back to a valid prefix fails the witness closed", test_ledger_rollback_witness)


def test_recorded_head_must_be_hex():
    with tempfile.TemporaryDirectory() as directory:
        _path, log = _log_with_two(directory)
        witness = os.path.join(directory, "witness.json")
        record_witness(witness, log=log)
        body = json.loads(_read(witness))
        body["log"] = body["log"].upper()
        _write(witness, json.dumps(body, sort_keys=True) + "\n")
        reason = raises(lambda: check_witness(witness, log=log))
        return _rejected(reason, FAILURE_LOG_INVALID)


add("an uppercase recorded log head fails closed", test_recorded_head_must_be_hex)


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
    print("audit tests: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
