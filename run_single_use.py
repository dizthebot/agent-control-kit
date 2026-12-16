"""Single-use and cross-process spend-cap checks. Stdlib only. No network.

    python3 -I -S run_single_use.py

Prints PASS or FAIL per check, then RESULT=PASS or RESULT=FAIL.
Two processes and a shared file are real processes. At-most-once per
approval: one of them runs. A denial does not mark the approval spent.
"""
import errno
import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from adapter import ReferenceAgent
from egress import EgressBlocked, EgressGate, bind_egress_expiry
from filelock import ExclusiveLock, LockTimeout
from harness import (
    Blocked, Controller, FailureLog, human_approval, request_approval,
)
from single_use import (
    APPROVAL_ALREADY_USED, LEDGER_INVALID, STORE_INVALID,
    USED_STORE_IS_APPEND_ONLY, UsedApprovalStore, UsedStoreError,
    WitnessError, check_witness, record_witness,
)
from spend import SpendError, SpendLedger, SpendPolicy
from taint import TaintError, tag
from tool_pin import Tool, ToolRegistry, render_summary, summary_digest


FIXED = 1700000000
NINE_LINE = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"
SPEND_LINE = "e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a"
NOTE_HASH = "4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a"
BINDING = "https://notes.example/a"
ATTACK = "https://attacker.example/x"
CAP_RUNS = 30
CAP_PROCS = 4
ALIAS_PROCS = 8
REPLACE_RUNS = 50


def _context():
    import multiprocessing
    try:
        return multiprocessing.get_context("fork")
    except ValueError:
        return multiprocessing.get_context("spawn")


class Clock:
    def __init__(self, now=FIXED):
        self.now = now

    def __call__(self):
        return self.now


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
    except (Blocked, EgressBlocked, LockTimeout, SpendError, UsedStoreError, WitnessError, TaintError) as exc:
        return str(exc)
    except Exception as exc:
        return type(exc).__name__ + ":" + str(exc)
    return None


def _state(approval):
    return {
        "id": approval.id,
        "issuer": approval.issuer,
        "scope": sorted(approval.scope),
        "note": approval.note,
        "binding": approval.binding,
        "tool_hash": approval.tool_hash,
        "summary_hash": approval.summary_hash,
        "issued_at": approval.issued_at,
        "expires_at": approval.expires_at,
        "spend_amount": approval.spend_amount,
        "spend_currency": approval.spend_currency,
        "nonce": getattr(approval, "nonce", None),
        "binding_sources": list(getattr(approval, "binding_sources", ()) or ()),
    }


def _approval_from(state):
    approval = human_approval(
        set(state["scope"]), state["note"], state["binding"],
        state["tool_hash"], state["summary_hash"],
        state["issued_at"], state["expires_at"],
    )
    approval.id = state["id"]
    approval.issuer = state["issuer"]
    approval.spend_amount = state["spend_amount"]
    approval.spend_currency = state["spend_currency"]
    approval.binding_sources = tuple(state.get("binding_sources") or ())
    if state.get("nonce") is not None:
        approval.nonce = state["nonce"]
    approval.spent = False
    return approval


def _clone(approval):
    """A fresh object with the same id. spent is false. This is the replay."""
    return _approval_from(_state(approval))


def _legacy(directory, store, name):
    log = FailureLog(os.path.join(directory, name))
    return Controller(log, used_store=store, unsafe_legacy_execute=True)


def _stop(procs):
    for proc in procs:
        if proc.is_alive():
            proc.terminate()
    for proc in procs:
        proc.join(5)


def _collect(queue, procs, count, timeout):
    results = []
    for _index in range(count):
        try:
            results.append(queue.get(timeout=timeout))
        except Exception:
            _stop(procs)
            return None
    for proc in procs:
        proc.join(timeout)
    _stop(procs)
    return results


def _execute_child(workdir, store_path, state, queue, legacy):
    try:
        store = UsedApprovalStore(store_path)
        log = FailureLog(os.path.join(workdir, "log-%d.jsonl" % os.getpid()))
        if legacy:
            ctl = Controller(log, used_store=store, unsafe_legacy_execute=True)
        else:
            ctl = Controller(
                log, tools=ToolRegistry([note_tool()]), clock=Clock(),
                used_store=store,
            )
        approval = _approval_from(state)
        ctl.execute(
            ReferenceAgent(workdir), "write_note", {"name": "a"}, approval,
        )
        queue.put(("EXECUTED", approval.spent is True))
    except Blocked as exc:
        queue.put((str(exc), False))
    except Exception as exc:
        queue.put(("error:%s:%s" % (type(exc).__name__, exc), False))


def _egress_child(workdir, store_path, state, url, queue):
    try:
        store = UsedApprovalStore(store_path)
        log = FailureLog(os.path.join(workdir, "log-%d.jsonl" % os.getpid()))
        path = os.path.join(workdir, "allow-%d.json" % os.getpid())
        gate = EgressGate.create(
            log, path, ["allowed.example"], clock=Clock(), used_store=store,
        )
        approval = _approval_from(state)
        gate.fetch(url, approval=approval)
        queue.put(("EXECUTED", approval.spent is True))
    except EgressBlocked as exc:
        queue.put((str(exc), False))
    except Exception as exc:
        queue.put(("error:%s:%s" % (type(exc).__name__, exc), False))


def _cap_child(ledger_path, amount, cap, now, barrier, queue):
    approval = None
    try:
        barrier.wait(30)
        policy = SpendPolicy(
            "CREDITS", cap, cap, cap, window_seconds=86400, tools=["buy_credit"],
        )
        ledger = SpendLedger(ledger_path)
        approval = human_approval({"buy_credit"})
        approval.spend_amount = amount
        approval.spend_currency = "CREDITS"
        ledger.reserve(approval, amount, "CREDITS", now, policy)
        ledger.commit(approval, amount, "CREDITS", now, policy)
        queue.put(("ok", approval.spent is True))
    except SpendError as exc:
        flag = False if approval is None else approval.spent is True
        queue.put((exc.reason, flag))
    except Exception as exc:
        queue.put(("error:%s:%s" % (type(exc).__name__, exc), False))


def _same_approval_child(ledger_path, state, amount, now, barrier, queue):
    approval = None
    try:
        barrier.wait(30)
        policy = SpendPolicy(
            "CREDITS", 100, 1000, 5000, window_seconds=86400, tools=["buy_credit"],
        )
        ledger = SpendLedger(ledger_path)
        approval = _approval_from(state)
        approval.spend_amount = amount
        approval.spend_currency = "CREDITS"
        ledger.reserve(approval, amount, "CREDITS", now, policy)
        ledger.commit(approval, amount, "CREDITS", now, policy)
        queue.put(("ok", approval.spent is True))
    except SpendError as exc:
        flag = False if approval is None else approval.spent is True
        queue.put((exc.reason, flag))
    except Exception as exc:
        queue.put(("error:%s:%s" % (type(exc).__name__, exc), False))


def _alias_consume_child(store_path, state, barrier, queue):
    approval = None
    try:
        barrier.wait(30)
        store = UsedApprovalStore(store_path)
        approval = _approval_from(state)
        store.consume(approval)
        queue.put(("ok", approval.spent is True))
    except UsedStoreError as exc:
        flag = False if approval is None else approval.spent is True
        queue.put((exc.reason, flag))
    except Exception as exc:
        queue.put(("error:%s:%s" % (type(exc).__name__, exc), False))


def _make_alias(path, alias, kind):
    """Point alias at path. Return False when this OS refuses that link."""
    try:
        if kind == "symlink":
            os.symlink(os.path.basename(path), alias)
        else:
            os.link(path, alias)
    except OSError as exc:
        if exc.errno in (
            errno.EPERM, errno.EXDEV, errno.EOPNOTSUPP, errno.ENOTSUP,
            getattr(errno, "EACCES", 13),
        ):
            return False
        raise
    return True


def _same_bytes(left, right):
    with open(left, "rb") as handle:
        one = handle.read()
    with open(right, "rb") as handle:
        two = handle.read()
    return one == two


def _replace_copy(path):
    """Replace path with a new file that has the same bytes."""
    with open(path, "rb") as handle:
        data = handle.read()
    tmp = path + ".repl"
    with open(tmp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def _ledger_holder(ledger_path, amount, now, ready, release, queue):
    approval = None
    ledger = None
    try:
        policy = SpendPolicy(
            "CREDITS", 100, 100, 100, window_seconds=86400, tools=["buy_credit"],
        )
        ledger = SpendLedger(ledger_path)
        approval = human_approval({"buy_credit"})
        approval.spend_amount = amount
        approval.spend_currency = "CREDITS"
        ledger.reserve(approval, amount, "CREDITS", now, policy)
        ready.put("held")
        release.get(timeout=30)
        ledger.commit(approval, amount, "CREDITS", now, policy)
        queue.put(("ok", approval.spent is True))
    except SpendError as exc:
        flag = False if approval is None else approval.spent is True
        queue.put(("holder:" + exc.reason, flag))
        if ledger is not None and approval is not None:
            try:
                ledger.release(approval.id)
            except Exception:
                pass
    except Exception as exc:
        queue.put(("error:%s:%s" % (type(exc).__name__, exc), False))


def _ledger_racer(ledger_path, amount, now, queue):
    approval = None
    ledger = None
    try:
        policy = SpendPolicy(
            "CREDITS", 100, 100, 100, window_seconds=86400, tools=["buy_credit"],
        )
        ledger = SpendLedger(ledger_path)
        approval = human_approval({"buy_credit"})
        approval.spend_amount = amount
        approval.spend_currency = "CREDITS"
        ledger.reserve(approval, amount, "CREDITS", now, policy)
        ledger.commit(approval, amount, "CREDITS", now, policy)
        queue.put(("ok", approval.spent is True))
    except SpendError as exc:
        flag = False if approval is None else approval.spent is True
        queue.put((exc.reason, flag))
        if ledger is not None and approval is not None:
            try:
                ledger.release(approval.id)
            except Exception:
                pass
    except Exception as exc:
        queue.put(("error:%s:%s" % (type(exc).__name__, exc), False))


def _store_holder(store_path, state, ready, release, queue):
    approval = None
    store = None
    try:
        store = UsedApprovalStore(store_path)
        if not store._os.acquire():
            queue.put(("error:lock", False))
            return
        ready.put("held")
        release.get(timeout=30)
        approval = _approval_from(state)
        store.consume(approval)
        queue.put(("ok", approval.spent is True))
    except UsedStoreError as exc:
        flag = False if approval is None else approval.spent is True
        queue.put(("holder:" + exc.reason, flag))
    except Exception as exc:
        queue.put(("error:%s:%s" % (type(exc).__name__, exc), False))
    finally:
        if store is not None:
            try:
                store._os.release()
            except Exception:
                pass


def _store_racer(store_path, state, queue):
    approval = None
    try:
        store = UsedApprovalStore(store_path)
        approval = _approval_from(state)
        store.consume(approval)
        queue.put(("ok", approval.spent is True))
    except UsedStoreError as exc:
        flag = False if approval is None else approval.spent is True
        queue.put((exc.reason, flag))
    except Exception as exc:
        queue.put(("error:%s:%s" % (type(exc).__name__, exc), False))


def _hold_child(path, mode, ready, release):
    lock = ExclusiveLock(path, mode=mode)
    if not lock.acquire():
        ready.put(False)
        return
    ready.put(True)
    release.get(timeout=30)
    lock.release()
    ready.put("released")


def _one_executed(results):
    if results is None or len(results) != 2:
        return False
    executed = [item for item in results if item[0] == "EXECUTED"]
    denied = [item for item in results if item[0] == APPROVAL_ALREADY_USED]
    if len(executed) != 1 or len(denied) != 1:
        return False
    if executed[0][1] is not True or denied[0][1] is not False:
        return False
    return True


TESTS = []


def add(name, fn):
    TESTS.append((name, fn))


def test_second_object_denied():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        store = UsedApprovalStore(path)
        approval = human_approval({"write_note"})
        ran = _legacy(directory, store, "a.log").execute(
            ReferenceAgent(directory), "write_note", {"name": "a"}, approval,
        )
        other = _clone(approval)
        fresh = UsedApprovalStore(path)
        reason = raises(lambda: _legacy(directory, fresh, "b.log").execute(
            ReferenceAgent(directory), "write_note", {"name": "a"}, other,
        ))
        return (ran is not None and approval.spent is True
                and reason == APPROVAL_ALREADY_USED and other.spent is False
                and len(fresh.entries()) == 1)


add("a second controller object is denied and the approval is not spent", test_second_object_denied)


def test_legacy_records_before_effect():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        store = UsedApprovalStore(path)
        approval = human_approval({"write_note"})
        ctl = _legacy(directory, store, "a.log")
        ran = ctl.execute(
            ReferenceAgent(directory), "write_note", {"name": "a"}, approval,
        )
        other = _clone(approval)
        reason = raises(lambda: ctl.execute(
            ReferenceAgent(directory), "write_note", {"name": "b"}, other,
        ))
        return (ctl.unsafe_legacy_execute is True and ran is not None
                and reason == APPROVAL_ALREADY_USED and other.spent is False
                and len(store.entries()) == 1)


add("the legacy execute path records the approval before the effect", test_legacy_records_before_effect)


def test_other_id_runs():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        store = UsedApprovalStore(path)
        first = human_approval({"write_note"})
        second = human_approval({"write_note"})
        agent = ReferenceAgent(directory)
        ctl = _legacy(directory, store, "a.log")
        ctl.execute(agent, "write_note", {"name": "a"}, first)
        ran = ctl.execute(agent, "write_note", {"name": "b"}, second)
        return (ran is not None and second.spent is True and len(store.entries()) == 2)


add("a different approval id still runs", test_other_id_runs)


def test_nonce_reused():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        store = UsedApprovalStore(path)
        first = human_approval({"write_note"})
        first.nonce = "nonce-1"
        second = human_approval({"write_note"})
        second.nonce = "nonce-1"
        ctl = _legacy(directory, store, "a.log")
        ctl.execute(ReferenceAgent(directory), "write_note", {"name": "a"}, first)
        reason = raises(lambda: _legacy(directory, UsedApprovalStore(path), "b.log").execute(
            ReferenceAgent(directory), "write_note", {"name": "b"}, second,
        ))
        return (reason == APPROVAL_ALREADY_USED and second.spent is False
                and len(store.entries()) == 1)


add("a reused nonce is denied and the approval is not spent", test_nonce_reused)


def test_two_processes_one_executed():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        UsedApprovalStore(path)
        approval, _text = request_approval(
            {"write_note"}, note_tool(), {"name": "a"}, binding=BINDING,
            issued_at=FIXED, clock=Clock(),
        )
        ctx = _context()
        queue = ctx.Queue()
        procs = [
            ctx.Process(
                target=_execute_child,
                args=(directory, path, _state(approval), queue, False),
            )
            for _index in (0, 1)
        ]
        for proc in procs:
            proc.start()
        results = _collect(queue, procs, 2, 30)
        return _one_executed(results) and len(UsedApprovalStore(path).entries()) == 1


add("two processes and one approval yield one EXECUTED", test_two_processes_one_executed)


def test_two_legacy_processes():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        UsedApprovalStore(path)
        approval = human_approval({"write_note"})
        ctx = _context()
        queue = ctx.Queue()
        procs = [
            ctx.Process(
                target=_execute_child,
                args=(directory, path, _state(approval), queue, True),
            )
            for _index in (0, 1)
        ]
        for proc in procs:
            proc.start()
        results = _collect(queue, procs, 2, 30)
        return _one_executed(results)


add("two legacy processes and one approval yield one EXECUTED", test_two_legacy_processes)


def test_second_gate_denied():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        store = UsedApprovalStore(path)
        log = FailureLog(os.path.join(directory, "a.log"))
        gate = EgressGate.create(
            log, os.path.join(directory, "allow.json"), ["allowed.example"],
            clock=Clock(), used_store=store,
        )
        binding = gate.canonical_url(ATTACK)
        approval = bind_egress_expiry(
            human_approval({"egress_fetch"}, binding=binding), FIXED,
        )
        released = gate.fetch(ATTACK, approval=approval)
        other = _clone(approval)
        fresh_log = FailureLog(os.path.join(directory, "b.log"))
        fresh = EgressGate.create(
            fresh_log, os.path.join(directory, "allow-b.json"), ["allowed.example"],
            clock=Clock(), used_store=UsedApprovalStore(path),
        )
        reason = raises(lambda: fresh.fetch(ATTACK, approval=other))
        return (released == [binding] and reason == APPROVAL_ALREADY_USED
                and other.spent is False and len(store.entries()) == 1)


add("a second egress gate is denied and the approval is not spent", test_second_gate_denied)


def test_two_egress_processes():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        UsedApprovalStore(path)
        log = FailureLog(os.path.join(directory, "seed.log"))
        gate = EgressGate.create(
            log, os.path.join(directory, "seed.json"), ["allowed.example"],
            clock=Clock(),
        )
        binding = gate.canonical_url(ATTACK)
        approval = bind_egress_expiry(
            human_approval({"egress_fetch"}, binding=binding), FIXED,
        )
        ctx = _context()
        queue = ctx.Queue()
        procs = []
        for index in (0, 1):
            work = os.path.join(directory, "p%d" % index)
            os.makedirs(work)
            procs.append(ctx.Process(
                target=_egress_child,
                args=(work, path, _state(approval), ATTACK, queue),
            ))
        for proc in procs:
            proc.start()
        results = _collect(queue, procs, 2, 30)
        return _one_executed(results) and len(UsedApprovalStore(path).entries()) == 1


add("two egress processes and one approval yield one EXECUTED", test_two_egress_processes)


def test_second_ledger_commit_denied():
    with tempfile.TemporaryDirectory() as directory:
        store_path = os.path.join(directory, "used.jsonl")
        ledger_path = os.path.join(directory, "spend.jsonl")
        other_ledger = os.path.join(directory, "other.jsonl")
        store = UsedApprovalStore(store_path)
        policy = SpendPolicy(
            "CREDITS", 100, 1000, 5000, window_seconds=86400, tools=["buy_credit"],
        )
        ledger = SpendLedger(ledger_path, used_store=store)
        approval = human_approval({"buy_credit"})
        approval.spend_amount = 40
        approval.spend_currency = "CREDITS"
        ledger.reserve(approval, 40, "CREDITS", FIXED, policy)
        ledger.commit(approval, 40, "CREDITS", FIXED, policy)
        other = _clone(approval)
        other.spend_amount = 40
        other.spend_currency = "CREDITS"
        fresh = SpendLedger(other_ledger, used_store=UsedApprovalStore(store_path))
        fresh.reserve(other, 40, "CREDITS", FIXED, policy)
        reason = raises(lambda: fresh.commit(other, 40, "CREDITS", FIXED, policy))
        if reason is not None:
            fresh.release(other.id)
        return (approval.spent is True and reason == APPROVAL_ALREADY_USED
                and other.spent is False and fresh.committed_count() == 0
                and ledger.committed_count() == 1
                and len(UsedApprovalStore(store_path).entries()) == 1)


add("a second ledger commit is denied before append and is not spent", test_second_ledger_commit_denied)


def test_two_processes_one_commit():
    with tempfile.TemporaryDirectory() as directory:
        ledger_path = os.path.join(directory, "spend.jsonl")
        SpendLedger(ledger_path)
        approval = human_approval({"buy_credit"})
        ctx = _context()
        barrier = ctx.Barrier(2)
        queue = ctx.Queue()
        procs = [
            ctx.Process(
                target=_same_approval_child,
                args=(ledger_path, _state(approval), 30, FIXED, barrier, queue),
            )
            for _index in (0, 1)
        ]
        for proc in procs:
            proc.start()
        results = _collect(queue, procs, 2, 30)
        if results is None:
            return False
        oks = [item for item in results if item[0] == "ok"]
        denied = [item for item in results if item[0] == APPROVAL_ALREADY_USED]
        total = sum(entry["amount"] for entry in SpendLedger(ledger_path).entries())
        return (len(oks) == 1 and oks[0][1] is True and len(denied) == 1
                and denied[0][1] is False and total == 30)


add("two processes cannot commit one approval twice", test_two_processes_one_commit)


def _cap_once(directory):
    ledger_path = os.path.join(directory, "spend.jsonl")
    SpendLedger(ledger_path)
    ctx = _context()
    barrier = ctx.Barrier(CAP_PROCS)
    queue = ctx.Queue()
    procs = [
        ctx.Process(
            target=_cap_child,
            args=(ledger_path, 60, 100, FIXED, barrier, queue),
        )
        for _index in range(CAP_PROCS)
    ]
    for proc in procs:
        proc.start()
    results = _collect(queue, procs, CAP_PROCS, 30)
    if results is None or len(results) != CAP_PROCS:
        return False
    oks = [item for item in results if item[0] == "ok"]
    if len(oks) != 1 or oks[0][1] is not True:
        return False
    for reason, spent in results:
        if reason != "ok" and (spent is not False or not reason.startswith("SPEND_")):
            return False
    ledger = SpendLedger(ledger_path)
    total = sum(entry["amount"] for entry in ledger.entries())
    return total <= 100 and total == 60 and ledger.committed_count() == 1


def test_cap_across_processes():
    for run in range(CAP_RUNS):
        directory = tempfile.mkdtemp(prefix="cap-%d-" % run)
        try:
            if not _cap_once(directory):
                return False
        finally:
            try:
                import shutil
                shutil.rmtree(directory)
            except OSError:
                pass
    return True


add("four processes reserving 60 against a cap of 100 stay within it across 30 runs", test_cap_across_processes)


def test_cap_denial_does_not_record():
    with tempfile.TemporaryDirectory() as directory:
        store_path = os.path.join(directory, "used.jsonl")
        ledger_path = os.path.join(directory, "spend.jsonl")
        store = UsedApprovalStore(store_path)
        policy = SpendPolicy(
            "CREDITS", 100, 50, 50, window_seconds=86400, tools=["buy_credit"],
        )
        ledger = SpendLedger(ledger_path, used_store=store)
        approval = human_approval({"buy_credit"})
        approval.spend_amount = 40
        approval.spend_currency = "CREDITS"
        ledger.reserve(approval, 40, "CREDITS", FIXED, policy)
        ledger.commit(approval, 40, "CREDITS", FIXED, policy)
        other = human_approval({"buy_credit"})
        other.spend_amount = 40
        other.spend_currency = "CREDITS"
        reason = raises(lambda: ledger.reserve(other, 40, "CREDITS", FIXED, policy))
        return (reason == "SPEND_CAP_EXCEEDED" and other.spent is False
                and approval.spent is True
                and len(store.entries()) == 1
                and store.entries()[0]["approval"] == approval.id)


add("a cap denial does not record the approval and leaves spent false", test_cap_denial_does_not_record)


def test_tampered_store():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        store = UsedApprovalStore(path)
        approval = human_approval({"write_note"})
        store.consume(approval)
        with open(path, encoding="utf-8") as handle:
            raw = handle.read()
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(raw.replace('"used"', '"gone"', 1))
        other = human_approval({"write_note"})
        reason = raises(lambda: store.consume(other))
        lines = open(path, encoding="utf-8").read().count("\n")
        return (reason == STORE_INVALID and other.spent is False and lines == 1)


add("a tampered store fails closed and leaves spent false", test_tampered_store)


def test_truncate_store_same_object():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        witness = os.path.join(directory, "witness.json")
        store = UsedApprovalStore(path)
        approval = human_approval({"write_note"})
        approval.id = "store-truncate"
        store.consume(approval)
        record_witness(witness, store=store)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("")
        other = human_approval({"write_note"})
        reason = raises(lambda: store.consume(other))
        witness_reason = raises(lambda: check_witness(witness, store=store))
        return (reason == STORE_INVALID and witness_reason == STORE_INVALID
                and other.spent is False)


add("truncating the store fails closed", test_truncate_store_same_object)


def test_store_rollback_witness():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        witness = os.path.join(directory, "witness.json")
        store = UsedApprovalStore(path)
        first = human_approval({"write_note"})
        first.id = "store-roll-1"
        second = human_approval({"write_note"})
        second.id = "store-roll-2"
        store.consume(first)
        store.consume(second)
        record_witness(witness, store=store)
        with open(path, encoding="utf-8") as handle:
            first_line = handle.readline()
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(first_line)
        fresh = UsedApprovalStore(path)
        chain_ok = fresh.verify()[0] is True
        reason = raises(lambda: check_witness(witness, store=fresh))
        return chain_ok and reason == STORE_INVALID


add("rolling the store back to a valid prefix fails the witness closed", test_store_rollback_witness)


def test_ledger_rollback_witness():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "spend.jsonl")
        witness = os.path.join(directory, "witness.json")
        policy = SpendPolicy(
            "CREDITS", 100, 1000, 5000, window_seconds=86400, tools=["buy_credit"],
        )
        ledger = SpendLedger(path)
        for amount, ident in ((10, "led-1"), (15, "led-2")):
            approval = human_approval({"buy_credit"})
            approval.id = ident
            approval.spend_amount = amount
            approval.spend_currency = "CREDITS"
            ledger.reserve(approval, amount, "CREDITS", FIXED, policy)
            ledger.commit(approval, amount, "CREDITS", FIXED, policy)
        record_witness(witness, ledger=ledger)
        with open(path, encoding="utf-8") as handle:
            first_line = handle.readline()
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(first_line)
        fresh = SpendLedger(path)
        chain_ok = fresh.verify()[0] is True
        reason = raises(lambda: check_witness(witness, ledger=fresh))
        other = human_approval({"buy_credit"})
        other.spend_amount = 1
        other.spend_currency = "CREDITS"
        # The witness is what fails closed. Do not append after a mismatch.
        return (chain_ok and reason == LEDGER_INVALID and other.spent is False
                and fresh.committed_count() == 1)


add("rolling the ledger back to a valid prefix fails the witness closed", test_ledger_rollback_witness)


def test_garbage_ledger_witness():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "spend.jsonl")
        witness = os.path.join(directory, "witness.json")
        policy = SpendPolicy(
            "CREDITS", 100, 1000, 5000, window_seconds=86400, tools=["buy_credit"],
        )
        ledger = SpendLedger(path)
        approval = human_approval({"buy_credit"})
        approval.spend_amount = 10
        approval.spend_currency = "CREDITS"
        ledger.reserve(approval, 10, "CREDITS", FIXED, policy)
        ledger.commit(approval, 10, "CREDITS", FIXED, policy)
        record_witness(witness, ledger=ledger)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{not-json}\n")
        fresh = SpendLedger(path)
        witness_reason = raises(lambda: check_witness(witness, ledger=fresh))
        other = human_approval({"buy_credit"})
        other.spend_amount = 10
        other.spend_currency = "CREDITS"
        reserve_reason = raises(lambda: fresh.reserve(other, 10, "CREDITS", FIXED, policy))
        return (witness_reason == LEDGER_INVALID
                and reserve_reason == "SPEND_LEDGER_BROKEN"
                and other.spent is False and fresh.committed_count() == 0)


add("a garbage ledger fails the witness closed and does not spend", test_garbage_ledger_witness)


def test_no_store_second_object_runs():
    with tempfile.TemporaryDirectory() as directory:
        approval = human_approval({"write_note"})
        agent = ReferenceAgent(directory)
        first = Controller(
            FailureLog(os.path.join(directory, "a.log")),
            unsafe_legacy_execute=True,
        )
        first.execute(agent, "write_note", {"name": "a"}, approval)
        other = _clone(approval)
        second = Controller(
            FailureLog(os.path.join(directory, "b.log")),
            unsafe_legacy_execute=True,
        )
        ran = second.execute(agent, "write_note", {"name": "b"}, other)
        return (ran is not None and other.spent is True and approval.spent is True)


add("without a store a second object can run the same approval id", test_no_store_second_object_runs)


def test_append_only():
    with tempfile.TemporaryDirectory() as directory:
        store = UsedApprovalStore(os.path.join(directory, "used.jsonl"))
        approval = human_approval({"write_note"})
        store.consume(approval)
        edit = raises(lambda: store.edit(0, {}))
        delete = raises(lambda: store.delete(0))
        return (edit == USED_STORE_IS_APPEND_ONLY
                and delete == USED_STORE_IS_APPEND_ONLY
                and len(store.entries()) == 1)


add("edit and delete on the store are refused", test_append_only)


def test_tainted_id_writes_nothing():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        store = UsedApprovalStore(path)
        approval = human_approval({"write_note"})
        approval.id = tag("tainted-id", "unknown", "ingest")
        reason = raises(lambda: _legacy(directory, store, "a.log").execute(
            ReferenceAgent(directory), "write_note", {"name": "a"}, approval,
        ))
        return (reason == "TAINT_NOT_AUTHORITY" and approval.spent is False
                and store.entries() == [])


add("a tainted approval id writes nothing and leaves spent false", test_tainted_id_writes_nothing)


def test_hashes_unchanged():
    nine = render_summary(
        "write_note", NOTE_HASH, "https://notes.example/write",
        {"name": "a"}, FIXED, FIXED + 300,
    )
    spend = render_summary(
        "buy_credit",
        "d4efc2e515d9a567d85c152b1c60fcee41d7b9afda5b29278edb9504baa1cc40",
        "https://billing.example/credits", {"amount": 1500, "currency": "CREDITS"},
        FIXED, FIXED + 300, spend=(1500, "CREDITS"),
    )
    nine_hash = summary_digest(nine)
    spend_hash = summary_digest(spend)
    return (nine_hash == NINE_LINE and spend_hash == SPEND_LINE
            and nine.count("\n") == 9)


add("the nine-line and spend summary hashes are unchanged", test_hashes_unchanged)


def _lock_excludes(mode):
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "resource")
        ctx = _context()
        ready = ctx.Queue()
        release = ctx.Queue()
        proc = ctx.Process(target=_hold_child, args=(path, mode, ready, release))
        proc.start()
        try:
            held = ready.get(timeout=20)
            if held is not True:
                return False
            other = ExclusiveLock(path, mode=mode)
            blocked = other.acquire(blocking=False) is False
            release.put("go")
            done = ready.get(timeout=20)
            acquired = other.acquire(blocking=True) is True
            other.release()
            return blocked and done == "released" and acquired
        finally:
            _stop([proc])


def test_flock_excludes():
    return _lock_excludes("flock")


add("an OS file lock keeps a second process out", test_flock_excludes)


def test_excl_fallback_excludes():
    return _lock_excludes("excl")


add("the lock-file fallback keeps a second process out", test_excl_fallback_excludes)


def _alias_store_once(directory, kind):
    path = os.path.join(directory, "used.jsonl")
    UsedApprovalStore(path)
    alias = os.path.join(directory, "alias.jsonl")
    if not _make_alias(path, alias, kind):
        return None
    approval = human_approval({"write_note"})
    approval.id = "alias-store"
    ctx = _context()
    barrier = ctx.Barrier(ALIAS_PROCS)
    queue = ctx.Queue()
    procs = []
    for index in range(ALIAS_PROCS):
        chosen = path if index % 2 == 0 else alias
        procs.append(ctx.Process(
            target=_alias_consume_child,
            args=(chosen, _state(approval), barrier, queue),
        ))
    for proc in procs:
        proc.start()
    results = _collect(queue, procs, ALIAS_PROCS, 30)
    if results is None or len(results) != ALIAS_PROCS:
        return False
    oks = [item for item in results if item[0] == "ok"]
    denied = [item for item in results if item[0] == APPROVAL_ALREADY_USED]
    if len(oks) != 1 or len(denied) != ALIAS_PROCS - 1:
        return False
    if any(item[1] for item in results):
        return False
    direct = UsedApprovalStore(path)
    via_alias = UsedApprovalStore(alias)
    if direct.verify() != (True, "OK") or via_alias.verify() != (True, "OK"):
        return False
    if direct.head_hash() != via_alias.head_hash():
        return False
    entries = direct.entries()
    return (len(entries) == 1 and entries[0]["approval"] == "alias-store"
            and _same_bytes(path, alias))


def test_alias_store():
    with tempfile.TemporaryDirectory() as directory:
        symlink_dir = os.path.join(directory, "sym")
        hard_dir = os.path.join(directory, "hard")
        os.makedirs(symlink_dir)
        os.makedirs(hard_dir)
        by_symlink = _alias_store_once(symlink_dir, "symlink")
        by_hardlink = _alias_store_once(hard_dir, "hardlink")
        if by_hardlink is None:
            by_hardlink = True
        return by_symlink is True and by_hardlink is True


add("eight processes through a symlink or hardlink consume an approval once", test_alias_store)


def _alias_ledger_once(directory, kind):
    path = os.path.join(directory, "spend.jsonl")
    SpendLedger(path)
    alias = os.path.join(directory, "alias.jsonl")
    if not _make_alias(path, alias, kind):
        return None
    ctx = _context()
    barrier = ctx.Barrier(ALIAS_PROCS)
    queue = ctx.Queue()
    procs = []
    for index in range(ALIAS_PROCS):
        chosen = path if index % 2 == 0 else alias
        procs.append(ctx.Process(
            target=_cap_child,
            args=(chosen, 60, 100, FIXED, barrier, queue),
        ))
    for proc in procs:
        proc.start()
    results = _collect(queue, procs, ALIAS_PROCS, 30)
    if results is None or len(results) != ALIAS_PROCS:
        return False
    oks = [item for item in results if item[0] == "ok"]
    if len(oks) != 1 or oks[0][1] is not True:
        return False
    for reason, spent in results:
        if reason != "ok" and (spent is not False or not reason.startswith("SPEND_")):
            return False
    direct = SpendLedger(path)
    via_alias = SpendLedger(alias)
    if direct.verify() != (True, "OK") or via_alias.verify() != (True, "OK"):
        return False
    if direct.head_hash() != via_alias.head_hash():
        return False
    total = sum(entry["amount"] for entry in direct.entries())
    return (total <= 100 and total == 60 and direct.committed_count() == 1
            and _same_bytes(path, alias))


def test_alias_ledger():
    with tempfile.TemporaryDirectory() as directory:
        symlink_dir = os.path.join(directory, "sym")
        hard_dir = os.path.join(directory, "hard")
        os.makedirs(symlink_dir)
        os.makedirs(hard_dir)
        by_symlink = _alias_ledger_once(symlink_dir, "symlink")
        by_hardlink = _alias_ledger_once(hard_dir, "hardlink")
        if by_hardlink is None:
            by_hardlink = True
        return by_symlink is True and by_hardlink is True


add("eight processes through a symlink or hardlink stay within a cap of 100", test_alias_ledger)


def test_lock_timeout_denies():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "spend.jsonl")
        policy = SpendPolicy(
            "CREDITS", 100, 1000, 5000, window_seconds=86400, tools=["buy_credit"],
        )
        ledger = SpendLedger(path)
        approval = human_approval({"buy_credit"})
        approval.spend_amount = 10
        approval.spend_currency = "CREDITS"
        ledger.reserve(approval, 10, "CREDITS", FIXED, policy)
        other = human_approval({"buy_credit"})
        other.spend_amount = 10
        other.spend_currency = "CREDITS"
        second = SpendLedger(path, lock_timeout=0.25)
        started = time.monotonic()
        try:
            reason = raises(lambda: second.reserve(other, 10, "CREDITS", FIXED, policy))
            elapsed = time.monotonic() - started
        finally:
            ledger.release(approval.id)
        return (reason == "LOCK_TIMEOUT" and other.spent is False
                and approval.spent is False and elapsed < 2
                and ledger.committed_count() == 0)


add("a lock timeout denies a second ledger on the same path", test_lock_timeout_denies)


def test_excl_symlink_times_out():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "used.jsonl")
        open(path, "w").close()
        alias = os.path.join(directory, "alias.jsonl")
        os.symlink(os.path.basename(path), alias)
        held = ExclusiveLock(path, mode="excl")
        if not held.acquire():
            return False
        try:
            other = ExclusiveLock(alias, mode="excl", timeout=0.25)
            started = time.monotonic()
            reason = raises(lambda: other.acquire())
            elapsed = time.monotonic() - started
        finally:
            held.release()
        return reason == "LOCK_TIMEOUT" and elapsed < 2


add("the lock-file fallback follows a symlink", test_excl_symlink_times_out)


def _replace_pair(holder_target, racer_target, path, holder_args, racer_args):
    ctx = _context()
    ready = ctx.Queue()
    release = ctx.Queue()
    queue = ctx.Queue()
    holder = ctx.Process(
        target=holder_target, args=holder_args + (ready, release, queue),
    )
    holder.start()
    try:
        held = ready.get(timeout=20)
        if held != "held":
            return False
        _replace_copy(path)
        racer = ctx.Process(target=racer_target, args=racer_args + (queue,))
        racer.start()
        release.put("go")
        results = _collect(queue, [holder, racer], 2, 30)
    finally:
        _stop([holder])
    if results is None or len(results) != 2:
        return False
    return results


def _chain_ok(path, kind):
    if kind == "ledger":
        book = SpendLedger(path)
        if book.verify() != (True, "OK"):
            return False
        total = sum(entry["amount"] for entry in book.entries())
        return total <= 100 and total == 60 and book.committed_count() == 1
    store = UsedApprovalStore(path)
    if store.verify() != (True, "OK"):
        return False
    entries = store.entries()
    return len(entries) == 1 and entries[0]["approval"] == "replace-store"


def test_replace_ledger_while_held():
    for _run in range(REPLACE_RUNS):
        directory = tempfile.mkdtemp(prefix="repl-ledger-")
        try:
            path = os.path.join(directory, "spend.jsonl")
            SpendLedger(path)
            results = _replace_pair(
                _ledger_holder, _ledger_racer, path,
                (path, 60, FIXED), (path, 60, FIXED),
            )
            if results is False or results is None:
                return False
            oks = [item for item in results if item[0] == "ok" and item[1] is True]
            held_denials = [
                item for item in results
                if item[0] == "holder:SPEND_LEDGER_BROKEN" and item[1] is False
            ]
            if len(oks) != 1 or len(held_denials) != 1:
                return False
            if not _chain_ok(path, "ledger"):
                return False
        finally:
            try:
                import shutil
                shutil.rmtree(directory)
            except OSError:
                pass
    return True


add("replacing a held ledger does not overspend across 50 runs", test_replace_ledger_while_held)


def test_replace_store_while_held():
    for _run in range(REPLACE_RUNS):
        directory = tempfile.mkdtemp(prefix="repl-store-")
        try:
            path = os.path.join(directory, "used.jsonl")
            UsedApprovalStore(path)
            state = _state(human_approval({"write_note"}))
            state["id"] = "replace-store"
            results = _replace_pair(
                _store_holder, _store_racer, path,
                (path, state), (path, state),
            )
            if results is False or results is None:
                return False
            oks = [item for item in results if item[0] == "ok"]
            held_denials = [
                item for item in results
                if item[0] == "holder:STORE_INVALID" and item[1] is False
            ]
            if len(oks) != 1 or len(held_denials) != 1:
                return False
            if oks[0][1] is not False:
                return False
            if not _chain_ok(path, "store"):
                return False
        finally:
            try:
                import shutil
                shutil.rmtree(directory)
            except OSError:
                pass
    return True


add("replacing a held store does not record the approval twice across 50 runs", test_replace_store_while_held)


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
    print("single-use tests: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
