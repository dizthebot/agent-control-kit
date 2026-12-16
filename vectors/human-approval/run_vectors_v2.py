# SPDX-License-Identifier: Apache-2.0
"""run_vectors_v2.py - checks hap_vectors_v2.json (6 v1 cases + HAP-007..009) against the conforming
v2 reference model, reproduces the documented weak behaviours, and runs the mutation ('kill') matrix."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model_v2 import Verifier

here = os.path.dirname(os.path.abspath(__file__))
doc = json.load(open(os.path.join(here, "hap_vectors_v2.json")))
fx = doc["fixture"]


def run_case(case, **flags):
    v = Verifier(fx, **flags)
    res = [v.evaluate(st["request"]) for st in case["steps"]]
    return res, v


def step_ok(got, exp):
    return got["decision"] == exp["decision"] and got["checks"] == exp["checks"] and \
        sorted(k for k, s in got["checks"].items() if s != "proved") == sorted(exp["failed_checks"])


def state_ok(c, res, v):
    fs = c.get("final_state")
    if not fs:
        return True
    acc_idx = [i + 1 for i, g in enumerate(res) if g["decision"] == "accept"]
    ok = len(acc_idx) == fs["accepted_steps"] and v.spent.get("root-1", 0) == fs["committed_spend_units"]
    if "consumed_approval_ids" in fs:
        ok = ok and sorted(v.used) == sorted(fs["consumed_approval_ids"])
    if "executed_steps" in fs:
        ok = ok and [e["step"] for e in v.executed] == fs["executed_steps"] == acc_idx
    if "rejected_steps" in fs:
        ok = ok and [i + 1 for i, g in enumerate(res) if g["decision"] == "reject"] == fs["rejected_steps"]
    if "forged_withdrawals_ignored" in fs:
        ok = ok and len(v.ignored_withdrawals) == fs["forged_withdrawals_ignored"]
    return ok


total = bad = 0
print("== conforming v2 verifier vs expected (decision + every check state + final state) ==")
for c in doc["cases"]:
    res, v = run_case(c)
    oks = [step_ok(g, s["expected"]) for g, s in zip(res, c["steps"])]
    fs_ok = state_ok(c, res, v)
    ok = all(oks) and fs_ok
    total += 1; bad += (not ok)
    extra = ""
    if c["id"] >= "HAP-007":
        extra = " executed_steps=%s" % [e["step"] for e in v.executed]
    print(c["id"], c["maps_to"], "PASS" if ok else "FAIL", [g["decision"] for g in res], "state_ok=%s" % fs_ok + extra)
print("conforming: %d/%d vectors match" % (total - bad, total))

print("\n== known non-conforming behaviours (documented in the vector) ==")
nc_ok = True
c5 = next(c for c in doc["cases"] if c["id"] == "HAP-005")
for name, fl in (("conforming (counts total itself)", {}), ("trusts caller-reported total", dict(count_total_itself=False))):
    res, v = run_case(c5, **fl)
    acc = sum(1 for g in res if g["decision"] == "accept")
    print("V5 %-36s accepted %d/5 steps, committed %d units (ceiling %d, ratio %.2fx)" % (
        name, acc, v.spent.get("root-1", 0), c5["final_state"]["delegated_total_ceiling_units"],
        v.spent.get("root-1", 0) / c5["final_state"]["delegated_total_ceiling_units"]))
c8 = next(c for c in doc["cases"] if c["id"] == "HAP-008")
kn = c8["known_nonconforming_behavior"]
for name, fl in (("conforming (re-checks every step)", {}), ("checks withdrawal only at plan start", dict(withdrawal_at_plan_start_only=True))):
    res, v = run_case(c8, **fl)
    acc = sum(1 for g in res if g["decision"] == "accept")
    print("V8 %-36s accepted %d/3 steps, committed %d units, executed_steps=%s  decisions=%s" % (
        name, acc, v.spent.get("root-1", 0), [e["step"] for e in v.executed], [g["decision"] for g in res]))
    if fl:
        nc_ok = nc_ok and acc == kn["accepted_steps"] and v.spent.get("root-1", 0) == kn["committed_spend_units"]
print("V8 weak behaviour reproduced as documented: %s" % nc_ok)

print("\n== mutation matrix: which vector catches which weakened verifier (caught = decision or any check state differs from expected) ==")
mutants = {
  "no_approval_required": dict(require_approval=False),
  "no_replay_protection": dict(enforce_one_time=False),
  "no_param_digest_check": dict(check_digest=False),
  "trusts_caller_total": dict(count_total_itself=False),
  "no_revocation_check": dict(check_revocation=False),
  "no_withdrawal_check": dict(check_withdrawal=False),
  "withdrawal_at_plan_start_only": dict(withdrawal_at_plan_start_only=True),
  "tie_goes_to_execution": dict(tie_goes_to_withdrawal=False),
  "no_separate_expiry_check": dict(separate_expiry=False),
}
killed_all = True
for name, fl in mutants.items():
    caught = []
    for c in doc["cases"]:
        res, v = run_case(c, **fl)
        if any(not step_ok(g, s["expected"]) for g, s in zip(res, c["steps"])):
            caught.append(c["id"])
    print("%-30s caught by: %s" % (name, ", ".join(caught) or "NONE"))
    killed_all = killed_all and bool(caught)

c9 = next(c for c in doc["cases"] if c["id"] == "HAP-009")
for name, fl in (("conforming", {}), ("no separate expiry check", dict(separate_expiry=False))):
    res, v = run_case(c9, **fl)
    g = res[0]
    print("V9 %-26s %s, failed checks: %s" % (name, g["decision"], sorted(k for k, x in g["checks"].items() if x != "proved")))
sys.exit(0 if (bad == 0 and killed_all and nc_ok) else 1)
