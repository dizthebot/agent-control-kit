# SPDX-License-Identifier: Apache-2.0
"""run_vectors.py - checks hap_vectors_v1.json against the conforming reference model, then runs
a mutation ('kill') matrix: each deliberately weakened verifier must be caught by at least one vector."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model import Verifier

here = os.path.dirname(os.path.abspath(__file__))
doc = json.load(open(os.path.join(here, "hap_vectors_v1.json")))
fx = doc["fixture"]


def run_case(case, **flags):
    v = Verifier(fx, **flags)
    res = []
    for st in case["steps"]:
        res.append(v.evaluate(st["request"]))
    return res, v


def step_ok(got, exp):
    return got["decision"] == exp["decision"] and got["checks"] == exp["checks"] and \
        sorted(k for k, s in got["checks"].items() if s != "proved") == sorted(exp["failed_checks"])

total = bad = 0
print("== conforming verifier vs expected (decision + every check state) ==")
for c in doc["cases"]:
    res, v = run_case(c)
    oks = [step_ok(g, s["expected"]) for g, s in zip(res, c["steps"])]
    fs = c.get("final_state")
    fs_ok = True
    if fs:
        acc = sum(1 for g in res if g["decision"] == "accept")
        fs_ok = acc == fs["accepted_steps"] and v.spent.get("root-1", 0) == fs["committed_spend_units"]
        if "consumed_approval_ids" in fs:
            fs_ok = fs_ok and sorted(v.used) == sorted(fs["consumed_approval_ids"])
    ok = all(oks) and fs_ok
    total += 1; bad += (not ok)
    print(c["id"], c["maps_to"], "PASS" if ok else "FAIL", [g["decision"] for g in res], "state_ok=%s" % fs_ok)
print("conforming: %d/%d vectors match" % (total - bad, total))

print("\n== mutation matrix: which vector catches which weakened verifier (cell = verdict differs from expected) ==")
mutants = {
  "no_approval_required": dict(require_approval=False),
  "no_replay_protection": dict(enforce_one_time=False),
  "no_param_digest_check": dict(check_digest=False),
  "trusts_caller_total": dict(count_total_itself=False),
  "no_revocation_check": dict(check_revocation=False),
}
killed_all = True
for name, fl in mutants.items():
    caught = []
    for c in doc["cases"]:
        res, v = run_case(c, **fl)
        if any(g["decision"] != s["expected"]["decision"] for g, s in zip(res, c["steps"])):
            caught.append(c["id"])
    print("%-24s caught by: %s" % (name, ", ".join(caught) or "NONE"))
    killed_all = killed_all and bool(caught)

c5 = next(c for c in doc["cases"] if c["id"] == "HAP-005")
for name, fl in (("conforming (counts total itself)", {}), ("trusts caller-reported total", dict(count_total_itself=False))):
    res, v = run_case(c5, **fl)
    acc = sum(1 for g in res if g["decision"] == "accept")
    print("V5 %-34s accepted %d/5 steps, committed %d units (ceiling %d, ratio %.2fx)" % (
        name, acc, v.spent.get("root-1", 0), c5["final_state"]["delegated_total_ceiling_units"],
        v.spent.get("root-1", 0) / c5["final_state"]["delegated_total_ceiling_units"]))
sys.exit(0 if (bad == 0 and killed_all) else 1)
