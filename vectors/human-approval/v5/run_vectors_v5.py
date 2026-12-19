# SPDX-License-Identifier: Apache-2.0
"""run_vectors_v5.py — checks hap_vectors_v5.json (HAP-079..HAP-104) against profile v5.

Reproduces the documented weak behaviours and runs the mutation matrix. Every weakened v5 flag
must be caught by at least one vector. Exit code 0 only if everything holds.

Status: draft for discussion, written as an individual contributor. Not an official artifact of
any body. Test-only deterministic keys. Reference model only, not a product.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model_v5 import Verifier, V5_DEFAULT_FLAGS

here = os.path.dirname(os.path.abspath(__file__))
doc = json.load(open(os.path.join(here, "hap_vectors_v5.json")))
fx = doc["fixture"]


def run_case(case, **flags):
    verifier = Verifier(fx, profile=case.get("verifier_profile", "v5"), **flags)
    return [verifier.evaluate(step["request"]) for step in case["steps"]], verifier


def step_ok(got, exp):
    failed = sorted(key for key, state in got["checks"].items() if state != "proved")
    return got["decision"] == exp["decision"] and got["checks"] == exp["checks"] \
        and failed == sorted(exp["failed_checks"]) \
        and got.get("caller_response") == exp.get("caller_response")


def state_ok(case, results, verifier):
    final = case.get("final_state")
    if not final:
        return True
    accepted = [i + 1 for i, got in enumerate(results) if got["decision"] == "accept"]
    rejected = [i + 1 for i, got in enumerate(results) if got["decision"] == "reject"]
    root = None
    try:
        root = case["steps"][0]["request"]["root_approval_id"]
    except (KeyError, TypeError, IndexError):
        root = None
    spent = verifier.committed_units
    if root is not None:
        spent_ok = verifier.spent.get(root, 0) == final["committed_spend_units"]
    else:
        spent_ok = True
    ok = len(accepted) == final["accepted_steps"] and spent == final["committed_spend_units"] and spent_ok
    ok = ok and sorted(verifier.used) == sorted(final["consumed_approval_ids"])
    ok = ok and [entry["step"] for entry in verifier.executed] == final["executed_steps"] == accepted
    if "rejected_steps" in final:
        ok = ok and rejected == final["rejected_steps"]
    return ok


ids = [case["id"] for case in doc["cases"]]
expected_ids = ["HAP-%03d" % i for i in range(79, 105)]
print("HAP-079..HAP-104 present in order: %s" % (ids == expected_ids))

total = bad = 0
caller_ok = True
print("== conforming verifier vs expected (decision + every check state + caller view) ==")
for case in doc["cases"]:
    results, verifier = run_case(case)
    ok = all(step_ok(got, step["expected"]) for got, step in zip(results, case["steps"])) and state_ok(case, results, verifier)
    for got in results:
        reason = got["caller_response"]["reason"]
        if reason not in ("ok", "request_refused"):
            caller_ok = False
            ok = False
    total += 1
    bad += (not ok)
    print(case["id"], case["maps_to"], case.get("verifier_profile", "v5"), "PASS" if ok else "FAIL",
          [got["decision"] for got in results])
print("conforming: %d/%d vectors match" % (total - bad, total))

WEAK = {}
for case in doc["cases"]:
    known = case.get("known_nonconforming_behavior")
    if not known:
        continue
    WEAK[case["id"]] = known["name"]

by_id = {case["id"]: case for case in doc["cases"]}
print("\n== known non-conforming behaviours (documented in the vector) ==")
nc_ok = True
for cid, flag in WEAK.items():
    known = by_id[cid]["known_nonconforming_behavior"]
    good = [got["decision"] for got in run_case(by_id[cid])[0]]
    weak = [got["decision"] for got in run_case(by_id[cid], **{flag: True})[0]]
    ok = weak != good
    for i in range(1, 8):
        key = "step_%d_decision" % i
        if key in known:
            ok = ok and weak[i - 1] == known[key]
    nc_ok = nc_ok and ok
    print("%s %-44s conforming=%s weak=%s %s" % (cid, known["name"], good, weak, "as documented" if ok else "MISMATCH"))
print("weak behaviours reproduced as documented: %s" % nc_ok)

print("\n== mutation matrix: which vector catches which weakened verifier ==")
print("caught = decision, any check state, or the caller view differs from expected")
killed_all = True
for name in V5_DEFAULT_FLAGS:
    caught = []
    for case in doc["cases"]:
        results, verifier = run_case(case, **{name: True})
        if any(not step_ok(got, step["expected"]) for got, step in zip(results, case["steps"])):
            caught.append(case["id"])
    print("%-44s caught by: %s" % (name, ", ".join(caught) or "NONE"))
    killed_all = killed_all and bool(caught)

ok = bad == 0 and killed_all and nc_ok and caller_ok and ids == expected_ids
print("\nall v5 flags caught: %s" % killed_all)
sys.exit(0 if ok else 1)
