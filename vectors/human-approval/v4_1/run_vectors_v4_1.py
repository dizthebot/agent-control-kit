# SPDX-License-Identifier: Apache-2.0
"""run_vectors_v4_1.py — checks hap_vectors_v4_1.json (HAP-059..HAP-078) against profile v4.1.

Reproduces the documented weak behaviours and runs the mutation matrix. Every weakened v4.1 flag
must be caught by at least one vector. Exit code 0 only if everything holds.

Status: draft for discussion, written as an individual contributor. Not an official artifact of
any body. Test-only deterministic keys. Reference model only, not a product.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model_v4_1 import Verifier, V41_DEFAULT_FLAGS

here = os.path.dirname(os.path.abspath(__file__))
doc = json.load(open(os.path.join(here, "hap_vectors_v4_1.json")))
fx = doc["fixture"]


def run_case(case, **flags):
    v = Verifier(fx, profile=case.get("verifier_profile", "v4.1"), **flags)
    return [v.evaluate(st["request"]) for st in case["steps"]], v


def step_ok(got, exp):
    failed = sorted(k for k, state in got["checks"].items() if state != "proved")
    return got["decision"] == exp["decision"] and got["checks"] == exp["checks"] \
        and failed == sorted(exp["failed_checks"]) \
        and got.get("silent_alert") == exp.get("silent_alert") \
        and got.get("caller_response") == exp.get("caller_response") \
        and got.get("session_frozen") == exp.get("session_frozen")


def state_ok(case, res, v):
    fs = case.get("final_state")
    if not fs:
        return True
    acc = [i + 1 for i, got in enumerate(res) if got["decision"] == "accept"]
    rej = [i + 1 for i, got in enumerate(res) if got["decision"] == "reject"]
    ok = len(acc) == fs["accepted_steps"] and v.spent.get("root-1", 0) == fs["committed_spend_units"]
    ok = ok and sorted(v.used) == sorted(fs["consumed_approval_ids"])
    ok = ok and [e["step"] for e in v.executed] == fs["executed_steps"] == acc
    if "rejected_steps" in fs:
        ok = ok and rej == fs["rejected_steps"]
    return ok


ids = [c["id"] for c in doc["cases"]]
expected_ids = ["HAP-%03d" % i for i in range(59, 79)]
print("HAP-059..HAP-078 present in order: %s" % (ids == expected_ids))

total = bad = 0
caller_ok = True
print("== conforming verifier vs expected (decision + every check state + caller view) ==")
for c in doc["cases"]:
    res, v = run_case(c)
    ok = all(step_ok(g, s["expected"]) for g, s in zip(res, c["steps"])) and state_ok(c, res, v)
    for got in res:
        reason = got["caller_response"]["reason"]
        if reason not in ("ok", "request_refused") or "duress" in reason:
            caller_ok = False
            ok = False
    total += 1
    bad += (not ok)
    print(c["id"], c["maps_to"], c.get("verifier_profile", "v4.1"), "PASS" if ok else "FAIL",
          [g["decision"] for g in res])
print("conforming: %d/%d vectors match" % (total - bad, total))

# The documented flag is the one named on the case. A second flag that the same case also
# catches is still reported by the mutation matrix below.
WEAK = {}
for c in doc["cases"]:
    kn = c.get("known_nonconforming_behavior")
    if not kn:
        continue
    WEAK[c["id"]] = kn["name"]

by_id = {c["id"]: c for c in doc["cases"]}
print("\n== known non-conforming behaviours (documented in the vector) ==")
nc_ok = True
for cid, flag in WEAK.items():
    kn = by_id[cid]["known_nonconforming_behavior"]
    good = [g["decision"] for g in run_case(by_id[cid])[0]]
    weak = [g["decision"] for g in run_case(by_id[cid], **{flag: True})[0]]
    ok = weak != good
    for i in range(1, 8):
        key = "step_%d_decision" % i
        if key in kn:
            ok = ok and weak[i - 1] == kn[key]
    nc_ok = nc_ok and ok
    print("%s %-44s conforming=%s weak=%s %s" % (cid, kn["name"], good, weak, "as documented" if ok else "MISMATCH"))
print("weak behaviours reproduced as documented: %s" % nc_ok)

print("\n== mutation matrix: which vector catches which weakened verifier ==")
print("caught = decision, any check state, the caller view, or session_frozen differs from expected")
killed_all = True
for name in V41_DEFAULT_FLAGS:
    caught = []
    for c in doc["cases"]:
        res, v = run_case(c, **{name: True})
        if any(not step_ok(g, s["expected"]) for g, s in zip(res, c["steps"])):
            caught.append(c["id"])
    print("%-44s caught by: %s" % (name, ", ".join(caught) or "NONE"))
    killed_all = killed_all and bool(caught)

ok = bad == 0 and killed_all and nc_ok and caller_ok and ids == expected_ids
print("\nall v4.1 flags caught: %s" % killed_all)
sys.exit(0 if ok else 1)
