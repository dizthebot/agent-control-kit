# SPDX-License-Identifier: Apache-2.0
"""run_vectors_v4.py - checks hap_vectors_v4.json (HAP-042..HAP-058) against the profile v4 reference model,
reproduces the documented weak behaviours, and runs the mutation matrix. Exit code 0 only if everything holds.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
from hap_model_v4 import Verifier

here = os.path.dirname(os.path.abspath(__file__))
doc = json.load(open(os.path.join(here, "hap_vectors_v4.json")))
fx = doc["fixture"]


def run_case(case, **flags):
    v = Verifier(fx, profile=case.get("verifier_profile", "v4"), **flags)
    return [v.evaluate(st["request"]) for st in case["steps"]], v


def step_ok(got, exp):
    return got["decision"] == exp["decision"] and got["checks"] == exp["checks"] and \
        sorted(k for k, s in got["checks"].items() if s != "proved") == sorted(exp["failed_checks"])


def state_ok(c, res, v):
    fs = c.get("final_state")
    if not fs:
        return True
    acc = [i + 1 for i, g in enumerate(res) if g["decision"] == "accept"]
    rej = [i + 1 for i, g in enumerate(res) if g["decision"] == "reject"]
    ok = len(acc) == fs["accepted_steps"] and v.spent.get("root-1", 0) == fs["committed_spend_units"]
    ok = ok and sorted(v.used) == sorted(fs["consumed_approval_ids"])
    ok = ok and [e["step"] for e in v.executed] == fs["executed_steps"] == acc
    if "rejected_steps" in fs:
        ok = ok and rej == fs["rejected_steps"]
    return ok


ids = [c["id"] for c in doc["cases"]]
expected_ids = ["HAP-%03d" % i for i in range(42, 59)]
print("HAP-042..HAP-058 present in order: %s" % (ids == expected_ids))

total = bad = 0
print("== conforming verifier vs expected (decision + every check state + final state) ==")
for c in doc["cases"]:
    res, v = run_case(c)
    ok = all(step_ok(g, s["expected"]) for g, s in zip(res, c["steps"])) and state_ok(c, res, v)
    total += 1
    bad += (not ok)
    print(c["id"], c["maps_to"], c.get("verifier_profile", "v4"), "PASS" if ok else "FAIL",
          [g["decision"] for g in res])
print("conforming: %d/%d vectors match" % (total - bad, total))

# One flag set per documented weak behaviour. HAP-050 needs both flags before the resubmit is accepted.
WEAK = {
    "HAP-043": dict(quorum_counts_duplicate_signer=True),
    "HAP-044": dict(quorum_ignores_binding=True),
    "HAP-045": dict(ignore_any_veto=True),
    "HAP-046": dict(ignore_approver_duress_in_quorum=True),
    "HAP-047": dict(tie_goes_to_execution=True),
    "HAP-048": dict(rejection_not_terminal=True),
    "HAP-049": dict(ignore_unresolved_rejection_records=True),
    "HAP-050": dict(allow_resubmit_same_request_id=True, carry_prior_approvals_on_resubmit=True),
    "HAP-051": dict(ignore_approval_order_chain=True),
    "HAP-052": dict(no_staff_limit_cumulative=True),
    "HAP-053": dict(ignore_acting_window=True),
    "HAP-054": dict(allow_acting_redelegation=True),
    "HAP-055": dict(allow_self_approval=True),
    "HAP-056": dict(peer_approval_overrides_rejection=True),
    "HAP-057": dict(skip_role_recheck_at_execution=True),
}

by_id = {c["id"]: c for c in doc["cases"]}
print("\n== known non-conforming behaviours (documented in the vector) ==")
nc_ok = True
for cid, fl in WEAK.items():
    kn = by_id[cid]["known_nonconforming_behavior"]
    good = [g["decision"] for g in run_case(by_id[cid])[0]]
    weak = [g["decision"] for g in run_case(by_id[cid], **fl)[0]]
    ok = True
    if "accepted_steps" in kn:
        ok = weak.count("accept") == kn["accepted_steps"]
    for i in range(1, 6):
        if "step_%d_decision" % i in kn:
            ok = ok and weak[i - 1] == kn["step_%d_decision" % i]
    ok = ok and weak != good
    nc_ok = nc_ok and ok
    print("%s %-44s conforming=%s weak=%s %s" % (cid, kn["name"], good, weak, "as documented" if ok else "MISMATCH"))
print("weak behaviours reproduced as documented: %s" % nc_ok)

print("\n== mutation matrix: which vector catches which weakened verifier ==")
print("caught = decision or any check state differs from expected")
mutants = [
    ("quorum_counts_duplicate_signer", dict(quorum_counts_duplicate_signer=True)),
    ("accept_unregistered_approver", dict(accept_unregistered_approver=True)),
    ("quorum_ignores_binding", dict(quorum_ignores_binding=True)),
    ("quorum_ignores_window_intersection", dict(quorum_ignores_window_intersection=True)),
    ("ignore_any_veto", dict(ignore_any_veto=True)),
    ("ignore_approver_duress_in_quorum", dict(ignore_approver_duress_in_quorum=True)),
    ("tie_goes_to_execution", dict(tie_goes_to_execution=True)),
    ("rejection_not_terminal", dict(rejection_not_terminal=True)),
    ("ignore_unresolved_rejection_records", dict(ignore_unresolved_rejection_records=True)),
    ("fields_opt_in", dict(fields_opt_in=True)),
    ("allow_resubmit_same_request_id", dict(allow_resubmit_same_request_id=True)),
    ("carry_prior_approvals_on_resubmit", dict(carry_prior_approvals_on_resubmit=True)),
    ("ignore_approval_order_chain", dict(ignore_approval_order_chain=True)),
    ("trusts_caller_total", dict(count_total_itself=False)),
    ("no_staff_limit_cumulative", dict(no_staff_limit_cumulative=True)),
    ("ignore_acting_window", dict(ignore_acting_window=True)),
    ("ignore_acting_limit", dict(ignore_acting_limit=True)),
    ("allow_acting_redelegation", dict(allow_acting_redelegation=True)),
    ("allow_self_approval", dict(allow_self_approval=True)),
    ("peer_approval_overrides_rejection", dict(peer_approval_overrides_rejection=True)),
    ("skip_role_recheck_at_execution", dict(skip_role_recheck_at_execution=True)),
    ("ignore_role_view_age", dict(ignore_role_view_age=True)),
]
killed_all = True
for name, fl in mutants:
    caught = []
    for c in doc["cases"]:
        res, v = run_case(c, **fl)
        if any(not step_ok(g, s["expected"]) for g, s in zip(res, c["steps"])):
            caught.append(c["id"])
    print("%-40s caught by: %s" % (name, ", ".join(caught) or "NONE"))
    killed_all = killed_all and bool(caught)

ok = bad == 0 and killed_all and nc_ok and ids == expected_ids
sys.exit(0 if ok else 1)
