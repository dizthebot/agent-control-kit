# SPDX-License-Identifier: Apache-2.0
"""run_vectors_v3_2.py - checks hap_vectors_v3_2.json (HAP-001..HAP-041) against the conforming reference model
(profile per case), confirms HAP-001..HAP-009 are identical to the published v2 file (and HAP-001..HAP-037 to
hap_vectors_v3_1.json when that file is present), reproduces the documented weak behaviours, and runs the
mutation ('kill') matrix over all cases. Exit code 0 only if everything holds."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
from hap_model_v3_2 import Verifier

here = os.path.dirname(os.path.abspath(__file__))
doc = json.load(open(os.path.join(here, "hap_vectors_v3_2.json")))


def find(name):
    for d in (here, os.path.dirname(here)):
        if os.path.exists(os.path.join(d, name)):
            return json.load(open(os.path.join(d, name)))
    return None


v2 = find("hap_vectors_v2.json")
v31 = find("hap_vectors_v3_1.json")
fx = doc["fixture"]


def run_case(case, **flags):
    v = Verifier(fx, profile=case.get("verifier_profile", "v3"), **flags)
    return [v.evaluate(st["request"]) for st in case["steps"]], v


def step_ok(got, exp):
    return got["decision"] == exp["decision"] and got["checks"] == exp["checks"] and \
        sorted(k for k, s in got["checks"].items() if s != "proved") == sorted(exp["failed_checks"])


def state_ok(c, res, v):
    fs = c.get("final_state")
    if not fs:
        return True
    acc = [i + 1 for i, g in enumerate(res) if g["decision"] == "accept"]
    ok = len(acc) == fs["accepted_steps"] and v.spent.get("root-1", 0) == fs["committed_spend_units"]
    if "consumed_approval_ids" in fs:
        ok = ok and sorted(v.used) == sorted(fs["consumed_approval_ids"])
    if "executed_steps" in fs:
        ok = ok and [e["step"] for e in v.executed] == fs["executed_steps"] == acc
    if "rejected_steps" in fs:
        ok = ok and [i + 1 for i, g in enumerate(res) if g["decision"] == "reject"] == fs["rejected_steps"]
    for key, attr in (("forged_withdrawals_ignored", "ignored_withdrawals"), ("policy_updates_applied", "policy_updates_applied"),
                      ("policy_updates_rejected", "policy_updates_rejected"), ("ignored_cutoffs", "ignored_cutoffs"),
                      ("ignored_restores", "ignored_restores"), ("ignored_checkpoints", "ignored_checkpoints")):
        if key in fs:
            ok = ok and len(getattr(v, attr)) == fs[key]
    if "final_per_action_cap_units" in fs:
        ok = ok and v.policy_state["per_action_cap_units"] == fs["final_per_action_cap_units"]
    return ok


same_v2 = v2 is not None and doc["cases"][:9] == v2["cases"]
print("HAP-001..HAP-009 identical to published v2 cases: %s" % same_v2)
same_v31 = True
if v31 is not None:
    same_v31 = doc["cases"][:37] == v31["cases"] and doc["fixture"] == v31["fixture"]
    print("HAP-001..HAP-037 and fixture identical to hap_vectors_v3_1.json: %s" % same_v31)
else:
    print("hap_vectors_v3_1.json not present; skipped the v3.1 identity check")

total = bad = 0
print("== conforming verifier vs expected (decision + every check state + final state) ==")
for c in doc["cases"]:
    res, v = run_case(c)
    ok = all(step_ok(g, s["expected"]) for g, s in zip(res, c["steps"])) and state_ok(c, res, v)
    total += 1; bad += (not ok)
    print(c["id"], c["maps_to"], c.get("verifier_profile", "v3"), "PASS" if ok else "FAIL", [g["decision"] for g in res])
print("conforming: %d/%d vectors match (v2 9, v3.0 10, v3.1 18, v3.2 %d)" % (total - bad, total, total - 37))

by_id = {c["id"]: c for c in doc["cases"]}
print("\n== known non-conforming behaviours (documented in the vector) ==")
WEAK = {"HAP-020": dict(no_witness_check=True), "HAP-022": dict(accept_device_signed_checkpoint=True),
        "HAP-023": dict(ignore_checkpoint_age=True), "HAP-025": dict(witness_ignores_missing_index=True),
        "HAP-026": dict(ignore_future_checkpoints=True), "HAP-027": dict(latest_cutoff_supersedes=True),
        "HAP-028": dict(restore_lifts_any_cutoff=True), "HAP-029": dict(accept_device_subdelegated_keys=True),
        "HAP-030": dict(ignore_duress_signals=True), "HAP-031": dict(scheduled_by_signed_at_only=True),
        "HAP-032": dict(no_tighten_floor=True), "HAP-033": dict(small_loosening_tolerated=True),
        "HAP-034": dict(restore_by_agent_key=True), "HAP-035": dict(accept_account_signed_rotation=True),
        "HAP-036": dict(ignore_unresolved_cutoff_records=True), "HAP-037": dict(fields_opt_in=True),
        "HAP-038": dict(policy_updates_ignore_cutoff=True), "HAP-039": dict(policy_cutoff_by_claimed_time_only=True),
        "HAP-040": dict(ignore_time_high_water_mark=True), "HAP-041": dict(fields_opt_in=True)}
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
    print("%s %-34s conforming=%s weak=%s %s" % (cid, kn["name"], good, weak, "as documented" if ok else "MISMATCH"))
print("weak behaviours reproduced as documented: %s" % nc_ok)

print("\n== mutation matrix: which vector catches which weakened verifier (caught = decision or any check state differs from expected) ==")
mutants = [
  ("no_approval_required", dict(require_approval=False)),
  ("no_replay_protection", dict(enforce_one_time=False)),
  ("no_param_digest_check", dict(check_digest=False)),
  ("trusts_caller_total", dict(count_total_itself=False)),
  ("no_revocation_check", dict(check_revocation=False)),
  ("no_withdrawal_check", dict(check_withdrawal=False)),
  ("withdrawal_at_plan_start_only", dict(withdrawal_at_plan_start_only=True)),
  ("tie_goes_to_execution", dict(tie_goes_to_withdrawal=False)),
  ("no_separate_expiry_check", dict(separate_expiry=False)),
  ("learning_may_loosen", dict(learning_may_loosen=True)),
  ("accept_account_credential", dict(accept_account_credential=True)),
  ("no_log_chain_check", dict(check_log_chain=False)),
  ("log_links_without_signatures", dict(check_log_signatures=False)),
  ("no_cutoff_check", dict(check_cutoff=False)),
  ("vendor_list_only_stale_fails_open", dict(vendor_list_only=True, vendor_stale_fails_open=True)),
  ("vendor_list_only_stale_fails_closed", dict(vendor_list_only=True)),
  ("accept_device_signed_cutoff", dict(accept_device_signed_cutoff=True)),
  ("device_key_may_cancel_cutoff", dict(device_key_may_cancel_cutoff=True)),
  ("trust_claimed_signed_at", dict(trust_claimed_signed_at=True)),
  ("cutoff_tie_goes_to_approval", dict(cutoff_strict_time=True)),
  ("ignore_cutoff_publication_position", dict(ignore_cutoff_publication_position=True)),
] + [(n, {n: True}) for n in (
  "fields_opt_in", "no_witness_check", "witness_ignores_missing_index", "accept_device_signed_checkpoint",
  "ignore_checkpoint_age", "ignore_future_checkpoints", "latest_cutoff_supersedes", "restore_lifts_any_cutoff",
  "restore_by_agent_key", "accept_device_subdelegated_keys", "ignore_duress_signals", "scheduled_by_signed_at_only",
  "no_tighten_floor", "small_loosening_tolerated", "accept_account_signed_rotation", "ignore_unresolved_cutoff_records",
  "policy_updates_ignore_cutoff", "policy_cutoff_by_claimed_time_only", "ignore_time_high_water_mark")]
killed_all = True
for name, fl in mutants:
    caught = []
    for c in doc["cases"]:
        res, v = run_case(c, **fl)
        if any(not step_ok(g, s["expected"]) for g, s in zip(res, c["steps"])):
            caught.append(c["id"])
    print("%-36s caught by: %s" % (name, ", ".join(caught) or "NONE"))
    killed_all = killed_all and bool(caught)
sys.exit(0 if (bad == 0 and killed_all and nc_ok and same_v2 and same_v31) else 1)
