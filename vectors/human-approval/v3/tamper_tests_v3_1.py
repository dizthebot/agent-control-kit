# SPDX-License-Identifier: Apache-2.0
"""tamper_tests_v3_1.py - checks that the new v3.1 vectors really depend on the witness, duress, profile and
cut-off data and rules. Each test tampers with an in-memory copy of hap_vectors_v3_2.json (the file is not
changed) or with the verifier configuration, and states the expected outcome."""
import copy, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model_v3_1 import Verifier, test_key, sign_envelope, envelope_digest

here = os.path.dirname(os.path.abspath(__file__))
doc = json.load(open(os.path.join(here, "hap_vectors_v3_2.json")))
fx = doc["fixture"]
case = lambda d, i: next(c for c in d["cases"] if c["id"] == i)
k_device = test_key("human-approver-1")
k_recovery = test_key("owner-recovery-offline")
k_witness = test_key("owner-witness-recovery-device")
k_account = test_key("owner-account-login")


def run(c, fixture=fx, profile=None, **flags):
    v = Verifier(fixture, profile=profile or c.get("verifier_profile", "v3"), **flags)
    return [v.evaluate(s["request"]) for s in c["steps"]]


def dec(res):
    return [g["decision"] for g in res]


results = []


def report(name, ok, detail=""):
    results.append(bool(ok))
    print("%s %-92s %s" % ("PASS" if ok else "FAIL", name, detail))


def oc(d, cid, i):
    return case(d, cid)["steps"][i]["request"]["owner_control"]


def resign(env, key, **changes):
    p = dict(env["payload"]); p.update(changes)
    return sign_envelope(p, key)


# T1 HAP-020 step 1 without witness_view under profile v3.1 -> still reject (unproved, not accepted)
d = copy.deepcopy(doc); del oc(d, "HAP-020", 0)["witness_view"]
g = run(case(d, "HAP-020"))[0]
report("T1 HAP-020 step 1: witness_view stripped, profile v3.1 -> reject, witness unproved",
       g["decision"] == "reject" and g["checks"]["log_matches_witness"] == "unproved", g["decision"])

# T2 the same rewritten log under profile v3 (no witness) -> accepted: the v3 T11 limit, kept visible
g = run(case(doc, "HAP-020"), profile="v3")[0]
report("T2 HAP-020 step 1 under profile v3 -> accept (v3 limit, closed only by the witness)", g["decision"] == "accept", g["decision"])

# T3 HAP-020: witness checkpoints re-signed over the rewritten log by the device key -> ignored, reject
d = copy.deepcopy(doc); o = oc(d, "HAP-020", 0)
o["witness_view"]["checkpoints"] = [resign(c, k_device, head_hash=envelope_digest(o["approval_log"][c["payload"]["log_index"]]))
                                    for c in o["witness_view"]["checkpoints"]]
g = run(case(d, "HAP-020"))[0]
report("T3 HAP-020 step 1: checkpoints over the rewritten log signed by device key -> reject (unproved)",
       g["decision"] == "reject" and g["checks"]["log_matches_witness"] == "unproved", g["decision"])

# T4 HAP-020: the witness key itself signs checkpoints over the rewritten log -> accept (witness key compromise)
d = copy.deepcopy(doc); o = oc(d, "HAP-020", 0)
o["witness_view"]["checkpoints"] = [resign(c, k_witness, head_hash=envelope_digest(o["approval_log"][c["payload"]["log_index"]]))
                                    for c in o["witness_view"]["checkpoints"]]
report("T4 HAP-020 step 1: witness key compromised and signs the rewrite -> accept (documented limit)",
       dec(run(case(d, "HAP-020")))[0] == "accept")

# T5 HAP-022 step 1: forged checkpoint re-signed by the witness key -> accept
d = copy.deepcopy(doc); o = oc(d, "HAP-022", 0)
o["witness_view"]["checkpoints"] = [resign(o["witness_view"]["checkpoints"][0], k_witness)]
report("T5 HAP-022 step 1: checkpoint re-signed by witness key -> accept", dec(run(case(d, "HAP-022")))[0] == "accept")

# T6 HAP-023 step 1: old checkpoint re-dated to T-30 (witness key) -> accept
d = copy.deepcopy(doc); o = oc(d, "HAP-023", 0); c0 = o["witness_view"]["checkpoints"][0]
o["witness_view"]["checkpoints"] = [resign(c0, k_witness, checked_at=c0["payload"]["checked_at"] + 3970)]
report("T6 HAP-023 step 1: checkpoint fresh (re-signed) -> accept", dec(run(case(d, "HAP-023")))[0] == "accept")

# T7 HAP-024: witness pins branch B instead -> B accepted, A rejected
d = copy.deepcopy(doc)
lb = oc(d, "HAP-024", 0)["approval_log"]
for i in (0, 1):
    o = oc(d, "HAP-024", i)
    o["witness_view"]["checkpoints"] = [resign(c, k_witness, head_hash=envelope_digest(lb[c["payload"]["log_index"]]))
                                        for c in o["witness_view"]["checkpoints"]]
r = dec(run(case(d, "HAP-024")))
report("T7 HAP-024: witness pins branch B -> B accepted, A rejected", r == ["accept", "reject"], r)

# T8 HAP-025 step 1: checkpoint index moved inside the rolled-back log and re-signed over it -> accept
d = copy.deepcopy(doc); o = oc(d, "HAP-025", 0); la = o["approval_log"]
o["witness_view"]["checkpoints"] = [resign(o["witness_view"]["checkpoints"][0], k_witness, log_index=1, head_hash=envelope_digest(la[1]))]
report("T8 HAP-025 step 1: witness signs the rolled-back head -> accept (witness is the root of trust)",
       dec(run(case(d, "HAP-025")))[0] == "accept")

# T9 HAP-026: witness checkpoint older than the rolled-back clock (T-700) -> rollback not detected, accept
d = copy.deepcopy(doc)
for i in (0, 1):
    o = oc(d, "HAP-026", i); c0 = o["witness_view"]["checkpoints"][0]
    o["witness_view"]["checkpoints"] = [resign(c0, k_witness, checked_at=c0["payload"]["checked_at"] - 670)]
r = dec(run(case(d, "HAP-026")))
report("T9 HAP-026 step 1: newest checkpoint T-700, clock rolled back to T-600 -> accept (documented limit)", r[0] == "accept", r)

# T10 HAP-027 step 1: the early cut-off removed from the view and its record unresolved -> unproved reject
d = copy.deepcopy(doc); o = oc(d, "HAP-027", 0)
o["cutoff_view"]["cutoffs"] = [c for c in o["cutoff_view"]["cutoffs"] if c["payload"]["id"] != "co-027-early"]
g = run(case(d, "HAP-027"))[0]
report("T10 HAP-027 step 1: earlier cut-off withheld -> still reject (its log record is unresolved)",
       g["decision"] == "reject" and g["checks"]["approval_not_cut_off"] == "unproved", g["checks"]["approval_not_cut_off"])

# T11 HAP-028 step 2: the old restore re-bound to the new cut-off by the recovery key -> accept
d = copy.deepcopy(doc); o = oc(d, "HAP-028", 1)
co2 = next(c for c in o["cutoff_view"]["cutoffs"] if c["payload"]["id"] == "co-028-2")
o["cutoff_view"]["restores"] = o["cutoff_view"]["restores"] + [resign(o["cutoff_view"]["restores"][0], k_recovery, id="rs-028-2", cutoff_id="co-028-2", cutoff_digest=envelope_digest(co2))]
g = run(case(d, "HAP-028"))
report("T11 HAP-028 step 2: owner also restores the new cut-off (recovery key) -> passes the cut-off check",
       g[1]["checks"]["approval_not_cut_off"] == "proved", g[1]["checks"]["approval_not_cut_off"])

# T12 HAP-029 step 1: sub-agent approval re-signed by the device key -> accept (it is the device's own approval now)
d = copy.deepcopy(doc); st = case(d, "HAP-029")["steps"][0]["request"]
st["approval"] = resign(st["approval"], k_device, approver_key_id="human-key-1")
lg = st["owner_control"]["approval_log"]
g = run(case(d, "HAP-029"))[0]
report("T12 HAP-029 step 1: approval re-signed by device key but absent from the log -> cut-off position unproved, reject",
       g["decision"] == "reject" and g["checks"]["approval_not_cut_off"] == "unproved", g["checks"]["approval_not_cut_off"])

# T13 HAP-030: duress signal signed by the device key instead -> ignored, all accepted
d = copy.deepcopy(doc); o = oc(d, "HAP-030", 0)
o["duress_signals"] = [resign(o["duress_signals"][0], k_device)]
r = dec(run(case(d, "HAP-030")))
report("T13 HAP-030: duress signal signed by device key -> ignored, steps 1-2 accepted", r[:2] == ["accept", "accept"], r)

# T14 HAP-030 step 3: duress clear signed by the device key -> lock stays
d = copy.deepcopy(doc); o = oc(d, "HAP-030", 2)
o["duress_clears"] = [resign(o["duress_clears"][0], k_device)]
r = dec(run(case(d, "HAP-030")))
report("T14 HAP-030 step 3: duress clear signed by device key -> lock stays, reject", r == ["reject", "reject", "reject"], r)

# T15 HAP-032: owner floor lowered to 0 in the enrollment (re-signed by recovery key) -> lock-out reproduced
fx2 = copy.deepcopy(fx); fx2["owner_enrollment"] = resign(fx["owner_enrollment"], k_recovery, auto_tighten_floor_units=0)
r = dec(run(case(doc, "HAP-032"), fixture=fx2))
report("T15 HAP-032: owner floor set to 0 -> zero caps applied, both steps rejected", r == ["reject", "reject"], r)

# T16 HAP-034 step 1: the agent restore re-signed by the recovery key -> accept
d = copy.deepcopy(doc); o = oc(d, "HAP-034", 0)
o["cutoff_view"]["restores"] = [resign(o["cutoff_view"]["restores"][0], k_recovery, signer_key_id="owner-recovery-key-1")]
report("T16 HAP-034 step 1: restore re-signed by recovery key -> accept", dec(run(case(d, "HAP-034")))[0] == "accept")

# T17 HAP-035 step 2: the owner's rotation re-signed by the account key -> ignored, reject
d = copy.deepcopy(doc); o = oc(d, "HAP-035", 1)
o["device_rotation"] = resign(o["device_rotation"], k_account, signer_key_id="owner-account-key-1")
r = dec(run(case(d, "HAP-035")))
report("T17 HAP-035 step 2: owner rotation signed by account key -> ignored, reject", r[1] == "reject", r)

# T18 HAP-036 step 1: cut-off envelope delivered -> false instead of unproved
d = copy.deepcopy(doc)
co = oc(d, "HAP-036", 2)["cutoff_view"]["cutoffs"][0]
oc(d, "HAP-036", 0)["cutoff_view"]["cutoffs"] = [co]
g = run(case(d, "HAP-036"))[0]
report("T18 HAP-036 step 1: envelope delivered -> approval_not_cut_off false", g["checks"]["approval_not_cut_off"] == "false",
       g["checks"]["approval_not_cut_off"])

# T19 enrollment signed by the device key -> no witness/duress keys -> every v3.1 control step rejected
fx3 = copy.deepcopy(fx); fx3["owner_enrollment"] = resign(fx["owner_enrollment"], k_device)
r = dec(run(case(doc, "HAP-022"), fixture=fx3))
report("T19 enrollment not signed by the recovery key -> HAP-022 control rejected (fail closed)", r == ["reject", "reject"], r)

# T20 enrollment with the witness key equal to the device key -> refused (keys must be distinct)
fx4 = copy.deepcopy(fx); p = fx["owner_enrollment"]["payload"]
fx4["owner_enrollment"] = resign(fx["owner_enrollment"], k_recovery, witness_key=dict(fx["owner_key_record"]["payload"]["device_key"], kid="owner-witness-key-1"))
r = dec(run(case(doc, "HAP-022"), fixture=fx4))
report("T20 witness key equal to device key -> enrollment refused, HAP-022 control rejected", r == ["reject", "reject"], r)

# T21 v3 downgrade hole: HAP-014 step 2 (post-loss) with owner_control removed, profile v3 vs v3.1
d = copy.deepcopy(doc); rq = case(d, "HAP-014")["steps"][1]["request"]; del rq["owner_control"]
v3d = Verifier(fx, profile="v3").evaluate(rq)["decision"]
v31d = Verifier(fx, profile="v3.1").evaluate(rq)["decision"]
report("T21 HAP-014 step 2 with owner_control stripped: profile v3 accepts, profile v3.1 rejects",
       v3d == "accept" and v31d == "reject", "v3=%s v3.1=%s" % (v3d, v31d))

print("tamper tests: %d/%d behaved as expected" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
