# SPDX-License-Identifier: Apache-2.0
"""tamper_tests_v3.py - checks that the new v3 vectors really depend on the v3 data and rules.
Each test tampers with an in-memory copy of hap_vectors_v3_2.json (the file itself is not changed)
or with a verifier rule, and expects the conforming outcome to change or to fail closed."""
import copy, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model_v3 import Verifier, test_key, sign_envelope, envelope_digest

here = os.path.dirname(os.path.abspath(__file__))
doc = json.load(open(os.path.join(here, "hap_vectors_v3_2.json")))
fx = doc["fixture"]
case = lambda d, i: next(c for c in d["cases"] if c["id"] == i)
k_recovery = test_key("owner-recovery-offline")
k_device = test_key("human-approver-1")
k_other = test_key("policy-learner")


def run(c, **flags):
    v = Verifier(fx, **flags)
    return [v.evaluate(s["request"])["decision"] for s in c["steps"]], v


results = []


def report(name, ok, detail=""):
    results.append(bool(ok))
    print("%s %-78s %s" % ("PASS" if ok else "FAIL", name, detail))


def oc(d, cid, step):
    return case(d, cid)["steps"][step]["request"]["owner_control"]


T_M380 = case(doc, "HAP-016")["steps"][0]["request"]["owner_control"]["approval_log"][0]["payload"]["recorded_at"] + 20
base = {cid: run(case(doc, cid))[0] for cid in [c["id"] for c in doc["cases"][9:]]}

# T1: HAP-010 step 1: re-sign the loosening update with the owner device key -> it is authorized
d = copy.deepcopy(doc)
u = oc(d, "HAP-010", 0)["policy_updates"][0]
oc(d, "HAP-010", 0)["policy_updates"][0] = sign_envelope(u["payload"], k_device)
after = run(case(d, "HAP-010"))[0]
report("T1 HAP-010 step 1: loosening re-signed by owner device key -> step 1 accepted",
       base["HAP-010"][0] == "reject" and after[0] == "accept", "after=%s" % after)

# T2: HAP-010 step 4: owner-signed loosening re-signed by the learner -> rejected
d = copy.deepcopy(doc)
u = oc(d, "HAP-010", 3)["policy_updates"][0]
oc(d, "HAP-010", 3)["policy_updates"][0] = sign_envelope(u["payload"], k_other)
after = run(case(d, "HAP-010"))[0]
report("T2 HAP-010 step 4: owner loosening re-signed by learner -> step 4 rejected",
       base["HAP-010"][3] == "accept" and after[3] == "reject", "after=%s" % after)

# T3: HAP-011 step 3: device-signed approval replaced by the account-signed one -> rejected
d = copy.deepcopy(doc)
case(d, "HAP-011")["steps"][2]["request"]["approval"] = copy.deepcopy(case(d, "HAP-011")["steps"][1]["request"]["approval"])
after = run(case(d, "HAP-011"))[0]
report("T3 HAP-011 step 3: approval swapped for account-signed one -> step 3 rejected",
       base["HAP-011"][2] == "accept" and after[2] == "reject", "after=%s" % after)

# T4: HAP-012 step 2: deleted record put back -> accepted
d = copy.deepcopy(doc)
oc(d, "HAP-012", 1)["approval_log"] = copy.deepcopy(oc(d, "HAP-012", 0)["approval_log"])
after = run(case(d, "HAP-012"))[0]
report("T4 HAP-012 step 2: deleted record restored -> step 2 accepted",
       base["HAP-012"][1] == "reject" and after[1] == "accept", "after=%s" % after)

# T5: HAP-013 step 2: inserted record removed -> accepted
d = copy.deepcopy(doc)
oc(d, "HAP-013", 1)["approval_log"] = copy.deepcopy(oc(d, "HAP-013", 0)["approval_log"])
after = run(case(d, "HAP-013"))[0]
report("T5 HAP-013 step 2: inserted record removed -> step 2 accepted",
       base["HAP-013"][1] == "reject" and after[1] == "accept", "after=%s" % after)

# T6: HAP-014 step 1: cut-off re-signed by another key -> cut-off ignored, steps 2 and 3 accepted
d = copy.deepcopy(doc)
for st in case(d, "HAP-014")["steps"]:
    cv = st["request"]["owner_control"]["cutoff_view"]
    cv["cutoffs"] = [sign_envelope(c["payload"], k_other) for c in cv["cutoffs"]]
after = run(case(d, "HAP-014"))[0]
report("T6 HAP-014: cut-off re-signed by a non-recovery key -> ignored, all accepted",
       base["HAP-014"] == ["accept", "reject", "reject"] and after == ["accept", "accept", "accept"], "after=%s" % after)

# T7: HAP-014 step 2: cut-off removed from the view -> accepted (shows the vector depends on the cut-off)
d = copy.deepcopy(doc)
oc(d, "HAP-014", 1)["cutoff_view"]["cutoffs"] = []
after = run(case(d, "HAP-014"))[0]
report("T7 HAP-014 step 2: cut-off removed from view after step 1 recorded it -> still rejected",
       after[1] == "reject", "after=%s" % after)

# T8: HAP-014: lost_at moved to after every approval (re-signed by recovery key, log cut-off record updated)
d = copy.deepcopy(doc)
for st in case(d, "HAP-014")["steps"]:
    o = st["request"]["owner_control"]
    c0 = o["cutoff_view"]["cutoffs"][0]
    old = envelope_digest(c0)
    p = dict(c0["payload"]); p["lost_at"] = p["lost_at"] - 1000
    c1 = sign_envelope(p, k_recovery)
    o["cutoff_view"]["cutoffs"] = [c1]
    log = o["approval_log"]
    for i, e in enumerate(log):
        if e["payload"]["kind"] == "cutoff" and e["payload"]["subject_digest"] == old:
            q = dict(e["payload"]); q["subject_digest"] = envelope_digest(c1)
            log[i] = sign_envelope(q, k_device)
            # re-link following entries
            for j in range(i + 1, len(log)):
                r = dict(log[j]["payload"]); r["prev_hash"] = envelope_digest(log[j - 1])
                log[j] = sign_envelope(r, k_device)
after = run(case(d, "HAP-014"))[0]
report("T8 HAP-014: lost_at moved before all approvals -> step 1 rejected too",
       after[0] == "reject", "after=%s" % after)

# T9: HAP-015 step 1: device-signed cut-off re-signed by the recovery key -> counts, rejected
d = copy.deepcopy(doc)
cv = oc(d, "HAP-015", 0)["cutoff_view"]
c0 = cv["cutoffs"][0]
p = dict(c0["payload"]); p["signer_key_id"] = "owner-recovery-key-1"
cv["cutoffs"] = [sign_envelope(p, k_recovery)]
after = run(case(d, "HAP-015"))[0]
report("T9 HAP-015 step 1: device-signed cut-off re-signed by recovery key -> step 1 rejected",
       base["HAP-015"][0] == "accept" and after[0] == "reject", "after=%s" % after)

# T10: HAP-015 step 2: device-signed restore re-signed by the recovery key -> cut-off lifted, accepted
d = copy.deepcopy(doc)
for i in (1, 2):
    cv = oc(d, "HAP-015", i)["cutoff_view"]
    out = []
    for r in cv["restores"]:
        p = dict(r["payload"]); p["signer_key_id"] = "owner-recovery-key-1"
        out.append(sign_envelope(p, k_recovery))
    cv["restores"] = out
after = run(case(d, "HAP-015"))[0]
report("T10 HAP-015 steps 2-3: restore re-signed by recovery key -> steps 2-3 accepted",
       base["HAP-015"] == ["accept", "reject", "reject"] and after == ["accept", "accept", "accept"], "after=%s" % after)

# T11: HAP-016 step 2: the post-loss record (recorded_at T-100) re-stamped to T-380, before lost_at, and the log
#      re-linked and re-signed with the device key; the backdated approval is then judged only by its claimed time
d = copy.deepcopy(doc)
for stp in case(d, "HAP-016")["steps"]:
    log = stp["request"]["owner_control"]["approval_log"]
    q = dict(log[1]["payload"]); q["recorded_at"] = T_M380
    log[1] = sign_envelope(q, k_device)
    for k in range(2, len(log)):
        r = dict(log[k]["payload"]); r["prev_hash"] = envelope_digest(log[k - 1])
        log[k] = sign_envelope(r, k_device)
after = run(case(d, "HAP-016"))[0]
report("T11 HAP-016: log rewritten from the start, before any checkpoint -> step 2 accepted (limit)",
       base["HAP-016"] == ["accept", "reject"] and after[1] == "accept", "after=%s" % after)

# T11b: same rewrite, but only from step 2 on, after step 1 accepted the original log -> checkpoint catches it
d = copy.deepcopy(doc)
stp = case(d, "HAP-016")["steps"][1]
log = stp["request"]["owner_control"]["approval_log"]
q = dict(log[1]["payload"]); q["recorded_at"] = T_M380
log[1] = sign_envelope(q, k_device)
for k in range(2, len(log)):
    r = dict(log[k]["payload"]); r["prev_hash"] = envelope_digest(log[k - 1])
    log[k] = sign_envelope(r, k_device)
v = Verifier(fx)
g = [v.evaluate(x["request"]) for x in case(d, "HAP-016")["steps"]]
report("T11b HAP-016: same rewrite after step 1 checkpoint -> step 2 rejected, log intact false",
       g[1]["decision"] == "reject" and g[1]["checks"]["approval_log_intact"] == "false",
       "after=%s log=%s" % ([x["decision"] for x in g], g[1]["checks"]["approval_log_intact"]))

# T12: HAP-017 step 3: restore re-pointed to another cut-off digest -> ignored, still rejected
d = copy.deepcopy(doc)
cv = oc(d, "HAP-017", 2)["cutoff_view"]
r0 = cv["restores"][0]
p = dict(r0["payload"]); p["cutoff_digest"] = "0" * 64
cv["restores"] = [sign_envelope(p, k_recovery)]
after = run(case(d, "HAP-017"))[0]
report("T12 HAP-017 step 3: restore bound to another digest -> step 3 rejected",
       base["HAP-017"][2] == "accept" and after[2] == "reject", "after=%s" % after)

# T13: HAP-018 step 1: rebuilt log re-signed by the device key, nothing accepted before -> accepted (documented limit)
d = copy.deepcopy(doc)
oc(d, "HAP-018", 0)["approval_log"] = copy.deepcopy(oc(d, "HAP-018", 2)["approval_log"])
after = run(case(d, "HAP-018"))[0]
report("T13 HAP-018 step 1: rebuilt log re-signed by device key, no checkpoint yet -> accepted (limit)",
       base["HAP-018"][0] == "reject" and after[0] == "accept", "after=%s" % after)

# T14: HAP-019 step 2: rule that ignores position relative to the cut-off record -> accepted
after = run(case(doc, "HAP-019"), ignore_cutoff_publication_position=True)[0]
report("T14 HAP-019: position after the cut-off record ignored -> step 2 accepted",
       base["HAP-019"] == ["accept", "reject"] and after == ["accept", "accept"], "after=%s" % after)

# T15: key record signed by another key -> recovery key not established, v3 cut-off check unproved, reject
d = copy.deepcopy(doc)
fx2 = copy.deepcopy(fx)
kr = fx2["owner_key_record"]
fx2["owner_key_record"] = sign_envelope(kr["payload"], k_other)
v = Verifier(fx2)
g = v.evaluate(case(d, "HAP-014")["steps"][0]["request"])
report("T15 HAP-014 step 1: key record not signed by pinned recovery key -> reject, cut-off unproved",
       g["decision"] == "reject" and g["checks"]["approval_not_cut_off"] == "unproved",
       "%s approval_not_cut_off=%s" % (g["decision"], g["checks"]["approval_not_cut_off"]))

print("tamper tests: %d/%d behaved as expected" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
