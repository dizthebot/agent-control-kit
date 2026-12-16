# SPDX-License-Identifier: Apache-2.0
"""tamper_tests_v3_2.py - checks that the v3.2 vectors (HAP-038..HAP-041) really depend on the policy-vs-cut-off
rule, the time high-water mark and the required-field rule. Each test tampers with an in-memory copy of
hap_vectors_v3_2.json (the file is not changed) or with the verifier configuration, and states the expected outcome."""
import copy, importlib, json, os, sys
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model_v3_2 import Verifier, test_key, sign_envelope, epoch

here = os.path.dirname(os.path.abspath(__file__))
doc = json.load(open(os.path.join(here, "hap_vectors_v3_2.json")))
fx = doc["fixture"]
case = lambda d, i: next(c for c in d["cases"] if c["id"] == i)
k_device = test_key("human-approver-1")
k_learner = test_key("policy-learner")
T = epoch("2026-12-15T09:00:00Z")
results = []


def report(name, ok, detail=""):
    results.append(bool(ok))
    print("%s %-96s %s" % ("PASS" if ok else "FAIL", name, detail))


def run(c, profile=None, upto=None, **flags):
    v = Verifier(fx, profile=profile or c["verifier_profile"], **flags)
    return [v.evaluate(s["request"]) for s in c["steps"][:upto]], v


def dec(res):
    return [g["decision"] for g in res]


def resign(env, key, **changes):
    p = dict(env["payload"]); p.update(changes)
    return sign_envelope(p, key)


def ups(d, cid, i):
    return case(d, cid)["steps"][i]["request"]["owner_control"]["policy_updates"]


# T1 HAP-038 under profile v3.1: the thief's device-signed loosening applies (the E-17 gap v3.2 closes)
r = dec(run(case(doc, "HAP-038"), profile="v3.1")[0])
report("T1 HAP-038 under profile v3.1 -> step 2 accepted (gap closed by v3.2)", r[1] == "accept", r)

# T2 HAP-038 step 2: thief re-signs the update with proposed_at T-400 (before the loss) -> no matching log record -> reject
d = copy.deepcopy(doc); u = ups(d, "HAP-038", 1); u[0] = resign(u[0], k_device, proposed_at=T - 400)
g = run(case(d, "HAP-038"), upto=2)[0][1]
report("T2 HAP-038 step 2: update re-dated to T-400, not in the log -> reject, policy_update_authorized unproved",
       g["decision"] == "reject" and g["checks"]["policy_update_authorized"] == "unproved", g["checks"]["policy_update_authorized"])

# T3 HAP-038 step 4: the recovery-key update re-signed by the device key (still says owner-recovery) -> reject
d = copy.deepcopy(doc); u = ups(d, "HAP-038", 3); u[0] = resign(u[0], k_device)
r = dec(run(case(d, "HAP-038"))[0])
report("T3 HAP-038 step 4: 'owner-recovery' update actually signed by the device key -> step 4 rejected", r[3] == "reject", r)

# T4 HAP-038 step 4: the same loosening signed by the learner key -> reject (learning only tightens)
d = copy.deepcopy(doc); u = ups(d, "HAP-038", 3); u[0] = resign(u[0], k_learner, proposed_by="learner")
r = dec(run(case(d, "HAP-038"))[0])
report("T4 HAP-038 step 4: loosening signed by the learner key -> step 4 rejected", r[3] == "reject", r)

# T5 HAP-038 step 2 with the cut-off hidden from cutoff_view (its log record stays) -> still reject
d = copy.deepcopy(doc); case(d, "HAP-038")["steps"][1]["request"]["owner_control"]["cutoff_view"]["cutoffs"] = []
g = run(case(d, "HAP-038"), upto=2)[0][1]
report("T5 HAP-038 step 2: cut-off hidden from cutoff_view -> reject (unresolved cut-off record)", g["decision"] == "reject", g["decision"])

# T6 HAP-039 control step 4 alone with profile v3.2 -> accept (a genuine pre-loss device-signed update still applies)
c = copy.deepcopy(case(doc, "HAP-039")); c["steps"] = [c["steps"][0], c["steps"][3]]
r = dec(run(c)[0])
report("T6 HAP-039 control (steps 1 and 4 only) -> both accepted", r == ["accept", "accept"], r)

# T7 HAP-040 step 2 on a verifier with no memory (first request ever) -> accept: documented first-look limit
c = copy.deepcopy(case(doc, "HAP-040")); c["steps"] = c["steps"][1:]
r = dec(run(c)[0])
report("T7 HAP-040 step 2 alone on a fresh verifier (no high-water mark) -> accept (documented limit)", r == ["accept"], r)

# T8 HAP-040 step 2 on a restarted verifier given the persisted mark T -> reject
r = dec(run(c, high_water_mark=T)[0])
report("T8 HAP-040 step 2 on a restarted verifier with persisted mark T -> reject", r == ["reject"], r)

# T9 HAP-040 step 1 with a persisted mark T+50 (within max_clock_skew_s 60) -> accept
c1 = copy.deepcopy(case(doc, "HAP-040")); c1["steps"] = c1["steps"][:1]
r = dec(run(c1, high_water_mark=T + 50)[0])
report("T9 HAP-040 step 1 with mark T+50 (inside the 60 s skew) -> accept", r == ["accept"], r)

# T10 HAP-040 step 1 with a persisted mark T+61 (beyond the skew) -> reject
r = dec(run(c1, high_water_mark=T + 61)[0])
report("T10 HAP-040 step 1 with mark T+61 (beyond the 60 s skew) -> reject", r == ["reject"], r)

# T11 HAP-041 under profile v3 (no required fields) -> both stripped requests accepted (same hole as v2)
r = dec(run(case(doc, "HAP-041"), profile="v3")[0])
report("T11 HAP-041 under profile v3 -> both accepted (the v2-style hole; profiles v3.1+ close it)", r == ["accept", "accept"], r)

# T12 HAP-041 under profile v3.1 -> both rejected as well
r = dec(run(case(doc, "HAP-041"), profile="v3.1")[0])
report("T12 HAP-041 under profile v3.1 -> both rejected", r == ["reject", "reject"], r)

# T13 published v2 verifier on the HAP-041 requests (only if hap_model_v2.py is next to this folder or in its parent)
m2 = None
for dd in (here, os.path.dirname(here)):
    if os.path.exists(os.path.join(dd, "hap_model_v2.py")):
        sys.path.insert(0, dd); m2 = importlib.import_module("hap_model_v2"); break
if m2 is not None:
    r = [m2.Verifier(fx).evaluate(s["request"])["decision"] for s in case(doc, "HAP-041")["steps"]]
    report("T13 published v2 verifier on the HAP-041 requests -> both accepted (advisory reproduced)", r == ["accept", "accept"], r)
else:
    print("SKIP T13 hap_model_v2.py not found next to or above this folder")

print("tamper tests: %d/%d behaved as expected" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
