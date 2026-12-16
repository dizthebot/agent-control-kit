# SPDX-License-Identifier: Apache-2.0
"""tamper_tests_v2.py - checks that the new vectors actually depend on the withdrawal data and rules.
Each test tampers with an in-memory copy of hap_vectors_v2.json (the file itself is not changed)
or with a verifier rule, and expects the conforming outcome to change."""
import copy, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model_v2 import Verifier, test_key, sign_envelope

here = os.path.dirname(os.path.abspath(__file__))
doc = json.load(open(os.path.join(here, "hap_vectors_v2.json")))
fx = doc["fixture"]
case = lambda d, i: next(c for c in d["cases"] if c["id"] == i)


def run(c, **flags):
    v = Verifier(fx, **flags)
    return [v.evaluate(s["request"])["decision"] for s in c["steps"]], v


results = []


def report(name, before, after, changed_expected=True):
    changed = before != after
    ok = changed == changed_expected
    results.append(ok)
    print("%s %-62s before=%s after=%s" % ("PASS" if ok else "FAIL", name, before, after))


base7, _ = run(case(doc, "HAP-007"))
base8, _ = run(case(doc, "HAP-008"))
base9, _ = run(case(doc, "HAP-009"))

# T1: remove the withdrawal from HAP-007 step 1 -> the withdrawn approval is accepted
d = copy.deepcopy(doc)
case(d, "HAP-007")["steps"][0]["request"]["withdrawal_view"]["withdrawals"] = []
report("T1 HAP-007 step 1: withdrawal removed -> flips to accept", base7, run(case(d, "HAP-007"))[0])

# T2: HAP-007 step 2: re-sign the forged withdrawal with the real approver key -> becomes a real withdrawal, reject
d = copy.deepcopy(doc)
w = case(d, "HAP-007")["steps"][1]["request"]["withdrawal_view"]["withdrawals"][0]
case(d, "HAP-007")["steps"][1]["request"]["withdrawal_view"]["withdrawals"][0] = sign_envelope(w["payload"], test_key("human-approver-1"))
report("T2 HAP-007 step 2: forged withdrawal signed by approver -> flips to reject", base7, run(case(d, "HAP-007"))[0])

# T3: HAP-007 step 1: withdrawal names a different approval id -> does not apply, accept
d = copy.deepcopy(doc)
w = case(d, "HAP-007")["steps"][0]["request"]["withdrawal_view"]["withdrawals"][0]
p = dict(w["payload"]); p["approval_id"] = "ap-999"
case(d, "HAP-007")["steps"][0]["request"]["withdrawal_view"]["withdrawals"][0] = sign_envelope(p, test_key("human-approver-1"))
report("T3 HAP-007 step 1: withdrawal re-pointed to ap-999 -> flips to accept", base7, run(case(d, "HAP-007"))[0])

# T4: HAP-008 tie rule changed so execution wins the tie
report("T4 HAP-008 tie rule changed (execution wins tie)", base8, run(case(doc, "HAP-008"), tie_goes_to_withdrawal=False)[0])

# T5: HAP-008 withdrawals removed from steps 2 and 3 -> all accepted
d = copy.deepcopy(doc)
for s in case(d, "HAP-008")["steps"][1:]:
    s["request"]["withdrawal_view"]["withdrawals"] = []
report("T5 HAP-008 steps 2-3: withdrawals removed -> all accepted", base8, run(case(d, "HAP-008"))[0])

# T6: HAP-008 stale withdrawal view (as_of before now) -> fail closed (still reject, but unproved not false)
d = copy.deepcopy(doc)
for s in case(d, "HAP-008")["steps"][1:]:
    s["request"]["withdrawal_view"]["as_of"] = "2026-12-15T09:00:00Z"
c8 = case(d, "HAP-008")
v = Verifier(fx)
got = [v.evaluate(s["request"]) for s in c8["steps"]]
st = [g["checks"]["approval_not_withdrawn"] for g in got]
ok = [g["decision"] for g in got] == ["accept", "reject", "reject"] and st == ["proved", "unproved", "unproved"]
results.append(ok)
print("%s %-62s decisions=%s approval_not_withdrawn=%s" % ("PASS" if ok else "FAIL",
      "T6 HAP-008 steps 2-3: stale withdrawal view -> unproved, reject", [g["decision"] for g in got], st))

# T7: HAP-009 approval window extended past now -> accept
d = copy.deepcopy(doc)
a = case(d, "HAP-009")["steps"][0]["request"]["approval"]
p = dict(a["payload"]); p["expires_at"] = p["expires_at"] + 3600
case(d, "HAP-009")["steps"][0]["request"]["approval"] = sign_envelope(p, test_key("human-approver-1"))
report("T7 HAP-009: window extended past now (re-signed) -> flips to accept", base9, run(case(d, "HAP-009"))[0])

# T8: HAP-009 expiry edited without re-signing -> signature fails, still reject but on approval_authentic
d = copy.deepcopy(doc)
case(d, "HAP-009")["steps"][0]["request"]["approval"]["payload"]["expires_at"] += 3600
v = Verifier(fx)
g = v.evaluate(case(d, "HAP-009")["steps"][0]["request"])
ok = g["decision"] == "reject" and g["checks"]["approval_authentic"] == "false"
results.append(ok)
print("%s %-62s %s failed=%s" % ("PASS" if ok else "FAIL", "T8 HAP-009: expiry edited without re-signing -> reject",
      g["decision"], sorted(k for k, x in g["checks"].items() if x != "proved")))

print("tamper tests: %d/%d behaved as expected" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
