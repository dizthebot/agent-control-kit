# SPDX-License-Identifier: Apache-2.0
"""tamper_tests_cosai401.py - tampers with in-memory copies of HAP-105..HAP-107 requests and checks
that the outcome changes as stated. The vector file is not modified."""
import copy, json, os, sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from hap_model_cosai401 import DispatchVerifier, VIEW  # noqa: E402

doc = json.load(open(os.path.join(here, "hap_vectors_cosai401.json")))
fx = doc["fixture"]
results = []


def case(cid):
    return copy.deepcopy(next(c for c in doc["cases"] if c["id"] == cid))


def run(c, **flags):
    v = DispatchVerifier(fx, require_dispatch_state_view=True, **flags)
    return [v.evaluate_step(s) for s in c["steps"]], v


def reqs(step):
    return [d["request"] for d in step["concurrent"]] if "concurrent" in step else [step["request"]]


def report(name, ok, detail):
    results.append(bool(ok))
    print("%s %-78s %s" % ("PASS" if ok else "FAIL", name, detail))


def summ(res):
    return [[(g["decision"], sorted(k for k, x in g["checks"].items() if x != "proved")) for g in st] for st in res]


# N1: HAP-105 step 1 suppression list emptied -> accept
c = case("HAP-105"); c["steps"][0]["request"][VIEW]["recipient_suppression"] = []
res, v = run(c)
report("N1 HAP-105 step 1: suppression entry removed -> accept", res[0][0]["decision"] == "accept", summ(res)[0])

# N2: HAP-105 step 1 suppression names another recipient -> accept
c = case("HAP-105"); c["steps"][0]["request"][VIEW]["recipient_suppression"][0]["recipient"] = "acct:demo-other"
res, v = run(c)
report("N2 HAP-105 step 1: suppression for another recipient -> accept", res[0][0]["decision"] == "accept", summ(res)[0])

# N3: HAP-105 dispatch_state_view stripped -> unproved, reject (fail closed)
c = case("HAP-105")
for s in c["steps"]:
    del s["request"][VIEW]
res, v = run(c)
g = res[0][0]
report("N3 HAP-105: dispatch_state_view stripped -> unproved, reject",
       all(st[0]["decision"] == "reject" and st[0]["checks"]["recipient_not_suppressed"] == "unproved" for st in res), summ(res))

# N4: HAP-105 stale dispatch_state_view (as_of before now) -> unproved, reject
c = case("HAP-105"); c["steps"][0]["request"][VIEW]["as_of"] = "2026-12-15T08:00:00Z"
res, v = run(c)
g = res[0][0]
report("N4 HAP-105 step 1: stale dispatch_state_view -> unproved, reject",
       g["decision"] == "reject" and g["checks"]["recipient_not_suppressed"] == "unproved"
       and g["checks"]["sender_policy_live"] == "unproved", summ(res)[0])

# N5: HAP-105 suppression recorded after dispatch time -> not yet effective, accept
c = case("HAP-105")
from hap_model_v2 import epoch  # noqa: E402
r0 = c["steps"][0]["request"]
r0[VIEW]["recipient_suppression"][0]["recorded_at"] = epoch(r0["now"]) + 5
res, v = run(c)
report("N5 HAP-105 step 1: suppression recorded_at after now -> accept", res[0][0]["decision"] == "accept", summ(res)[0])

# N6: HAP-105 suppression recorded exactly at now -> tie goes to the block, reject
c = case("HAP-105")
r0 = c["steps"][0]["request"]
r0[VIEW]["recipient_suppression"][0]["recorded_at"] = epoch(r0["now"])
res, v = run(c)
report("N6 HAP-105 step 1: suppression recorded_at == now -> reject (tie to block)",
       res[0][0]["decision"] == "reject" and res[0][0]["checks"]["recipient_not_suppressed"] == "false", summ(res)[0])

# N7: HAP-105 approval params changed after signing -> bound check false, still reject
c = case("HAP-105"); c["steps"][0]["request"]["params"]["amount_units"] = 160000
res, v = run(c)
report("N7 HAP-105 step 1: params changed -> approval_bound_to_action false",
       res[0][0]["decision"] == "reject" and res[0][0]["checks"]["approval_bound_to_action"] == "false", summ(res)[0])

# N8: HAP-106 the two deliveries cite different approvals -> both accepted, two dispatches
c = case("HAP-106")
src = case("HAP-105")["steps"][2]["request"]["approval"]
c["steps"][0]["concurrent"][1]["request"]["approval"] = src
res, v = run(c)
# ap-105 is bound to the same params, so it is a valid, distinct approval
report("N8 HAP-106: second delivery cites a different valid approval -> two accepts",
       [g["decision"] for g in res[0]] == ["accept", "accept"], summ(res)[0])

# N9: HAP-106 delivery order reversed (120 ms delivery listed first) -> arrival order decides
c = case("HAP-106")
c["steps"][0]["concurrent"].reverse()
res, v = run(c)
report("N9 HAP-106: deliveries listed in reverse -> earlier arrival accepted, later refused",
       [g["decision"] for g in res[0]] == ["reject", "accept"] and len(v.used) == 1, summ(res)[0])

# N10: HAP-106 replay after the group: a third sequential delivery is refused
c = case("HAP-106")
third = copy.deepcopy(c["steps"][0]["concurrent"][0])
third["request"]["now"] = "2026-12-15T09:00:30Z"
third["request"]["revocation_view"]["as_of"] = third["request"]["now"]
third["request"]["withdrawal_view"]["as_of"] = third["request"]["now"]
third["request"][VIEW]["as_of"] = third["request"]["now"]
c["steps"].append({"request": third["request"]})
res, v = run(c)
report("N10 HAP-106: third delivery after the concurrent group -> approval_unused false",
       res[1][0]["decision"] == "reject" and res[1][0]["checks"]["approval_unused"] == "false", summ(res)[1])

# N11: HAP-107 step 1 health flag cleared -> accept
c = case("HAP-107"); c["steps"][0]["request"][VIEW]["sender_mailbox_health"]["bounce_rate_24h"]["blocked"] = False
res, v = run(c)
report("N11 HAP-107 step 1: bounce_rate_24h blocked=false -> accept", res[0][0]["decision"] == "accept", summ(res)[0])

# N12: HAP-107 step 1 complaint_rate_7d blocked instead -> reject on sender_policy_live
c = case("HAP-107")
h = c["steps"][0]["request"][VIEW]["sender_mailbox_health"]
h["bounce_rate_24h"]["blocked"] = False
h["complaint_rate_7d"] = {"blocked": True, "recorded_at": h["bounce_rate_24h"]["recorded_at"]}
res, v = run(c)
report("N12 HAP-107 step 1: complaint_rate_7d blocked -> reject sender_policy_live false",
       res[0][0]["decision"] == "reject" and res[0][0]["checks"]["sender_policy_live"] == "false", summ(res)[0])

# N13: HAP-107 step 2 blocklist names another domain -> accept
c = case("HAP-107"); c["steps"][1]["request"][VIEW]["blocked_recipient_domains"][0]["domain"] = "acct:demo-other"
res, v = run(c)
report("N13 HAP-107 step 2: blocklist names another recipient -> accept", res[1][0]["decision"] == "accept", summ(res)[1])

# N14: HAP-107 dispatch_state_view stripped -> unproved, reject
c = case("HAP-107")
for s in c["steps"]:
    del s["request"][VIEW]
res, v = run(c)
report("N14 HAP-107: dispatch_state_view stripped -> unproved, reject",
       all(st[0]["decision"] == "reject" and st[0]["checks"]["sender_policy_live"] == "unproved" for st in res), summ(res))

# N15: HAP-107 sender_mailbox_health removed from the view -> unproved, reject
c = case("HAP-107"); del c["steps"][0]["request"][VIEW]["sender_mailbox_health"]
res, v = run(c)
report("N15 HAP-107 step 1: sender_mailbox_health missing -> unproved, reject",
       res[0][0]["decision"] == "reject" and res[0][0]["checks"]["sender_policy_live"] == "unproved", summ(res)[0])

# N16: HAP-105 refusal does not consume: after two refusals the control step is accepted (from the vector itself)
c = case("HAP-105")
res, v = run(c)
report("N16 HAP-105: control after two refusals accepted, approval consumed once",
       [st[0]["decision"] for st in res] == ["reject", "reject", "accept"] and sorted(v.used) == ["ap-105"], summ(res))

print("tamper tests: %d/%d behaved as expected" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
