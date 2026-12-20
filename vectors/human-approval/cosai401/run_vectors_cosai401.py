# SPDX-License-Identifier: Apache-2.0
"""run_vectors_cosai401.py - checks hap_vectors_cosai401.json (HAP-105..HAP-107, from CoSAI WS4 #401)
against the conforming dispatch-profile reference model, reproduces the documented fail-open
behaviours, runs the published v2 vectors through the new verifier unchanged, and runs the mutation
matrix. Exit 0 only if everything holds."""
import json, os, sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
sys.path.insert(0, os.path.dirname(here))
from hap_model_cosai401 import DispatchVerifier  # noqa: E402
from hap_model_v2 import Verifier as V2Verifier  # noqa: E402

doc = json.load(open(os.path.join(here, "hap_vectors_cosai401.json")))
v2doc = json.load(open(os.path.join(os.path.dirname(here), "hap_vectors_v2.json")))
fx = doc["fixture"]


def deliveries(step):
    return step["concurrent"] if "concurrent" in step else [step]


def run_case(case, cls=DispatchVerifier, fixture=None, **flags):
    if cls is DispatchVerifier and fixture is None:
        flags = dict(flags, require_dispatch_state_view=True)   # HAP-105..107 run under profile cosai401-dispatch
    v = cls(fixture or fx, **flags)
    out = []   # list of steps, each a list of delivery results
    for st in case["steps"]:
        if cls is DispatchVerifier:
            out.append(v.evaluate_step(st))
        else:
            out.append([v.evaluate(st["request"])])
    return out, v


def res_ok(got, exp):
    return got["decision"] == exp["decision"] and got["checks"] == exp["checks"] and \
        sorted(k for k, s in got["checks"].items() if s != "proved") == sorted(exp["failed_checks"])


def step_ok(got_list, step):
    if "concurrent" in step:
        exp = step["expected"]["deliveries"]
        return len(got_list) == len(exp) and all(res_ok(g, e) for g, e in zip(got_list, exp)) and \
            sum(g["decision"] == "accept" for g in got_list) == step["expected"]["dispatches"]
    return res_ok(got_list[0], step["expected"])


def decisions(res):
    return [[g["decision"] for g in step] if len(step) > 1 or True else None for step in res]


def flat(res):
    return [g for step in res for g in step]


def state_ok(c, res, v):
    fs = c["final_state"]
    acc = [g for g in flat(res) if g["decision"] == "accept"]
    ok = len(acc) == fs.get("accepted_steps", fs.get("accepted_deliveries"))
    ok = ok and v.spent.get("root-1", 0) == fs["committed_spend_units"]
    ok = ok and sorted(v.used) == sorted(fs["consumed_approval_ids"])
    if "executed_steps" in fs:
        # executed step numbers count sequential steps; map delivery results back to step index
        ex = [i + 1 for i, step in enumerate(res) if any(g["decision"] == "accept" for g in step)]
        ok = ok and ex == fs["executed_steps"] == [e["step"] for e in v.executed]
    if "rejected_steps" in fs:
        rj = [i + 1 for i, step in enumerate(res) if all(g["decision"] == "reject" for g in step)]
        ok = ok and rj == fs["rejected_steps"]
    if "dispatches" in fs:
        ok = ok and len(acc) == fs["dispatches"]
    return ok


bad = 0
print("== conforming dispatch-profile verifier vs expected (decision + every check state + final state) ==")
for c in doc["cases"]:
    res, v = run_case(c)
    oks = [step_ok(g, s) for g, s in zip(res, c["steps"])]
    fs_ok = state_ok(c, res, v)
    ok = all(oks) and fs_ok
    bad += not ok
    nd = sum(len(s) for s in res)
    print(c["id"], c["maps_to"], "PASS" if ok else "FAIL", decisions(res), "deliveries=%d" % nd,
          "state_ok=%s" % fs_ok, "consumed=%s" % sorted(v.used))
print("conforming: %d/%d new vectors match" % (len(doc["cases"]) - bad, len(doc["cases"])))

print("\n== documented fail-open behaviours ==")
nc_ok = True
byid = {c["id"]: c for c in doc["cases"]}
for cid, fl in (("HAP-105", dict(check_suppression_at_dispatch=False)),
                ("HAP-107", dict(check_sender_policy_at_dispatch=False))):
    c = byid[cid]
    res, v = run_case(c, **fl)
    kn = c["known_nonconforming_behavior"]
    d = [s[0]["decision"] for s in res]
    match = d[0] == kn["step_1_decision"] and d[1] == kn["step_2_decision"] and d[2] == "reject"
    nc_ok = nc_ok and match
    print("%s weak %-52s decisions=%s dispatched_to_unsafe_state=%d  matches_documented=%s" % (
        cid, list(fl)[0] + "=weak", d, sum(x == "accept" for x in d[:2]), match))
c = byid["HAP-106"]
res, v = run_case(c, check_then_act=True)
kn = c["known_nonconforming_behavior"]
d = decisions(res)[0]
match = sum(x == "accept" for x in d) == kn["dispatches"]
nc_ok = nc_ok and match
print("HAP-106 weak check_then_act decisions=%s dispatches=%d committed=%d units  matches_documented=%s" % (
    d, sum(x == "accept" for x in d), v.spent.get("root-1", 0), match))

print("\n== published HAP v2 vectors through the new verifier (must equal the v2 verifier and the v2 expected results) ==")
v2_bad = 0
for c in v2doc["cases"]:
    a = V2Verifier(v2doc["fixture"])
    b = DispatchVerifier(v2doc["fixture"])
    ra = [a.evaluate(s["request"]) for s in c["steps"]]
    rb = [b.evaluate(s["request"]) for s in c["steps"]]
    ok = ra == rb and all(res_ok(g, s["expected"]) for g, s in zip(rb, c["steps"])) and a.used == b.used and a.spent == b.spent
    v2_bad += not ok
    print(c["id"], "PASS" if ok else "FAIL", [g["decision"] for g in rb])
print("published v2 through new verifier: %d/%d vectors match" % (len(v2doc["cases"]) - v2_bad, len(v2doc["cases"])))

print("\n== mutation matrix (caught = decision or any check state differs from expected) ==")
mutants = {
    "no_approval_required": dict(require_approval=False),
    "no_replay_protection": dict(enforce_one_time=False),
    "no_param_digest_check": dict(check_digest=False),
    "no_withdrawal_check": dict(check_withdrawal=False),
    "no_suppression_check_at_dispatch": dict(check_suppression_at_dispatch=False),
    "suppression_state_at_approval_only": dict(suppression_at_approval_only=True),
    "no_sender_policy_liveness_check": dict(check_sender_policy_at_dispatch=False),
    "check_then_act_concurrent_claim": dict(check_then_act=True),
}
killed_all = True
for name, fl in mutants.items():
    caught_new, caught_v2 = [], []
    for c in doc["cases"]:
        res, v = run_case(c, fixture=v2doc["fixture"], **fl)
        if any(not step_ok(g, s) for g, s in zip(res, c["steps"])):
            caught_new.append(c["id"])
    for c in v2doc["cases"]:
        res, v = run_case(c, fixture=v2doc["fixture"], **fl)
        if any(not res_ok(g[0], s["expected"]) for g, s in zip(res, c["steps"])):
            caught_v2.append(c["id"])
    print("%-36s new: %-24s published v2: %s" % (name, ", ".join(caught_new) or "NONE", ", ".join(caught_v2) or "-"))
    killed_all = killed_all and bool(caught_new or caught_v2)

ok = bad == 0 and v2_bad == 0 and nc_ok and killed_all
print("\nRESULT=%s" % ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
