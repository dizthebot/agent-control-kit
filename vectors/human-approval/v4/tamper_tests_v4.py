# SPDX-License-Identifier: Apache-2.0
"""tamper_tests_v4.py - adversarial checks around the v4 vectors.

Each test builds an in-memory request (the vector file is not modified) or tampers with a copy of a
signed envelope, and states the expected outcome. Exit code 0 only if every test behaves as stated.
"""
import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_vectors_v4 as B
from hap_model_v4 import Verifier, envelope_digest, sign_envelope

FX = B.FX
T = B.T
results = []


def report(name, ok, detail=""):
    results.append(bool(ok))
    print("%s %-92s %s" % ("PASS" if ok else "FAIL", name, detail))


def one(req, **flags):
    return Verifier(FX, profile="v4", **flags).evaluate(req)


def roles(as_of, slugs, status_of=None, vid="rv-t"):
    return B.role_view(vid, as_of, slugs, status_of)


# T1 cross-request replay: approvals bound to req-A do not authorize req-B
p = B.P(50000, "replay")
a = B.approval("ap-t1-a", "staff-a", "req-A", p, 1, None, None)
b = B.approval("ap-t1-b", "staff-b", "req-A", p, 1, None, None)
same = one(B.request("req-A", p, B.POL_QUORUM, [a, b], roles(T, ["staff-a", "staff-b", "staff-c"])))
replay = one(B.request("req-B", p, B.POL_QUORUM, [a, b], roles(T, ["staff-a", "staff-b", "staff-c"], vid="rv-t1b")))
report("T1 approvals for req-A replayed onto req-B -> reject, binding and quorum fail",
       same["decision"] == "accept" and replay["decision"] == "reject"
       and replay["checks"]["approval_bound_to_action"] == "false"
       and replay["checks"]["approval_quorum_met"] == "false",
       replay["decision"])

# T2 stripping a rejection that was never logged and never shown is not detected (documented limit);
# the same record in the org log, with the envelope absent, is unproved
p2 = B.P(10000, "strip")
ap2 = B.approval("ap-t2", "staff-a", "req-t2", p2, 1, None, None)
hidden = B.rejection("rj-t2", "manager-a", "req-t2", p2, 2, T - 30, "hidden")
bare = one(B.request("req-t2", p2, B.POL_HIER, [ap2], roles(T, ["staff-a", "manager-a"])))
logged = one(B.request("req-t2", p2, B.POL_HIER, [ap2], roles(T, ["staff-a", "manager-a"], vid="rv-t2b"),
                       log=B.org_log([("rejection", envelope_digest(hidden), T - 30, T - 30)])))
report("T2 rejection absent from both the view and the log -> accept (documented limit)",
       bare["decision"] == "accept", bare["decision"])
report("T3 log names the rejection and the envelope is absent -> unproved",
       logged["decision"] == "reject" and logged["checks"]["approval_not_rejected"] == "unproved",
       logged["checks"]["approval_not_rejected"])

# T4 a verifier that has seen the rejection still rejects after the envelope is removed
p4 = B.P(10000, "memory")
ap4 = B.approval("ap-t4", "staff-a", "req-t4", p4, 1, None, None)
ap4b = B.approval("ap-t4b", "staff-a", "req-t4", p4, 1, None, None)
rj4 = B.rejection("rj-t4", "manager-a", "req-t4", p4, 2, T + 5, "closed")
v = Verifier(FX, profile="v4")
s1 = v.evaluate(B.request("req-t4", p4, B.POL_HIER, [ap4], roles(T, ["staff-a", "manager-a"], vid="rv-t4a")))
s2 = v.evaluate(B.request("req-t4", p4, B.POL_HIER, [ap4b], roles(T + 10, ["staff-a", "manager-a"], vid="rv-t4b"),
                          now=B.iso(T + 10), rejections=[rj4]))
s3 = v.evaluate(B.request("req-t4", p4, B.POL_HIER, [ap4b], roles(T + 20, ["staff-a", "manager-a"], vid="rv-t4c"),
                          now=B.iso(T + 20), rejections=[]))
report("T4 rejection remembered after the envelope is dropped -> still false",
       [s1["decision"], s2["decision"], s3["decision"]] == ["accept", "reject", "reject"]
       and s3["checks"]["approval_not_rejected"] == "false",
       [s1["decision"], s2["decision"], s3["decision"]])

# T5 third-hop redelegation stays invalid even when one hop is allowed
p5 = B.P(10000, "third-hop")
d1 = B.acting("ad-t5-1", "staff-a", "acting-a", 1, T - 60, T + 900, 100000, 100000)
d2 = B.acting("ad-t5-2", "acting-a", "third-c", 1, T - 60, T + 900, 100000, 100000)
d3 = B.acting("ad-t5-3", "third-c", "outsider", 1, T - 60, T + 900, 100000, 100000)
ap5 = B.approval("ap-t5", "outsider", "req-t5", p5, 1, None, envelope_digest(d3))
g5 = one(B.request("req-t5", p5, B.POL_ACTING, [ap5], roles(T, ["staff-a", "outsider"]), actings=[d1, d2, d3]),
         allow_acting_redelegation=True)
report("T5 third-hop acting approval rejected even with allow_acting_redelegation",
       g5["decision"] == "reject" and g5["checks"]["acting_delegation_valid"] == "false", g5["decision"])

# T6 self-approval smuggling: payload names staff-b, signature is the requester's key
body = dict(B.approval("ap-t6", "staff-b", "req-t6", B.P(50000, "smuggle"), 1, None, None)["payload"])
smuggled = sign_envelope(body, B.KEYS["requester"])
real = B.approval("ap-t6b", "staff-a", "req-t6", B.P(50000, "smuggle"), 1, None, None)
g6 = one(B.request("req-t6", B.P(50000, "smuggle"), B.POL_QUORUM, [real, smuggled],
                   roles(T, ["staff-a", "staff-b"])))
report("T6 approval naming staff-b but signed by the requester -> authentic false",
       g6["decision"] == "reject" and g6["checks"]["approval_authentic"] == "false",
       g6["checks"]["approval_authentic"])

# T7 request_id stripped from an otherwise valid approval
p7 = B.P(50000, "strip-field")
raw7 = B.approval("ap-t7", "staff-a", "req-t7", p7, 1, None, None)
payload7 = dict(raw7["payload"])
del payload7["request_id"]
stripped = sign_envelope(payload7, B.KEYS["staff-a"])
g7 = one(B.request("req-t7", p7, B.POL_ACTING, [stripped], roles(T, ["staff-a"])))
report("T7 approval with request_id removed -> authentic false (profile field set)",
       g7["decision"] == "reject" and g7["checks"]["approval_authentic"] == "false",
       g7["checks"]["approval_authentic"])

# T8 role view removed, and a view that says moved
p8 = B.P(50000, "role-strip")
ap8 = B.approval("ap-t8", "staff-a", "req-t8", p8, 1, None, None)
req8 = B.request("req-t8", p8, B.POL_ACTING, [ap8], roles(T, ["staff-a"]))
del req8["org_view"]["role_view"]
g8 = one(req8)
moved = one(B.request("req-t8b", p8, B.POL_ACTING, [B.approval("ap-t8b", "staff-a", "req-t8b", p8, 1, None, None)],
                      roles(T, ["staff-a"], {"staff-a": "moved"}, vid="rv-t8b")))
report("T8 role_view removed -> unproved; status moved -> false",
       g8["decision"] == "reject" and g8["checks"]["approver_role_current"] == "unproved"
       and moved["decision"] == "reject" and moved["checks"]["approver_role_current"] == "false",
       (g8["checks"]["approver_role_current"], moved["checks"]["approver_role_current"]))

# T9 org_view removed fails closed; fields_opt_in then accepts the bare approval
p9 = B.P(50000, "no-org")
ap9 = B.approval("ap-t9", "staff-a", "req-t9", p9, 1, None, None)
bare9 = B.request("req-t9", p9, B.POL_ACTING, [], roles(T, ["staff-a"]), include_org=False, top_approval=ap9)
g9 = one(bare9)
g9w = one(bare9, fields_opt_in=True)
report("T9 org_view removed -> unproved; fields_opt_in accepts the bare approval",
       g9["decision"] == "reject" and g9["checks"]["approval_quorum_met"] == "unproved"
       and g9w["decision"] == "accept" and "approval_quorum_met" not in g9w["checks"],
       (g9["decision"], g9w["decision"]))

# T10 unsigned staff-ceiling increase is ignored; the same increase signed by the policy key applies
p10 = B.P(40000, "cap-tamper")
ap10 = B.approval("ap-t10", "staff-a", "req-t10", p10, 1, None, None)
tampered = copy.deepcopy(B.POL_HIER)
tampered["payload"] = dict(tampered["payload"])
tampered["payload"]["steps"] = copy.deepcopy(tampered["payload"]["steps"])
tampered["payload"]["steps"][0] = dict(tampered["payload"]["steps"][0])
tampered["payload"]["staff_limit_units"] = B.HUGE
tampered["payload"]["steps"][0]["authority_limit_units"] = B.HUGE
g10 = one(B.request("req-t10", p10, tampered, [ap10], roles(T, ["staff-a", "manager-a"])))
high = B.policy("pol-t10-high", [(["staff-a"], 1, B.HUGE),
                                 (["manager-a", "manager-b", "manager-c"], 1, B.HUGE)], B.HUGE)
g10b = one(B.request("req-t10b", p10, high, [B.approval("ap-t10b", "staff-a", "req-t10b", p10, 1, None, None)],
                     roles(T, ["staff-a"], vid="rv-t10b")))
report("T10 staff ceiling raised without a new policy signature -> reject; policy-key signature -> accept",
       g10["decision"] == "reject" and g10["checks"]["approval_quorum_met"] == "false"
       and g10b["decision"] == "accept",
       (g10["decision"], g10["checks"]["approval_quorum_met"], g10b["decision"]))

# T11 caller-reported zero does not hide spend from a conforming verifier; a fresh verifier has an empty counter
pays = []
vv = Verifier(FX, profile="v4")
decs = []
for i in range(3):
    params = B.P(40000, "split-t-%d" % (i + 1))
    rid = "req-split-%d" % (i + 1)
    apx = B.approval("ap-split-%d" % (i + 1), "staff-a", rid, params, 1, None, None)
    decs.append(vv.evaluate(B.request(rid, params, B.POL_HIER, [apx],
                                      roles(T + i, ["staff-a", "manager-a"], vid="rv-sp-%d" % i),
                                      now=B.iso(T + i), reported=0))["decision"])
fresh = one(B.request("req-split-3", B.P(40000, "split-t-3"), B.POL_HIER,
                      [B.approval("ap-split-3", "staff-a", "req-split-3", B.P(40000, "split-t-3"), 1, None, None)],
                      roles(T + 2, ["staff-a", "manager-a"], vid="rv-sp-fresh"), now=B.iso(T + 2), reported=0))
report("T11 three splits: third rejects on one verifier; a fresh verifier accepts it (no shared counter)",
       decs == ["accept", "accept", "reject"] and fresh["decision"] == "accept", (decs, fresh["decision"]))

# T12 duress clear signed by the approver does not lift; the org recovery key does
p12 = B.P(50000, "clear")
aa = B.approval("ap-t12-a", "staff-a", "req-t12", p12, 1, None, None)
bb = B.approval("ap-t12-b", "staff-b", "req-t12", p12, 1, None, None)
sig = B.duress("du-t12", "staff-a", "req-t12", T - 5)
forged = sign_envelope({"version": "hap-duress-clear/1", "id": "dc-forged", "org": B.ORG,
                        "signer_key_id": "org-recovery-key", "duress_digest": envelope_digest(sig),
                        "issued_at": T, "nonce": "n-dc-forged"}, B.KEYS["staff-a"])
real_clear = sign_envelope({"version": "hap-duress-clear/1", "id": "dc-real", "org": B.ORG,
                            "signer_key_id": "org-recovery-key", "duress_digest": envelope_digest(sig),
                            "issued_at": T, "nonce": "n-dc-real"}, B.k_recovery)


def with_clears(clears):
    req = B.request("req-t12", p12, B.POL_QUORUM, [aa, bb], roles(T, ["staff-a", "staff-b", "staff-c"]),
                    duress_signals=[sig])
    req["org_view"]["duress_clears"] = clears
    return one(req)


g_forged = with_clears([forged])
g_real = with_clears([real_clear])
report("T12 duress clear signed by the approver does not lift; recovery key does",
       g_forged["decision"] == "reject" and g_forged["checks"]["approval_not_under_duress"] == "false"
       and g_real["decision"] == "accept" and g_real["checks"]["approval_not_under_duress"] == "proved",
       (g_forged["decision"], g_real["decision"]))

# T13 a duress signal for a different request_id does not block this one
other = B.duress("du-t13", "staff-a", "req-other", T - 5)
g13 = one(B.request("req-t13", p12, B.POL_QUORUM,
                    [B.approval("ap-t13-a", "staff-a", "req-t13", p12, 1, None, None),
                     B.approval("ap-t13-b", "staff-b", "req-t13", p12, 1, None, None)],
                    roles(T, ["staff-a", "staff-b", "staff-c"], vid="rv-t13"), duress_signals=[other]))
report("T13 duress signal naming a different request_id -> accept",
       g13["decision"] == "accept" and g13["checks"]["approval_not_under_duress"] == "proved", g13["decision"])

# T14 outsider withdrawal does not veto; an enrolled approver's withdrawal at exactly now does
p14 = B.P(50000, "wd")
aps = [B.approval("ap-t14-a", "staff-a", "req-t14", p14, 1, None, None),
       B.approval("ap-t14-b", "staff-b", "req-t14", p14, 1, None, None)]
outsider_wd = one(B.request("req-t14", p14, B.POL_QUORUM, aps, roles(T, ["staff-a", "staff-b", "staff-c"]),
                            withdrawals=[B.withdrawal("wd-t14-o", "outsider", "req-t14", T)]))
tie_wd = one(B.request("req-t14b", p14, B.POL_QUORUM,
                       [B.approval("ap-t14-c", "staff-a", "req-t14b", p14, 1, None, None),
                        B.approval("ap-t14-d", "staff-b", "req-t14b", p14, 1, None, None)],
                       roles(T, ["staff-a", "staff-b", "staff-c"], vid="rv-t14b"),
                       withdrawals=[B.withdrawal("wd-t14-tie", "staff-c", "req-t14b", T)]))
report("T14 outsider withdrawal ignored; enrolled withdrawal at exactly now blocks",
       outsider_wd["decision"] == "accept" and tie_wd["decision"] == "reject"
       and tie_wd["checks"]["approval_not_withdrawn"] == "false",
       (outsider_wd["decision"], tie_wd["decision"]))

# T15 direct signature and an acting signature for the same principal count as one person
p15 = B.P(50000, "double")
deleg = B.acting("ad-t15", "staff-a", "acting-a", 1, T - 60, T + 900, 100000, 100000)
direct = B.approval("ap-t15-a", "staff-a", "req-t15", p15, 1, None, None)
via = B.approval("ap-t15-act", "acting-a", "req-t15", p15, 1, None, envelope_digest(deleg))
g15 = one(B.request("req-t15", p15, B.POL_QUORUM, [direct, via], roles(T, ["staff-a", "staff-b", "acting-a"]),
                    actings=[deleg]))
g15b = one(B.request("req-t15b", p15, B.POL_QUORUM, [
    B.approval("ap-t15b-a", "staff-a", "req-t15b", p15, 1, None, None),
    B.approval("ap-t15b-act", "acting-a", "req-t15b", p15, 1, None, envelope_digest(deleg)),
    B.approval("ap-t15b-b", "staff-b", "req-t15b", p15, 1, None, None)],
    roles(T, ["staff-a", "staff-b", "acting-a"], vid="rv-t15b"), actings=[deleg]))
report("T15 same principal in person and via acting counts once; a second person completes the quorum",
       g15["decision"] == "reject" and g15["checks"]["approval_quorum_met"] == "false"
       and g15b["decision"] == "accept",
       (g15["decision"], g15b["decision"]))

# T16 manager prev_approval_digest points at a different request's staff envelope
p16 = B.P(150000, "cross-link")
other_staff = B.approval("ap-t16-other", "staff-a", "req-other", p16, 1, None, None)
staff = B.approval("ap-t16-s", "staff-a", "req-t16", p16, 1, None, None)
mgr = B.approval("ap-t16-m", "manager-a", "req-t16", p16, 2, envelope_digest(other_staff), None)
g16 = one(B.request("req-t16", p16, B.POL_HIER, [staff, mgr],
                    roles(T, ["staff-a", "manager-a", "manager-b", "manager-c"])))
report("T16 manager link points at another request's staff approval -> chain false, quorum still met",
       g16["decision"] == "reject" and g16["checks"]["approval_chain_ordered"] == "false"
       and g16["checks"]["approval_quorum_met"] == "proved",
       (g16["checks"]["approval_chain_ordered"], g16["checks"]["approval_quorum_met"]))

# T17 a staff approver cannot issue a stage-2 rejection; a manager can reject at stage 1
p17 = B.P(10000, "who-rejects")
ap17 = B.approval("ap-t17", "staff-a", "req-t17", p17, 1, None, None)
low = B.rejection("rj-t17-low", "staff-a", "req-t17", p17, 2, T - 5, "not my stage")
high_rj = B.rejection("rj-t17-high", "manager-a", "req-t17b", p17, 1, T - 5, "manager closes staff stage")
g17 = one(B.request("req-t17", p17, B.POL_HIER, [ap17], roles(T, ["staff-a", "manager-a"]), rejections=[low]))
ap17b = B.approval("ap-t17b", "staff-a", "req-t17b", p17, 1, None, None)
g17b = one(B.request("req-t17b", p17, B.POL_HIER, [ap17b], roles(T, ["staff-a", "manager-a"], vid="rv-t17b"),
                     rejections=[high_rj]))
report("T17 staff rejection at stage 2 ignored; manager rejection of stage 1 closes the request",
       g17["decision"] == "accept" and g17b["decision"] == "reject"
       and g17b["checks"]["approval_not_rejected"] == "false",
       (g17["decision"], g17b["decision"]))

# T18 rejection at exactly now blocks; one second later does not
p18 = B.P(10000, "rej-tie")
ap18 = B.approval("ap-t18", "staff-a", "req-t18", p18, 1, None, None)
at_now = B.rejection("rj-t18", "manager-a", "req-t18", p18, 2, T, "tie")
later = B.rejection("rj-t18b", "manager-a", "req-t18b", p18, 2, T + 1, "not yet")
g18 = one(B.request("req-t18", p18, B.POL_HIER, [ap18], roles(T, ["staff-a", "manager-a"]), rejections=[at_now]))
ap18b = B.approval("ap-t18b", "staff-a", "req-t18b", p18, 1, None, None)
g18b = one(B.request("req-t18b", p18, B.POL_HIER, [ap18b], roles(T, ["staff-a", "manager-a"], vid="rv-t18b"),
                     rejections=[later]))
report("T18 rejection at exactly now blocks; rejected_at == now+1 does not",
       g18["decision"] == "reject" and g18["checks"]["approval_not_rejected"] == "false"
       and g18b["decision"] == "accept",
       (g18["decision"], g18b["decision"]))

# T19 staff ceiling boundary, and redelegation_allowed true is not a valid delegation
at_cap = B.P(100000, "at-cap")
over = B.P(100001, "over-cap")
g_at = one(B.request("req-cap", at_cap, B.POL_HIER, [B.approval("ap-cap", "staff-a", "req-cap", at_cap, 1, None, None)],
                     roles(T, ["staff-a", "manager-a"])))
g_over = one(B.request("req-over", over, B.POL_HIER,
                       [B.approval("ap-over", "staff-a", "req-over", over, 1, None, None)],
                       roles(T, ["staff-a", "manager-a"], vid="rv-over")))
bad_deleg = sign_envelope({
    "version": "hap-acting-delegation/1", "id": "ad-true",
    "principal": "human:staff-a", "principal_key_id": "staff-a-key",
    "acting": "human:acting-a", "acting_key_id": "acting-a-key", "step": 1,
    "not_before": T - 60, "expires_at": T + 900, "max_per_action_units": 100000, "max_total_units": 100000,
    "tools": ["payments.transfer"], "redelegation_allowed": True, "nonce": "n-ad-true",
}, B.KEYS["staff-a"])
p19 = B.P(10000, "flag-true")
ap19 = B.approval("ap-t19", "acting-a", "req-t19", p19, 1, None, envelope_digest(bad_deleg))
g19 = one(B.request("req-t19", p19, B.POL_ACTING, [ap19], roles(T, ["staff-a", "acting-a"], vid="rv-t19"),
                    actings=[bad_deleg]))
report("T19 100000 staff-only accepted, 100001 rejected; redelegation_allowed true is not a delegation",
       g_at["decision"] == "accept" and g_over["decision"] == "reject"
       and g_over["checks"]["approval_quorum_met"] == "false"
       and g19["decision"] == "reject" and g19["checks"]["acting_delegation_valid"] == "false",
       (g_at["decision"], g_over["decision"], g19["decision"]))

# T20 requester_may_approve cannot be set true, even by a fresh policy-key signature
opened = sign_envelope({
    "version": "hap-org-policy/1", "id": "pol-open", "org": B.ORG, "policy_key_id": "org-policy-key",
    "steps": B.POL_ACTING["payload"]["steps"], "staff_limit_units": B.HUGE, "split_window_s": B.WINDOW,
    "requester_may_approve": True, "issued_at": T - 10, "base_policy_digest": None, "nonce": "n-pol-open",
}, B.k_policy)
p20 = B.P(10000, "sod-policy")
ap20 = B.approval("ap-t20", "staff-a", "req-t20", p20, 1, None, None)
g20 = one(B.request("req-t20", p20, opened, [ap20], roles(T, ["staff-a"]), requester="human:requester"))
report("T20 policy key sets requester_may_approve true -> policy rejected, quorum false",
       g20["decision"] == "reject" and g20["checks"]["approval_quorum_met"] == "false",
       g20["checks"]["approval_quorum_met"])

print("tamper tests: %d/%d behaved as expected" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
