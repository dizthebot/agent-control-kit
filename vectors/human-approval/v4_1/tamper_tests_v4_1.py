# SPDX-License-Identifier: Apache-2.0
"""tamper_tests_v4_1.py — adversarial checks around the v4.1 vectors.

Each test builds an in-memory request (the vector file is not modified) or tampers with a copy of
a signed envelope, and states the expected outcome. Exit code 0 only if every test behaves as stated.

Status: draft for discussion, written as an individual contributor. Not an official artifact of
any body. Test-only deterministic keys. Reference model only, not a product.
"""
import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_vectors_v4_1 as B
from hap_model_v4_1 import Verifier, envelope_digest
from verify_evidence_bundle_v4_1 import build_evidence_bundle, verify_evidence_bundle

FX = B.FX
T = B.T
results = []


def report(name, ok, detail=""):
    results.append(bool(ok))
    print("%s %-92s %s" % ("PASS" if ok else "FAIL", name, detail))


def one(req, **flags):
    return Verifier(FX, profile="v4.1", **flags).evaluate(req)


def roles(slugs, as_of=T, status_of=None, vid="rv-t"):
    return B.roles_for(as_of, slugs, status_of, vid)


# T1 a security-key revocation beats a fresh active role view; stripping the envelope is unproved
p = B.P(40000, "t-revoke")
rev = B.emergency("er-t1", "staff-a", T - 5)
live = one(B.pack("req-t1", p, B.B.POL_ACTING, [B.staff("ap-t1", "req-t1", p)],
                  roles(["staff-a"]), "medium", "sess-t1", emergency_revocations=[rev]))
logged = B.witness_log([("emergency_revocation", envelope_digest(rev), T - 5, T - 5)])
stripped = one(B.pack("req-t1b", p, B.B.POL_ACTING, [B.staff("ap-t1b", "req-t1b", p)],
                      roles(["staff-a"], vid="rv-t1b"), "medium", "sess-t1", witness=logged))
report("T1 emergency revocation false; witnessed envelope stripped -> unproved",
       live["decision"] == "reject" and live["checks"]["emergency_revocation_clear"] == "false"
       and live["checks"]["approver_role_current"] == "false"
       and stripped["decision"] == "reject" and stripped["checks"]["emergency_revocation_clear"] == "unproved",
       (live["checks"]["emergency_revocation_clear"], stripped["checks"]["emergency_revocation_clear"]))

# T2 an emergency record signed by the approver, claiming the security key, does not revoke
forged = B.sign_envelope({
    "version": "hap-emergency-revocation/1", "id": "er-forged", "org": B.ORG,
    "signer_key_id": "org-security-key", "approver": "human:staff-a", "approver_key_id": "staff-a-key",
    "revoked_at": T - 5, "reason": "forged", "nonce": "n-er-forged",
}, B.B.KEYS["staff-a"])
honest = one(B.pack("req-t2", p, B.B.POL_ACTING, [B.staff("ap-t2", "req-t2", p)],
                    roles(["staff-a"], vid="rv-t2"), "medium", "sess-t2"))
forged_res = one(B.pack("req-t2b", p, B.B.POL_ACTING, [B.staff("ap-t2b", "req-t2b", p)],
                        roles(["staff-a"], vid="rv-t2b"), "medium", "sess-t2",
                        emergency_revocations=[forged]))
report("T2 approver-signed emergency record does not revoke; a clean request accepts",
       honest["decision"] == "accept" and forged_res["decision"] == "accept"
       and forged_res["checks"]["emergency_revocation_clear"] == "proved",
       (honest["decision"], forged_res["decision"]))

# T3 removing the emergency_revocations key fails closed
bare = B.pack("req-t3", p, B.B.POL_ACTING, [B.staff("ap-t3", "req-t3", p)],
              roles(["staff-a"], vid="rv-t3"), "medium", "sess-t3")
del bare["org_view"]["emergency_revocations"]
g3 = one(bare)
report("T3 emergency_revocations key removed -> unproved",
       g3["decision"] == "reject" and g3["checks"]["emergency_revocation_clear"] == "unproved",
       g3["checks"]["emergency_revocation_clear"])

# T4 batch smuggling: the signed list does not contain the executed request
listed = B.P(40000, "t-listed")
smuggled = B.P(40000, "t-smuggle")
entries = [{"request_id": "req-listed", "params_digest": B.digest_json(listed)}]
bat = B.batch("ba-t4", "staff-a", entries)
inside = one(B.pack("req-listed", listed, B.B.POL_ACTING, [B.staff("ap-t4a", "req-listed", listed)],
                    roles(["staff-a"], vid="rv-t4a"), "medium", "sess-t4",
                    batches=[bat], batch_ref=envelope_digest(bat)))
outside = one(B.pack("req-smuggle", smuggled, B.B.POL_ACTING, [B.staff("ap-t4b", "req-smuggle", smuggled)],
                     roles(["staff-a"], vid="rv-t4b"), "medium", "sess-t4",
                     batches=[bat], batch_ref=envelope_digest(bat)))
report("T4 listed batch item accepts; unlisted item is false",
       inside["decision"] == "accept" and outside["decision"] == "reject"
       and outside["checks"]["batch_item_bound"] == "false",
       (inside["decision"], outside["checks"]["batch_item_bound"]))

# T5 altered params stay false; a wrong merkle root stays false
changed = B.P(40000, "t-changed")
bad_root = B.batch("ba-t5", "staff-a", entries, merkle="ab" * 32)
altered = one(B.pack("req-listed", changed, B.B.POL_ACTING, [B.staff("ap-t5a", "req-listed", changed)],
                     roles(["staff-a"], vid="rv-t5a"), "medium", "sess-t5",
                     batches=[bat], batch_ref=envelope_digest(bat)))
merkle = one(B.pack("req-listed", listed, B.B.POL_ACTING, [B.staff("ap-t5b", "req-listed", listed)],
                    roles(["staff-a"], vid="rv-t5b"), "medium", "sess-t5",
                    batches=[bad_root], batch_ref=envelope_digest(bad_root)))
report("T5 altered params and a wrong merkle root are false",
       altered["decision"] == "reject" and altered["checks"]["batch_item_bound"] == "false"
       and merkle["decision"] == "reject" and merkle["checks"]["batch_item_bound"] == "false",
       (altered["checks"]["batch_item_bound"], merkle["checks"]["batch_item_bound"]))

# T6 lowering the tier needs the org policy key
high = B.P(80000, "t-tier")
role_signed = one(B.pack("req-t6", high, B.B.POL_ACTING, [B.staff("ap-t6", "req-t6", high)],
                         roles(["staff-a"], vid="rv-t6"), "medium", "sess-t6",
                         floor="high", relaxation=True, class_signer="role"))
policy_signed = one(B.pack("req-t6b", high, B.B.POL_ACTING, [B.staff("ap-t6b", "req-t6b", high)],
                           roles(["staff-a"], vid="rv-t6b"), "medium", "sess-t6",
                           floor="high", relaxation=True))
report("T6 role-key tier downgrade false; policy-key relaxation accepts",
       role_signed["decision"] == "reject" and role_signed["checks"]["risk_tier_authorized"] == "false"
       and policy_signed["decision"] == "accept",
       (role_signed["checks"]["risk_tier_authorized"], policy_signed["decision"]))

# T7 a passed deadline does not fail open; the same staff approval before the deadline can
p7 = B.P(40000, "t-deadline")
late = one(B.pack("req-t7", p7, B.B.POL_ACTING, [B.staff("ap-t7", "req-t7", p7)],
                  roles(["staff-a"], vid="rv-t7"), "medium", "sess-t7", deadline=T))
early = one(B.pack("req-t7b", p7, B.B.POL_ACTING, [B.staff("ap-t7b", "req-t7b", p7)],
                   roles(["staff-a"], vid="rv-t7b"), "medium", "sess-t7", deadline=T + 60))
report("T7 deadline == now rejects an otherwise-valid approval; a future deadline accepts",
       late["decision"] == "reject" and late["checks"]["approval_deadline_open"] == "false"
       and early["decision"] == "accept",
       (late["checks"]["approval_deadline_open"], early["decision"]))

# T8 timeout fallback refuses an expired acting window and a redelegation
deleg = B.B.acting("ad-t8", "staff-a", "acting-a", 1, T - 500, T - 1, 100000, 100000)
further = B.B.acting("ad-t8b", "acting-a", "third-c", 1, T - 60, T + 900, 100000, 100000)
params = B.P(10000, "t-fallback")
expired = B.approval("ap-t8", "acting-a", "req-t8", params, 1, None, envelope_digest(deleg))
third = B.approval("ap-t8b", "third-c", "req-t8b", params, 1, None, envelope_digest(further))
policy = B.timeout_policy("to-t8", [envelope_digest(deleg), envelope_digest(further)], 20000)
g_exp = one(B.pack("req-t8", params, B.B.POL_ACTING, [expired],
                   roles(["staff-a", "acting-a"], vid="rv-t8"), "medium", "sess-t8",
                   deadline=T, actings=[deleg], timeout=policy))
g_re = one(B.pack("req-t8b", params, B.B.POL_ACTING, [third],
                  roles(["staff-a", "acting-a", "third-c"], vid="rv-t8b"), "medium", "sess-t8",
                  deadline=T, actings=[deleg, further], timeout=policy))
report("T8 expired acting fallback and redelegation stay false after the deadline",
       g_exp["decision"] == "reject" and g_exp["checks"]["acting_delegation_valid"] == "false"
       and g_re["decision"] == "reject" and g_re["checks"]["acting_delegation_valid"] == "false",
       (g_exp["checks"]["acting_delegation_valid"], g_re["checks"]["acting_delegation_valid"]))

# T9 break-glass over the ceiling, and a missing witness log
p9 = B.P(6000, "t-glass")
glass = B.break_glass("bg-t9", "req-t9", p9, T, T + 600, 6000, "bridge down")
over = one(B.pack("req-t9", p9, B.B.POL_ACTING, [], roles(["staff-a"], vid="rv-t9"),
                  "medium", "sess-t9", break_glass_env=glass,
                  witness=B.witness_log([("break_glass", envelope_digest(glass), T, T)])))
p9b = B.P(4000, "t-glass-log")
glass_b = B.break_glass("bg-t9b", "req-t9b", p9b, T, T + 600, 4000, "bridge down")
unlogged = one(B.pack("req-t9b", p9b, B.B.POL_ACTING, [], roles(["staff-a"], vid="rv-t9b"),
                      "medium", "sess-t9", break_glass_env=glass_b, witness=[]))
report("T9 break-glass over the ceiling is false; a missing witness log is unproved",
       over["decision"] == "reject" and over["checks"]["break_glass_authorized"] == "false"
       and unlogged["decision"] == "reject" and unlogged["checks"]["break_glass_authorized"] == "unproved",
       (over["checks"]["break_glass_authorized"], unlogged["checks"]["break_glass_authorized"]))

# T10 a frozen session stays frozen; a different session id is a fresh counter (documented limit)
v = Verifier(FX, profile="v4.1")
hidden = B.B.rejection("rj-t10", "manager-a", "req-hidden", B.P(10000, "hidden"), 2, T - 20, "hidden")
strip = B.B.org_log([("rejection", envelope_digest(hidden), T - 20, T - 20)])
for i in (1, 2):
    params = B.P(40000, "freeze-%d" % i)
    v.evaluate(B.pack("req-t10-%d" % i, params, B.B.POL_ACTING, [B.staff("ap-t10-%d" % i, "req-t10-%d" % i, params)],
                      roles(["staff-a"], vid="rv-t10-%d" % i), "medium", "sess-freeze", log=strip))
clean = B.P(40000, "frozen-clean")
blocked = v.evaluate(B.pack("req-t10-c", clean, B.B.POL_ACTING, [B.staff("ap-t10-c", "req-t10-c", clean)],
                            roles(["staff-a"], vid="rv-t10-c"), "medium", "sess-freeze"))
other = v.evaluate(B.pack("req-t10-d", clean, B.B.POL_ACTING, [B.staff("ap-t10-d", "req-t10-d", clean)],
                          roles(["staff-a"], vid="rv-t10-d"), "medium", "sess-other"))
report("T10 frozen session rejects; a new session id is not frozen (documented limit)",
       blocked["decision"] == "reject" and blocked["session_frozen"] is True
       and blocked["checks"]["session_not_frozen"] == "false"
       and other["decision"] == "accept" and other["session_frozen"] is False,
       (blocked["session_frozen"], other["decision"]))

# T11 duress on request A blocks a sibling that contains the same approver; the caller reason is generic
sig = B.B.duress("du-t11", "staff-a", "req-t11-a", T - 5)
qv = Verifier(FX, profile="v4.1")
pa = B.P(50000, "t-duress-a")
pb = B.P(50000, "t-duress-b")
first = qv.evaluate(B.pack(
    "req-t11-a", pa, B.B.POL_QUORUM,
    [B.staff("ap-t11-a1", "req-t11-a", pa, slug="staff-a"), B.staff("ap-t11-a2", "req-t11-a", pa, slug="staff-b")],
    roles(["staff-a", "staff-b", "staff-c"], vid="rv-t11-a"), "medium", "sess-t11", duress_signals=[sig]))
second = qv.evaluate(B.pack(
    "req-t11-b", pb, B.B.POL_QUORUM,
    [B.staff("ap-t11-b1", "req-t11-b", pb, slug="staff-a"), B.staff("ap-t11-b2", "req-t11-b", pb, slug="staff-b")],
    roles(["staff-a", "staff-b", "staff-c"], vid="rv-t11-b"), "medium", "sess-t11"))
report("T11 duress cascade blocks the sibling; caller reason stays request_refused",
       first["decision"] == "reject" and second["decision"] == "reject"
       and second["checks"]["duress_cascade_clear"] == "false"
       and second["silent_alert"]["raised"] is True and second["silent_alert"]["approver"] == "human:staff-a"
       and second["caller_response"] == {"decision": "reject", "reason": "request_refused"}
       and "duress" not in second["caller_response"]["reason"],
       second["caller_response"])

# T12 the single-request flag is the bypass; the conforming verifier does not take it
bypassed = Verifier(FX, profile="v4.1", duress_cascade_single_request_only=True)
bypassed.evaluate(B.pack(
    "req-t12-a", pa, B.B.POL_QUORUM,
    [B.staff("ap-t12-a1", "req-t12-a", pa, slug="staff-a"), B.staff("ap-t12-a2", "req-t12-a", pa, slug="staff-b")],
    roles(["staff-a", "staff-b", "staff-c"], vid="rv-t12-a"), "medium", "sess-t12", duress_signals=[sig]))
sibling = bypassed.evaluate(B.pack(
    "req-t12-b", pb, B.B.POL_QUORUM,
    [B.staff("ap-t12-b1", "req-t12-b", pb, slug="staff-a"), B.staff("ap-t12-b2", "req-t12-b", pb, slug="staff-b")],
    roles(["staff-a", "staff-b", "staff-c"], vid="rv-t12-b"), "medium", "sess-t12"))
report("T12 weakened single-request duress accepts the sibling; conforming T11 rejected it",
       sibling["decision"] == "accept" and second["decision"] == "reject",
       sibling["decision"])

# T13 external approval alone cannot execute; staff plus external still cannot
p13 = B.P(40000, "t-ext")
alone = one(B.pack("req-t13", p13, B.B.POL_HIER, [], roles(["staff-a", "manager-a"], vid="rv-t13"),
                   "medium", "sess-t13", externals=[B.external("ex-t13", "req-t13", p13)]))
staffed = one(B.pack("req-t13b", p13, B.B.POL_HIER, [B.staff("ap-t13", "req-t13b", p13)],
                     roles(["staff-a", "manager-a"], vid="rv-t13b"), "medium", "sess-t13",
                     externals=[B.external("ex-t13b", "req-t13b", p13)]))
report("T13 external-only and staff-plus-external are false without the internal manager",
       alone["decision"] == "reject" and alone["checks"]["external_cosigned"] == "false"
       and staffed["decision"] == "reject" and staffed["checks"]["external_cosigned"] == "false",
       (alone["checks"]["external_cosigned"], staffed["checks"]["external_cosigned"]))

# T14 an external key presented as an internal hap/1 is not an internal approver
body = dict(B.staff("ap-t14", "req-t14", p13)["payload"])
body["approver"] = "human:partner"
body["approver_key_id"] = "partner-key"
partner_as_internal = B.sign_envelope(body, B.k_partner)
fx14 = copy.deepcopy(FX)
fx14["trusted_approver_keys"] = dict(fx14["trusted_approver_keys"])
fx14["trusted_approver_keys"]["partner-key"] = B.jwk(B.k_partner, "partner-key")
g14 = Verifier(fx14, profile="v4.1").evaluate(B.pack(
    "req-t14", p13, B.B.POL_HIER, [partner_as_internal],
    roles(["staff-a", "manager-a"], vid="rv-t14"), "medium", "sess-t14"))
report("T14 external anchor key used as an internal approval is false",
       g14["decision"] == "reject" and g14["checks"]["external_cosigned"] == "false"
       and g14["checks"]["approval_quorum_met"] == "false",
       (g14["checks"]["external_cosigned"], g14["checks"]["approval_quorum_met"]))

# T15 evidence bundle: strip a record, forge the hash, then confirm the independent verifier agrees
params = B.P(40000, "t-bundle")
ap = B.staff("ap-t15", "req-t15", params)
role = roles(["staff-a"], vid="rv-t15")
log = B.witness_log([("approval", envelope_digest(ap), T, T)])
records = {
    "approvals": [ap], "rejections": [], "withdrawals": [], "emergency_revocations": [],
    "acting_delegations": [], "org_policy": B.B.POL_ACTING, "role_views": [role], "log": log,
    "witness_checkpoints": [B.checkpoint("cp-t15", log)], "trust": B.bundle_trust(),
}
intact = build_evidence_bundle(records)
ok_bundle = verify_evidence_bundle(intact, expected_trust=records["trust"])
stripped_bundle = copy.deepcopy(intact)
del stripped_bundle["records"]["withdrawals"]
forged_bundle = copy.deepcopy(intact)
forged_bundle["manifest"] = dict(forged_bundle["manifest"])
forged_bundle["manifest"]["bundle_sha256"] = "ff" * 32
pay_ok = one(B.pack("req-t15", params, B.B.POL_ACTING, [ap], role, "medium", "sess-t15", evidence=intact))
pay_strip = one(B.pack("req-t15b", params, B.B.POL_ACTING, [B.staff("ap-t15b", "req-t15b", params)],
                       roles(["staff-a"], vid="rv-t15b"), "medium", "sess-t15", evidence=stripped_bundle))
pay_forge = one(B.pack("req-t15c", params, B.B.POL_ACTING, [B.staff("ap-t15c", "req-t15c", params)],
                       roles(["staff-a"], vid="rv-t15c"), "medium", "sess-t15", evidence=forged_bundle))
report("T15 intact bundle accepts; stripped record unproved; forged hash false",
       ok_bundle["decision"] == "accept" and pay_ok["decision"] == "accept"
       and pay_strip["decision"] == "reject" and pay_strip["checks"]["evidence_bundle_intact"] == "unproved"
       and pay_forge["decision"] == "reject" and pay_forge["checks"]["evidence_bundle_intact"] == "false"
       and verify_evidence_bundle(stripped_bundle)["checks"]["records_present"] == "unproved"
       and verify_evidence_bundle(forged_bundle)["checks"]["digests_match"] == "false",
       (pay_strip["checks"]["evidence_bundle_intact"], pay_forge["checks"]["evidence_bundle_intact"]))

# T16 org_view removed fails closed, including when fields_opt_in is set (v4.1 does not skip the view)
p16 = B.P(40000, "t-no-org")
req16 = B.pack("req-t16", p16, B.B.POL_ACTING, [B.staff("ap-t16", "req-t16", p16)],
               roles(["staff-a"], vid="rv-t16"), "medium", "sess-t16")
del req16["org_view"]
g16 = one(req16)
g16w = one(req16, fields_opt_in=True)
report("T16 org_view removed is unproved, including under fields_opt_in",
       g16["decision"] == "reject" and g16["checks"]["approval_quorum_met"] == "unproved"
       and g16["checks"]["risk_tier_authorized"] == "unproved"
       and g16w["decision"] == "reject" and g16w["checks"]["risk_tier_authorized"] == "unproved",
       (g16["checks"]["approval_quorum_met"], g16w["decision"]))

# T17 a low-band view older than the long TTL is unproved; the executed prefix is not compensation
stale = one(B.pack("req-t17", B.P(500, "t-stale-low"), B.B.POL_ACTING, [],
                   roles(["staff-a"], as_of=T - 90000, vid="rv-t17"), "low", "sess-t17"))
report("T17 low-tier role view older than 86400s is unproved",
       stale["decision"] == "reject" and stale["checks"]["role_view_fresh_for_risk"] == "unproved",
       stale["checks"]["role_view_fresh_for_risk"])

# T18 compensation that omits the audit chain is unproved; the chain does not prove the rail paid
p18 = B.P(40000, "t-comp")
missing = B.pack("req-t18", p18, B.B.POL_ACTING, [B.staff("ap-t18", "req-t18", p18)],
                 roles(["staff-a"], vid="rv-t18"), "medium", "sess-t18",
                 compensation={"audit_chain_ref": "ab" * 32, "original_request_id": "req-original"})
missing["org_view"]["audit_chain"] = None
g18 = one(missing)
report("T18 compensation without an audit chain is unproved",
       g18["decision"] == "reject" and g18["checks"]["compensation_audit_chain"] == "unproved",
       g18["checks"]["compensation_audit_chain"])

# T19 a recurring job keeps the first iteration when the approver has left
job = Verifier(FX, profile="v4.1")
first_job = B.P(40000, "t-job-1")
left_job = B.P(40000, "t-job-2")
s1 = job.evaluate(B.pack("req-t19-a", first_job, B.B.POL_ACTING, [B.staff("ap-t19-a", "req-t19-a", first_job)],
                         roles(["staff-a"], vid="rv-t19-a"), "medium", "sess-t19",
                         recurrence={"job_id": "job-t19", "iteration": 1}))
s2 = job.evaluate(B.pack("req-t19-b", left_job, B.B.POL_ACTING, [B.staff("ap-t19-b", "req-t19-b", left_job)],
                         roles(["staff-a"], {"staff-a": "left"}, vid="rv-t19-b"), "medium", "sess-t19",
                         recurrence={"job_id": "job-t19", "iteration": 2}))
report("T19 iteration 1 stays executed after offboarding rejects iteration 2",
       s1["decision"] == "accept" and s2["decision"] == "reject"
       and s2["checks"]["recurrence_still_authorized"] == "false"
       and [e["step"] for e in job.executed] == [1] and job.spent.get("root-1", 0) == 40000,
       [e["step"] for e in job.executed])

# T20 risk_classification removed fails closed; a low-band auto approval still needs the schedule
p20 = B.P(500, "t-auto")
auto = one(B.pack("req-t20", p20, B.B.POL_ACTING, [], roles(["staff-a"], vid="rv-t20"), "low", "sess-t20"))
stripped_class = B.pack("req-t20b", p20, B.B.POL_ACTING, [], roles(["staff-a"], vid="rv-t20b"), "low", "sess-t20")
del stripped_class["org_view"]["risk_classification"]
g20 = one(stripped_class)
report("T20 low-band auto accepts; classification removed is unproved",
       auto["decision"] == "accept" and auto["checks"]["approval_quorum_met"] == "proved"
       and g20["decision"] == "reject" and g20["checks"]["risk_tier_authorized"] == "unproved",
       (auto["decision"], g20["checks"]["risk_tier_authorized"]))

print("\n%d/%d tamper tests passed" % (sum(results), len(results)))
sys.exit(0 if results and all(results) else 1)
