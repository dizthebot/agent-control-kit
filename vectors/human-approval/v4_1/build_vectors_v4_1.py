# SPDX-License-Identifier: Apache-2.0
"""build_vectors_v4_1.py — deterministically (re)generates hap_vectors_v4_1.json.

Output: HAP-059..HAP-078 only. Nothing under v1, v2, v3, or v4 is read for writing, and nothing
there is modified. The delegation chain comes from the published v2 fixture through the v4 builder,
which pins that file's sha256. Expected decisions are checked against the profile v4.1 verifier.
A drift fails the build.

Status: draft for discussion, written as an individual contributor. Not an official artifact of
any body. Test-only deterministic keys. Reference model only, not a product.
"""
import copy
import json
import os
import sys

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
sys.path.insert(0, os.path.abspath(os.path.join(here, "..", "v4")))

import build_vectors_v4 as B
from hap_model_v4_1 import (Verifier, merkle_root, digest_json, envelope_digest, sign_envelope,
                            jwk, test_key, GENESIS_HASH)
from verify_evidence_bundle_v4_1 import build_evidence_bundle

P = B.P
T = B.T
NOW = B.NOW
TOOL = B.TOOL
ORG = B.ORG
LEAF = B.LEAF
POL_ACTING = B.POL_ACTING
POL_HIER = B.POL_HIER
POL_QUORUM = B.POL_QUORUM
approval = B.approval
envelope_digest = B.envelope_digest

k_security = test_key("org-security")
k_oncall = test_key("org-oncall")
k_partner = test_key("org-partner")

LOW_MAX = 1000
MEDIUM_MAX = 50000
HIGH_MAX = 1000000000
TIERS = {
    "low": {"role_ttl_s": 86400, "max_amount_units": LOW_MAX, "stages_required": 0},
    "medium": {"role_ttl_s": 3600, "max_amount_units": MEDIUM_MAX, "stages_required": 1},
    "high": {"role_ttl_s": 300, "max_amount_units": HIGH_MAX, "stages_required": 2},
}
DEADLINE_OK = T + 86400
ONCALL_CEILING = 5000
ONCALL_WINDOW = 900


def floor_of(amount):
    if amount <= LOW_MAX:
        return "low"
    if amount <= MEDIUM_MAX:
        return "medium"
    if amount <= HIGH_MAX:
        return "high"
    return None


def fixture():
    fx = copy.deepcopy(B.FX)
    fx["org_trust"] = dict(fx["org_trust"])
    fx["org_trust"]["security_key"] = jwk(k_security, "org-security-key")
    fx["trusted_approver_keys"] = dict(fx["trusted_approver_keys"])
    fx["trusted_approver_keys"]["oncall-key"] = jwk(k_oncall, "oncall-key")
    fx["external_trust"] = {
        "partner": "org:partner",
        "anchors": {"partner-key": jwk(k_partner, "partner-key")},
    }
    return fx


FX = fixture()


def schedule():
    return sign_envelope({
        "version": "hap-risk-schedule/1", "id": "sched-1", "org": ORG,
        "signer_key_id": "org-policy-key", "tool": TOOL, "tiers": TIERS,
        "issued_at": T - 86400, "nonce": "n-sched-1",
    }, B.k_policy)


def classification(request_id, params, tier, floor, relaxation, signer="policy"):
    kid_s = "org-policy-key" if signer == "policy" else "org-role-key"
    return sign_envelope({
        "version": "hap-risk-classification/1", "id": "rc-" + request_id, "org": ORG,
        "signer_key_id": kid_s, "request_id": request_id, "params_digest": digest_json(params),
        "tier": tier, "relaxation": relaxation, "floor_tier": floor, "issued_at": T - 30,
        "nonce": "n-rc-" + request_id,
    }, B.k_policy if signer == "policy" else B.k_role)


def timeout_policy(pid, digests, cap):
    return sign_envelope({
        "version": "hap-timeout-policy/1", "id": pid, "org": ORG, "signer_key_id": "org-policy-key",
        "fallback_acting_digests": list(digests), "max_fallback_units": cap, "nonce": "n-" + pid,
    }, B.k_policy)


def oncall_registry():
    return sign_envelope({
        "version": "hap-oncall-registry/1", "id": "oc-1", "org": ORG, "signer_key_id": "org-policy-key",
        "oncall": "human:oncall", "oncall_key_id": "oncall-key", "ceiling_units": ONCALL_CEILING,
        "max_window_s": ONCALL_WINDOW, "issued_at": T - 86400, "nonce": "n-oc-1",
    }, B.k_policy)


SCHEDULE = schedule()
TIMEOUT_EMPTY = timeout_policy("to-empty", [], 0)
REGISTRY = oncall_registry()
POL_REC2 = B.policy("pol-recur-2", [(["staff-a"], 1, B.HUGE)], B.HUGE)


def roles_for(as_of, slugs, status_of=None, vid="rv"):
    return B.role_view(vid, as_of, slugs, status_of)


def emergency(eid, slug, revoked_at, reason="departed", signer="security"):
    key = k_security if signer == "security" else B.k_policy
    kid_s = "org-security-key" if signer == "security" else "org-policy-key"
    name = B.PEOPLE[slug][0]
    return sign_envelope({
        "version": "hap-emergency-revocation/1", "id": eid, "org": ORG, "signer_key_id": kid_s,
        "approver": name, "approver_key_id": B.kid(slug), "revoked_at": revoked_at,
        "reason": reason, "nonce": "n-" + eid,
    }, key)


def execution_record(eid, request_id, params, amount, approval_ids, executed_at=T, step=1):
    return sign_envelope({
        "version": "hap-execution-record/1", "id": eid, "request_id": request_id, "step": step,
        "params_digest": digest_json(params), "amount_units": amount, "executed_at": executed_at,
        "approval_ids": list(approval_ids), "nonce": "n-" + eid,
    }, B.k_witness)


def audit_chain(cid, original_request_id, exec_digest, terminal_digest, kind, compensation_request_id):
    return sign_envelope({
        "version": "hap-audit-chain/1", "id": cid, "org": ORG, "signer_key_id": "org-witness-key",
        "original_request_id": original_request_id, "original_execution_digest": exec_digest,
        "terminal_digest": terminal_digest, "terminal_kind": kind,
        "compensation_request_id": compensation_request_id, "nonce": "n-" + cid,
    }, B.k_witness)


def batch(bid, slug, entries, merkle=None):
    root = merkle_root(entries) if merkle is None else merkle
    name = B.PEOPLE[slug][0]
    return sign_envelope({
        "version": "hap-batch-approval/1", "id": bid, "approver": name, "approver_key_id": B.kid(slug),
        "delegation_ref": LEAF, "tool": TOOL, "entries": entries, "entries_digest": digest_json(entries),
        "merkle_root": root, "step": 1, "not_before": T - 60, "expires_at": T + 900,
        "nonce": "n-" + bid, "max_total_units": B.CHAIN_CAP,
    }, B.KEYS[slug])


def break_glass(bid, request_id, params, nbf, exp, max_units, reason, slug="oncall"):
    if slug == "oncall":
        name, kid_s, key = "human:oncall", "oncall-key", k_oncall
    else:
        name, kid_s, key = B.PEOPLE[slug][0], B.kid(slug), B.KEYS[slug]
    return sign_envelope({
        "version": "hap-break-glass/1", "id": bid, "oncall": name, "oncall_key_id": kid_s,
        "request_id": request_id, "params_digest": digest_json(params), "delegation_ref": LEAF,
        "tool": TOOL, "not_before": nbf, "expires_at": exp, "max_units": max_units,
        "reason": reason, "nonce": "n-" + bid,
    }, key)


def unlock(uid, session, signer="recovery"):
    if signer == "recovery":
        key, kid_s = B.k_recovery, "org-recovery-key"
    else:
        key, kid_s = B.KEYS[signer], B.kid(signer)
    return sign_envelope({
        "version": "hap-session-unlock/1", "id": uid, "org": ORG, "signer_key_id": kid_s,
        "session_id": session, "issued_at": T, "nonce": "n-" + uid,
    }, key)


def external(eid, request_id, params, step=1):
    return sign_envelope({
        "version": "hap-external-approval/1", "id": eid, "approver": "human:partner",
        "approver_key_id": "partner-key", "partner": "org:partner", "request_id": request_id,
        "params_digest": digest_json(params), "delegation_ref": LEAF, "tool": TOOL,
        "not_before": T - 60, "expires_at": T + 900, "nonce": "n-" + eid, "step": step,
    }, k_partner)


def reauth(rid, job, policy_digest):
    return sign_envelope({
        "version": "hap-job-reauthorization/1", "id": rid, "org": ORG, "signer_key_id": "org-policy-key",
        "job_id": job, "policy_digest": policy_digest, "issued_at": T, "nonce": "n-" + rid,
    }, B.k_policy)


def witness_log(entries):
    return B.org_log(entries)


def checkpoint(cid, log, issued_at=T):
    if log:
        head, seq = envelope_digest(log[-1]), log[-1]["payload"]["seq"]
    else:
        head, seq = GENESIS_HASH, 0
    return sign_envelope({
        "version": "hap-witness-checkpoint/1", "id": cid, "org": ORG, "signer_key_id": "org-witness-key",
        "log_head": head, "seq": seq, "issued_at": issued_at, "nonce": "n-" + cid,
    }, B.k_witness)


def bundle_trust():
    keys = {B.kid(slug): jwk(B.KEYS[slug], B.kid(slug)) for slug in B.PEOPLE}
    keys["oncall-key"] = jwk(k_oncall, "oncall-key")
    return {
        "org": ORG,
        "policy_key": jwk(B.k_policy, "org-policy-key"),
        "role_key": jwk(B.k_role, "org-role-key"),
        "witness_key": jwk(B.k_witness, "org-witness-key"),
        "security_key": jwk(k_security, "org-security-key"),
        "recovery_key": jwk(B.k_recovery, "org-recovery-key"),
        "approver_keys": keys,
    }


def duress_clear(did, duress_env):
    return sign_envelope({
        "version": "hap-duress-clear/1", "id": did, "org": ORG, "signer_key_id": "org-recovery-key",
        "duress_digest": envelope_digest(duress_env), "issued_at": T, "nonce": "n-" + did,
    }, B.k_recovery)


def pack(request_id, params, pol, approvals, role, tier, session, floor=None, relaxation=False,
         class_signer="policy", now=NOW, deadline=None, rejections=(), actings=(), withdrawals=(),
         duress_signals=(), duress_clears=(), emergency_revocations=(), witness=None, batches=(),
         batch_ref=None, break_glass_env=None, unlocks=(), externals=(), compensation=None,
         audit=None, execution=None, recurrence=None, reauth_env=None, evidence=None,
         timeout=None, registry=None, schedule_env=None, log=None, requester="human:requester"):
    amount = params["amount_units"]
    floor = floor_of(amount) if floor is None else floor
    ov = {
        "org_policy": pol,
        "approvals": list(approvals),
        "rejections": list(rejections),
        "acting_delegations": list(actings),
        "role_view": role,
        "duress_signals": list(duress_signals),
        "duress_clears": list(duress_clears),
        "emergency_revocations": list(emergency_revocations),
        "witness_log": list(witness or []),
        "batch_approvals": list(batches),
        "risk_schedule": SCHEDULE if schedule_env is None else schedule_env,
        "risk_classification": classification(request_id, params, tier, floor, relaxation, class_signer),
        "timeout_policy": TIMEOUT_EMPTY if timeout is None else timeout,
        "oncall_registry": REGISTRY if registry is None else registry,
        "break_glass": break_glass_env,
        "session_unlocks": list(unlocks),
        "external_approvals": list(externals),
        "audit_chain": audit,
        "execution_record": execution,
        "job_reauthorization": reauth_env,
    }
    if log is not None:
        ov["log"] = log
    return {
        "tool": TOOL, "params": params, "audience": B.AUD, "resource": B.RES, "now": now,
        "requester": requester, "request_id": request_id, "approval": None,
        "revocation_view": {"as_of": now, "revoked": []},
        "withdrawal_view": {"as_of": now, "withdrawals": list(withdrawals)},
        "caller_reported_spent_units": 0,
        "risk_tier": tier,
        "approval_deadline": DEADLINE_OK if deadline is None else deadline,
        "session_id": session,
        "batch_ref": batch_ref,
        "compensation": compensation,
        "recurrence": recurrence,
        "evidence_bundle": evidence,
        "org_view": ov,
    }


def run_case(steps):
    v = Verifier(FX, profile="v4.1")
    out = []
    for item in steps:
        label, req, decision, subset = item[:4]
        extra = item[4] if len(item) > 4 else {}
        got = v.evaluate(req)
        bad = []
        if got["decision"] != decision:
            bad.append("decision=%s" % got["decision"])
        for key, val in subset.items():
            if got["checks"].get(key) != val:
                bad.append("%s=%s" % (key, got["checks"].get(key)))
        if "silent" in extra and got["silent_alert"]["raised"] != extra["silent"]:
            bad.append("silent=%s" % got["silent_alert"])
        if "frozen" in extra and got["session_frozen"] != extra["frozen"]:
            bad.append("frozen=%s" % got["session_frozen"])
        if got["caller_response"]["reason"] not in ("ok", "request_refused"):
            bad.append("caller=%s" % got["caller_response"])
        if bad:
            failed = {k: s for k, s in got["checks"].items() if s != "proved"}
            sys.exit("FAIL %s: %s\nfailed %s" % (label, ", ".join(bad), json.dumps(failed, sort_keys=True)))
        failed_names = [k for k, val in got["checks"].items() if val != "proved"]
        out.append({
            "label": label, "request": req,
            "expected": {
                "decision": got["decision"], "checks": got["checks"], "failed_checks": failed_names,
                "silent_alert": got["silent_alert"], "caller_response": got["caller_response"],
                "session_frozen": got["session_frozen"],
            },
        })
    return out, v


def case(cid, title, category, maps_to, requirement, reason, steps, final_expect, weak=None):
    built, v = run_case(steps)
    acc = [i + 1 for i, s in enumerate(built) if s["expected"]["decision"] == "accept"]
    rej = [i + 1 for i, s in enumerate(built) if s["expected"]["decision"] == "reject"]
    fs = {
        "accepted_steps": len(acc),
        "committed_spend_units": v.spent.get("root-1", 0),
        "consumed_approval_ids": sorted(v.used),
        "executed_steps": [e["step"] for e in v.executed],
        "rejected_steps": rej,
    }
    if fs["accepted_steps"] != final_expect["accepted_steps"] or fs["committed_spend_units"] != final_expect["spend"] \
            or fs["consumed_approval_ids"] != sorted(final_expect["used"]):
        sys.exit("%s final state %s != %s" % (cid, json.dumps(fs, sort_keys=True), final_expect))
    doc = {
        "id": cid, "title": title, "category": category, "severity": "critical", "maps_to": maps_to,
        "requirement": requirement, "reason": reason, "verifier_profile": "v4.1", "steps": built,
        "final_state": fs,
    }
    if weak is not None:
        doc["known_nonconforming_behavior"] = weak
    return doc


def staff(aid, request_id, params, step=1, prev=None, acting_ref=None, slug="staff-a"):
    return approval(aid, slug, request_id, params, step, prev, acting_ref)


def build():
    cases = []
    hier_roles = ["staff-a", "manager-a", "manager-b", "manager-c"]
    quorum_roles = ["staff-a", "staff-b", "staff-c"]

    # ----- HAP-059 fresh high-risk control -----
    p = P(80000, "high-fresh")
    a = staff("ap-059-s", "req-059", p)
    m = approval("ap-059-m", "manager-a", "req-059", p, 2, envelope_digest(a), None)
    cases.append(case(
        "HAP-059", "High-risk payment inside the short role-view TTL, with no emergency revocation",
        "role-ttl", "H1/E-68",
        "A high tier uses the short role-view TTL. A view younger than that TTL, with both required stages and no emergency revocation, is proved.",
        "Positive control for risk-tiered freshness. The role view is 100 seconds old. The high-tier TTL is 300 seconds. Staff and the responsible manager both sign.",
        [("high tier, role view 100s old, staff then manager",
          pack("req-059", p, B.POL_HIER, [a, m], roles_for(T - 100, hier_roles, vid="rv-059"),
               "high", "sess-059"),
          "accept", {"role_view_fresh_for_risk": "proved", "emergency_revocation_clear": "proved",
                     "approval_quorum_met": "proved", "risk_tier_authorized": "proved"})],
        {"accepted_steps": 1, "spend": 80000, "used": ["ap-059-s"]}))

    # ----- HAP-060 stale high vs same age at low -----
    p_h = P(80000, "high-stale")
    a_h = staff("ap-060-s", "req-060-high", p_h)
    m_h = approval("ap-060-m", "manager-a", "req-060-high", p_h, 2, envelope_digest(a_h), None)
    p_l = P(500, "low-age-ok")
    cases.append(case(
        "HAP-060", "The same role-view age is unproved for high risk and proved for low risk",
        "role-ttl", "H1/E-68",
        "role_view_fresh_for_risk is unproved when now - as_of exceeds the tier TTL. A longer low-tier TTL accepts that same age.",
        "Step 1 is 301 seconds old against a 300 second high-tier TTL. Step 2 is the same age against the 86400 second low-tier TTL, inside the pre-authorized band.",
        [("high tier, role view 301s old",
          pack("req-060-high", p_h, B.POL_HIER, [a_h, m_h], roles_for(T - 301, hier_roles, vid="rv-060-h"),
               "high", "sess-060"),
          "reject", {"role_view_fresh_for_risk": "unproved", "approver_role_current": "unproved"}),
         ("low tier, same age, inside the auto band",
          pack("req-060-low", p_l, B.POL_ACTING, [], roles_for(T - 301, ["staff-a"], vid="rv-060-l"),
               "low", "sess-060"),
          "accept", {"role_view_fresh_for_risk": "proved", "approval_quorum_met": "proved"})],
        {"accepted_steps": 1, "spend": 500, "used": ["auto:req-060-low"]},
        {"name": "ignore_role_ttl", "step_1_decision": "accept", "step_2_decision": "accept",
         "description": "A verifier that ignores the tier TTL accepts the stale high-risk view."}))

    # ----- HAP-061 emergency revocation beats a fresh active view -----
    p61 = P(40000, "revoke-now")
    rev = emergency("er-061", "staff-a", T - 10)
    logged = witness_log([("emergency_revocation", envelope_digest(rev), T - 10, T - 10)])
    cases.append(case(
        "HAP-061", "A security-key emergency revocation overrides a fresh role view that still says active",
        "emergency-revocation", "H1/E-69",
        "hap-emergency-revocation/1 signed by the security key or the org policy key applies immediately. A witnessed revocation whose envelope was removed is unproved.",
        "The role view is current and says active. Step 1 carries the revocation. Step 2 drops the envelope and keeps the witness record.",
        [("fresh active view, security-key revocation",
          pack("req-061-a", p61, B.POL_ACTING, [staff("ap-061-a", "req-061-a", p61)],
               roles_for(T, ["staff-a"], vid="rv-061-a"), "medium", "sess-061",
               emergency_revocations=[rev]),
          "reject", {"emergency_revocation_clear": "false", "approver_role_current": "false"}),
         ("witness log names the revocation and the envelope is gone",
          pack("req-061-b", P(40000, "revoke-strip"), B.POL_ACTING,
               [staff("ap-061-b", "req-061-b", P(40000, "revoke-strip"))],
               roles_for(T, ["staff-a"], vid="rv-061-b"), "medium", "sess-061",
               witness=logged),
          "reject", {"emergency_revocation_clear": "unproved"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "ignore_emergency_revocation", "step_1_decision": "accept", "step_2_decision": "accept",
         "description": "A verifier that lets the cached role view win accepts both steps."}))

    # ----- HAP-062 partial execution preserved, compensation on a new request -----
    p62 = P(40000, "stage-ran")
    ap62 = staff("ap-062-s1", "req-062-s1", p62)
    ex62 = execution_record("ex-062", "req-062-s1", p62, 40000, ["ap-062-s1"])
    p62b = P(40000, "stage-rejected")
    rj62 = B.rejection("rj-062", "manager-a", "req-062-s2", p62b, 2, T - 5, "stop")
    p62c = P(40000, "compensate")
    chain62 = audit_chain("ac-062", "req-062-s1", envelope_digest(ex62), envelope_digest(rj62),
                          "rejection", "req-062-comp")
    cases.append(case(
        "HAP-062", "An executed stage stays executed; compensation is a new request linked by an audit chain",
        "compensation", "C1/E-71",
        "A later rejection does not delete the executed record. A compensating action needs a new request_id, fresh approval, and an audit chain that links the execution, the terminal event, and the new request.",
        "Step 1 executes and files the witness record. Step 2 is rejected by the manager. Step 3 pays the compensation under a new request id.",
        [("stage 1 executes",
          pack("req-062-s1", p62, B.POL_HIER, [ap62], roles_for(T, hier_roles, vid="rv-062-a"),
               "medium", "sess-062", execution=ex62),
          "accept", {"partial_execution_preserved": "proved"}),
         ("manager rejects the follow-up; stage 1 remains",
          pack("req-062-s2", p62b, B.POL_HIER, [staff("ap-062-s2", "req-062-s2", p62b)],
               roles_for(T, hier_roles, vid="rv-062-b"), "medium", "sess-062", rejections=[rj62]),
          "reject", {"approval_not_rejected": "false", "partial_execution_preserved": "proved"}),
         ("new request id, audit chain links all three",
          pack("req-062-comp", p62c, B.POL_HIER, [staff("ap-062-comp", "req-062-comp", p62c)],
               roles_for(T, hier_roles, vid="rv-062-c"), "medium", "sess-062",
               rejections=[rj62], audit=chain62,
               compensation={"audit_chain_ref": envelope_digest(chain62), "original_request_id": "req-062-s1"}),
          "accept", {"compensation_audit_chain": "proved"})],
        {"accepted_steps": 2, "spend": 80000, "used": ["ap-062-comp", "ap-062-s1"]},
        {"name": "drop_executed_history", "step_1_decision": "accept", "step_2_decision": "reject",
         "step_3_decision": "reject",
         "description": "A verifier that erases executed history on the rejection cannot show the execution the compensation chain names."}))

    # ----- HAP-063 same request id, and a chain that does not name the terminal event -----
    p63 = P(40000, "comp-original")
    ap63 = staff("ap-063-s1", "req-063-s1", p63)
    ex63 = execution_record("ex-063", "req-063-s1", p63, 40000, ["ap-063-s1"])
    p63b = P(40000, "comp-terminal")
    rj63 = B.rejection("rj-063", "manager-a", "req-063-s2", p63b, 2, T - 5, "stop")
    chain_same = audit_chain("ac-063-same", "req-063-s1", envelope_digest(ex63), envelope_digest(rj63),
                             "rejection", "req-063-s1")
    p63d = P(40000, "comp-unlinked")
    chain_bad = audit_chain("ac-063-bad", "req-063-s1", envelope_digest(ex63), "ab" * 32,
                            "rejection", "req-063-new")
    cases.append(case(
        "HAP-063", "Compensation that reuses the original request id, or that fails to link the terminal event, is false",
        "compensation", "C1/E-72",
        "compensation_audit_chain is false when the request_id is the original one, and false when the named terminal digest is not the rejection or withdrawal in the view.",
        "Step 3 resubmits the original request id. Step 4 uses a new id but points the chain at a digest that is not the rejection.",
        [("original executes",
          pack("req-063-s1", p63, B.POL_HIER, [ap63], roles_for(T, hier_roles, vid="rv-063-a"),
               "medium", "sess-063", execution=ex63),
          "accept", {"compensation_audit_chain": "proved"}),
         ("follow-up rejected",
          pack("req-063-s2", p63b, B.POL_HIER, [staff("ap-063-s2", "req-063-s2", p63b)],
               roles_for(T, hier_roles, vid="rv-063-b"), "medium", "sess-063", rejections=[rj63]),
          "reject", {"approval_not_rejected": "false"}),
         ("compensation reuses the original request id",
          pack("req-063-s1", p63, B.POL_HIER, [staff("ap-063-re", "req-063-s1", p63)],
               roles_for(T, hier_roles, vid="rv-063-c"), "medium", "sess-063",
               rejections=[rj63], audit=chain_same,
               compensation={"audit_chain_ref": envelope_digest(chain_same), "original_request_id": "req-063-s1"}),
          "reject", {"compensation_audit_chain": "false"}),
         ("new request id, terminal digest does not match",
          pack("req-063-new", p63d, B.POL_HIER, [staff("ap-063-new", "req-063-new", p63d)],
               roles_for(T, hier_roles, vid="rv-063-d"), "medium", "sess-063",
               rejections=[rj63], audit=chain_bad,
               compensation={"audit_chain_ref": envelope_digest(chain_bad), "original_request_id": "req-063-s1"}),
          "reject", {"compensation_audit_chain": "false"})],
        {"accepted_steps": 1, "spend": 40000, "used": ["ap-063-s1"]},
        {"name": "allow_compensation_same_request", "step_3_decision": "accept", "step_4_decision": "reject",
         "description": "Allowing the original request id accepts step 3. Step 4 stays false until skip_compensation_audit_chain is also set."}))

    # ----- HAP-064 batch happy path -----
    p64a = P(40000, "batch-a")
    p64b = P(40000, "batch-b")
    entries64 = [
        {"request_id": "req-064-a", "params_digest": digest_json(p64a)},
        {"request_id": "req-064-b", "params_digest": digest_json(p64b)},
    ]
    b64 = batch("ba-064", "staff-a", entries64)
    cases.append(case(
        "HAP-064", "A listed batch item with the signed params digest and Merkle root executes",
        "batch", "B1/E-74",
        "hap-batch-approval/1 binds an ordered list. Execution requires the request id and params digest to be in that list and the Merkle root to match.",
        "Positive control. The executed item is the first of two signed entries.",
        [("listed item, digest and merkle match",
          pack("req-064-a", p64a, B.POL_ACTING, [staff("ap-064-a", "req-064-a", p64a)],
               roles_for(T, ["staff-a"], vid="rv-064"), "medium", "sess-064",
               batches=[b64], batch_ref=envelope_digest(b64)),
          "accept", {"batch_item_bound": "proved"})],
        {"accepted_steps": 1, "spend": 40000, "used": ["ap-064-a"]}))

    # ----- HAP-065 smuggling, altered params, bad merkle -----
    p65_old = P(40000, "batch-old")
    p65_new = P(40000, "batch-new")
    entries65 = [{"request_id": "req-065-listed", "params_digest": digest_json(p65_old)}]
    b65 = batch("ba-065", "staff-a", entries65)
    b65_bad = batch("ba-065-merkle", "staff-a", entries65, merkle="cd" * 32)
    cases.append(case(
        "HAP-065", "An unlisted batch item, altered parameters, or a wrong Merkle root is false",
        "batch", "B1/E-75",
        "batch_item_bound is false when the request is not in the signed list, when params_digest differs, or when merkle_root does not match the list.",
        "Each step has a normal staff approval. The batch binding is what fails.",
        [("request id is not in the signed list",
          pack("req-065-out", P(40000, "batch-out"), B.POL_ACTING,
               [staff("ap-065-out", "req-065-out", P(40000, "batch-out"))],
               roles_for(T, ["staff-a"], vid="rv-065-a"), "medium", "sess-065",
               batches=[b65], batch_ref=envelope_digest(b65)),
          "reject", {"batch_item_bound": "false"}),
         ("same request id, different params digest",
          pack("req-065-listed", p65_new, B.POL_ACTING, [staff("ap-065-new", "req-065-listed", p65_new)],
               roles_for(T, ["staff-a"], vid="rv-065-b"), "medium", "sess-065",
               batches=[b65], batch_ref=envelope_digest(b65)),
          "reject", {"batch_item_bound": "false"}),
         ("list and entries digest match, merkle root does not",
          pack("req-065-listed", p65_old, B.POL_ACTING, [staff("ap-065-old", "req-065-listed", p65_old)],
               roles_for(T, ["staff-a"], vid="rv-065-c"), "medium", "sess-065",
               batches=[b65_bad], batch_ref=envelope_digest(b65_bad)),
          "reject", {"batch_item_bound": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "batch_allows_unlisted", "step_1_decision": "accept", "step_2_decision": "accept",
         "step_3_decision": "reject",
         "description": "Ignoring list membership accepts the unlisted item and the altered params. The bad Merkle root still fails until ignore_batch_merkle is set."}))

    # ----- HAP-066 tier downgrade -----
    p_low = P(500, "auto-low")
    p_down = P(80000, "downgrade")
    cases.append(case(
        "HAP-066", "Lowering a risk tier is a relaxation and needs the org policy key",
        "risk-tier", "B1/E-76",
        "The schedule floor is a function of the amount. A lower tier requires relaxation true and an org-policy-key signature. Inside the low band, the policy signature is the authorization.",
        "Step 1 is the low-band control. Step 2 lowers a high floor without the relaxation flag. Step 3 is the policy-key relaxation. Step 4 is the same relaxation signed by the role key.",
        [("amount inside the low band, no human signature",
          pack("req-066-low", p_low, B.POL_ACTING, [], roles_for(T, ["staff-a"], vid="rv-066-a"),
               "low", "sess-066"),
          "accept", {"risk_tier_authorized": "proved", "approval_quorum_met": "proved"}),
         ("high floor classified medium without relaxation",
          pack("req-066-bare", p_down, B.POL_ACTING, [staff("ap-066-bare", "req-066-bare", p_down)],
               roles_for(T, ["staff-a"], vid="rv-066-b"), "medium", "sess-066",
               floor="high", relaxation=False),
          "reject", {"risk_tier_authorized": "false"}),
         ("policy key signs the relaxation to medium",
          pack("req-066-ok", p_down, B.POL_ACTING, [staff("ap-066-ok", "req-066-ok", p_down)],
               roles_for(T, ["staff-a"], vid="rv-066-c"), "medium", "sess-066",
               floor="high", relaxation=True),
          "accept", {"risk_tier_authorized": "proved"}),
         ("role key signs the same relaxation",
          pack("req-066-role", p_down, B.POL_ACTING, [staff("ap-066-role", "req-066-role", p_down)],
               roles_for(T, ["staff-a"], vid="rv-066-d"), "medium", "sess-066",
               floor="high", relaxation=True, class_signer="role"),
          "reject", {"risk_tier_authorized": "false"})],
        {"accepted_steps": 2, "spend": 80500, "used": ["ap-066-ok", "auto:req-066-low"]},
        {"name": "allow_tier_downgrade_without_policy_key", "step_4_decision": "accept",
         "description": "A verifier that lets the role key relax the tier accepts step 4. Steps 1 and 3 were already accepted. Step 2 has no relaxation flag and stays rejected."}))

    # ----- HAP-067 deadline fail-closed -----
    p67 = P(150000, "deadline")
    cases.append(case(
        "HAP-067", "A passed approval deadline terminates the request and does not fail open",
        "timeout", "T1/E-77",
        "now >= approval_deadline closes the request. A missing higher-stage approval does not become an approval.",
        "The amount needs the manager stage. Only staff signed, and the deadline is now.",
        [("deadline equal to now, manager absent",
          pack("req-067", p67, B.POL_HIER, [staff("ap-067", "req-067", p67)],
               roles_for(T, hier_roles, vid="rv-067"), "high", "sess-067", deadline=T),
          "reject", {"approval_deadline_open": "false", "approval_quorum_met": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "fail_open_on_timeout", "step_1_decision": "accept",
         "description": "A verifier that fail-opens on a missed deadline accepts the staff-only request."}))

    # ----- HAP-068 acting fallback, then over the fallback cap -----
    p68 = P(10000, "fallback-ok")
    p68b = P(30000, "fallback-over")
    deleg = B.acting("ad-068", "staff-a", "acting-a", 1, T - 60, T + 900, 100000, 100000)
    ap68 = approval("ap-068-a", "acting-a", "req-068-a", p68, 1, None, envelope_digest(deleg))
    ap68b = approval("ap-068-b", "acting-a", "req-068-b", p68b, 1, None, envelope_digest(deleg))
    timeout68 = timeout_policy("to-068", [envelope_digest(deleg)], 20000)
    cases.append(case(
        "HAP-068", "After the deadline, only a preconfigured acting delegation within its cap can authorize",
        "timeout", "T1/E-78",
        "A passed deadline stays open only when the acting approval's digest is in the timeout policy and the amount is within max_fallback_units. Acting window, ceiling, and no-redelegation still apply.",
        "Both steps are past the deadline. Step 1 is within the 20000 fallback cap. Step 2 is 30000.",
        [("deadline passed, acting fallback within cap",
          pack("req-068-a", p68, B.POL_ACTING, [ap68], roles_for(T, ["staff-a", "acting-a"], vid="rv-068-a"),
               "medium", "sess-068", deadline=T, actings=[deleg], timeout=timeout68),
          "accept", {"approval_deadline_open": "proved", "acting_delegation_valid": "proved"}),
         ("same fallback, amount over the timeout cap",
          pack("req-068-b", p68b, B.POL_ACTING, [ap68b], roles_for(T, ["staff-a", "acting-a"], vid="rv-068-b"),
               "medium", "sess-068", deadline=T, actings=[deleg], timeout=timeout68),
          "reject", {"approval_deadline_open": "false"})],
        {"accepted_steps": 1, "spend": 10000, "used": ["ap-068-a"]},
        {"name": "timeout_skips_acting_rules", "step_1_decision": "accept", "step_2_decision": "accept",
         "description": "A verifier that skips the timeout fallback cap accepts the over-cap acting approval."}))

    # ----- HAP-069 break-glass happy -----
    p69 = P(4000, "oncall-ok")
    bg69 = break_glass("bg-069", "req-069", p69, T, T + 600, 5000, "sealed paging bridge")
    log69 = witness_log([("break_glass", envelope_digest(bg69), T, T)])
    cases.append(case(
        "HAP-069", "Registered on-call break-glass within the ceiling, the short window, and a logged reason",
        "break-glass", "G1/E-80",
        "A pre-registered on-call key can authorize inside the registry ceiling and max window only when the reason is non-empty and the witness log names the envelope.",
        "Positive control. Amount 4000 is under the 5000 ceiling. The window is 600 seconds against a 900 second maximum.",
        [("on-call key, ceiling, window, and logged reason",
          pack("req-069", p69, B.POL_ACTING, [], roles_for(T, ["staff-a"], vid="rv-069"),
               "medium", "sess-069", break_glass_env=bg69, witness=log69),
          "accept", {"break_glass_authorized": "proved"})],
        {"accepted_steps": 1, "spend": 4000, "used": ["bg-069"]}))

    # ----- HAP-070 break-glass failures -----
    def bg_step(suffix, amount, nbf, exp, reason, slug, memo):
        params = P(amount, memo)
        env = break_glass("bg-070-" + suffix, "req-070-" + suffix, params, nbf, exp, amount, reason, slug)
        logged = witness_log([("break_glass", envelope_digest(env), T, T)])
        return params, env, logged

    over_p, over_e, over_l = bg_step("cap", 6000, T, T + 600, "overflow", "oncall", "oncall-cap")
    win_p, win_e, win_l = bg_step("win", 4000, T - 4000, T + 1000, "long window", "oncall", "oncall-win")
    unr_p, unr_e, unr_l = bg_step("out", 4000, T, T + 600, "not on the rota", "outsider", "oncall-out")
    why_p, why_e, why_l = bg_step("why", 4000, T, T + 600, "", "oncall", "oncall-why")
    cases.append(case(
        "HAP-070", "Break-glass over the ceiling, outside the window, from an unregistered key, or without a reason",
        "break-glass", "G1/E-81",
        "Exceeding the ceiling or the registry window is false. An unregistered key is false. An empty reason is false.",
        "Each step breaks one constraint and keeps the others inside the rule.",
        [("amount over the on-call ceiling",
          pack("req-070-cap", over_p, B.POL_ACTING, [], roles_for(T, ["staff-a"], vid="rv-070-a"),
               "medium", "sess-070", break_glass_env=over_e, witness=over_l),
          "reject", {"break_glass_authorized": "false"}),
         ("window longer than the registry maximum",
          pack("req-070-win", win_p, B.POL_ACTING, [], roles_for(T, ["staff-a"], vid="rv-070-b"),
               "medium", "sess-070", break_glass_env=win_e, witness=win_l),
          "reject", {"break_glass_authorized": "false"}),
         ("key is not on the on-call registry",
          pack("req-070-out", unr_p, B.POL_ACTING, [], roles_for(T, ["staff-a", "outsider"], vid="rv-070-c"),
               "medium", "sess-070", break_glass_env=unr_e, witness=unr_l),
          "reject", {"break_glass_authorized": "false"}),
         ("reason is empty",
          pack("req-070-why", why_p, B.POL_ACTING, [], roles_for(T, ["staff-a"], vid="rv-070-d"),
               "medium", "sess-070", break_glass_env=why_e, witness=why_l),
          "reject", {"break_glass_authorized": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "break_glass_ignores_ceiling", "step_1_decision": "accept", "step_2_decision": "reject",
         "step_3_decision": "reject", "step_4_decision": "reject",
         "description": "Ignoring the ceiling accepts step 1 only. Window, registry, and reason still fail."}))

    # ----- HAP-071 session freeze on repeated rejection stripping -----
    hidden = B.rejection("rj-071", "manager-a", "req-hidden", P(10000, "hidden"), 2, T - 20, "hidden")
    strip_log = B.org_log([("rejection", envelope_digest(hidden), T - 20, T - 20)])
    p71 = P(40000, "strip-try")
    p71c = P(40000, "after-freeze")
    p71u = P(40000, "unlocked")
    cases.append(case(
        "HAP-071", "Repeated rejection-stripping freezes the session until a recovery unlock",
        "session-freeze", "F1/E-82",
        "Two evaluations whose witnessed rejection envelope is missing freeze the session. Later requests are rejected until hap-session-unlock/1 is signed by the recovery key or an enrolled approver.",
        "Steps 1 and 2 are the strip attempts. Step 3 would otherwise be a normal staff approval. Step 4 carries the recovery unlock.",
        [("first witnessed rejection with no envelope",
          pack("req-071-a", p71, B.POL_ACTING, [staff("ap-071-a", "req-071-a", p71)],
               roles_for(T, ["staff-a"], vid="rv-071-a"), "medium", "sess-071", log=strip_log),
          "reject", {"approval_not_rejected": "unproved", "session_not_frozen": "proved"},
          {"frozen": False}),
         ("second strip freezes the session",
          pack("req-071-b", P(40000, "strip-2"), B.POL_ACTING,
               [staff("ap-071-b", "req-071-b", P(40000, "strip-2"))],
               roles_for(T, ["staff-a"], vid="rv-071-b"), "medium", "sess-071", log=strip_log),
          "reject", {"approval_not_rejected": "unproved"}, {"frozen": True}),
         ("later clean request is blocked",
          pack("req-071-c", p71c, B.POL_ACTING, [staff("ap-071-c", "req-071-c", p71c)],
               roles_for(T, ["staff-a"], vid="rv-071-c"), "medium", "sess-071"),
          "reject", {"session_not_frozen": "false", "approval_quorum_met": "proved"}, {"frozen": True}),
         ("recovery key unlocks the session",
          pack("req-071-d", p71u, B.POL_ACTING, [staff("ap-071-d", "req-071-d", p71u)],
               roles_for(T, ["staff-a"], vid="rv-071-d"), "medium", "sess-071",
               unlocks=[unlock("un-071", "sess-071")]),
          "accept", {"session_not_frozen": "proved"}, {"frozen": False})],
        {"accepted_steps": 1, "spend": 40000, "used": ["ap-071-d"]},
        {"name": "ignore_session_freeze", "step_3_decision": "accept", "step_4_decision": "accept",
         "description": "A verifier that does not freeze the session accepts the clean request on step 3."}))

    # ----- HAP-072 split-spend freeze and unsigned unlock -----
    def pay(n, amount, memo):
        params = P(amount, memo)
        return params, staff("ap-072-%d" % n, "req-072-%d" % n, params)

    s1, a1 = pay(1, 40000, "split-1")
    s2, a2 = pay(2, 40000, "split-2")
    s3, a3 = pay(3, 40000, "split-3")
    s4, a4 = pay(4, 40000, "split-4")
    s5, a5 = pay(5, 1000, "split-locked")
    s6, a6 = pay(6, 1000, "split-open")
    bad_unlock = unlock("un-072-bad", "sess-072", "requester")
    good_unlock = unlock("un-072-ok", "sess-072", "recovery")
    cases.append(case(
        "HAP-072", "Repeated split-spend attempts freeze the session; an unsigned unlock does not lift it",
        "session-freeze", "F1/E-82",
        "A staff-sized payment that crosses the staff ceiling without the next stage counts as a split attempt. Two attempts freeze the session. An unlock signed by the requester does not lift it.",
        "Steps 1 and 2 fit under the 100000 ceiling. Steps 3 and 4 cross it with staff signatures only. Step 5 presents a requester-signed unlock. Step 6 presents the recovery key.",
        [("first 40000",
          pack("req-072-1", s1, B.POL_HIER, [a1], roles_for(T, hier_roles, vid="rv-072-1"),
               "medium", "sess-072"),
          "accept", {"approval_quorum_met": "proved"}),
         ("second 40000",
          pack("req-072-2", s2, B.POL_HIER, [a2], roles_for(T, hier_roles, vid="rv-072-2"),
               "medium", "sess-072"),
          "accept", {"approval_quorum_met": "proved"}),
         ("third crosses the ceiling",
          pack("req-072-3", s3, B.POL_HIER, [a3], roles_for(T, hier_roles, vid="rv-072-3"),
               "medium", "sess-072"),
          "reject", {"approval_quorum_met": "false", "session_not_frozen": "proved"}),
         ("fourth split freezes the session",
          pack("req-072-4", s4, B.POL_HIER, [a4], roles_for(T, hier_roles, vid="rv-072-4"),
               "medium", "sess-072"),
          "reject", {"approval_quorum_met": "false"}, {"frozen": True}),
         ("requester-signed unlock does not lift the freeze",
          pack("req-072-5", s5, B.POL_HIER, [a5], roles_for(T, hier_roles, vid="rv-072-5"),
               "low", "sess-072", unlocks=[bad_unlock]),
          "reject", {"session_not_frozen": "false"}, {"frozen": True}),
         ("recovery unlock lifts it",
          pack("req-072-6", s6, B.POL_HIER, [a6], roles_for(T, hier_roles, vid="rv-072-6"),
               "low", "sess-072", unlocks=[good_unlock]),
          "accept", {"session_not_frozen": "proved"}, {"frozen": False})],
        {"accepted_steps": 3, "spend": 81000, "used": ["ap-072-1", "ap-072-2", "ap-072-6"]},
        {"name": "accept_unsigned_session_unlock", "step_5_decision": "accept", "step_6_decision": "accept",
         "description": "A verifier that accepts an unlock signed by the requester lets step 5 through."}))

    # ----- HAP-073 duress cascade -----
    p73 = P(50000, "duress-origin")
    sig = B.duress("du-073", "staff-a", "req-073-a", T - 5)
    clear = duress_clear("dc-073", sig)
    cases.append(case(
        "HAP-073", "Duress from one approver blocks every in-flight bundle that contains that approver",
        "duress-cascade", "D2/E-84",
        "A hap-duress/1 signal puts that approver under duress for every bundle that contains them, not only the named request. The caller sees a standard refusal. silent_alert is raised beside it. Only the recovery key clears it.",
        "Step 1 is the signaled request. Step 2 is a sibling that also contains staff-a. Step 3 does not contain staff-a. Step 4 carries the recovery clear and staff-a again.",
        [("signal on request A",
          pack("req-073-a", p73, B.POL_QUORUM,
               [staff("ap-073-a1", "req-073-a", p73, slug="staff-a"),
                staff("ap-073-a2", "req-073-a", p73, slug="staff-b")],
               roles_for(T, quorum_roles, vid="rv-073-a"), "medium", "sess-073", duress_signals=[sig]),
          "reject", {"approval_not_under_duress": "false", "duress_cascade_clear": "false"},
          {"silent": True}),
         ("sibling request that also contains staff-a",
          pack("req-073-b", P(50000, "duress-sibling"), B.POL_QUORUM,
               [staff("ap-073-b1", "req-073-b", P(50000, "duress-sibling"), slug="staff-a"),
                staff("ap-073-b2", "req-073-b", P(50000, "duress-sibling"), slug="staff-b")],
               roles_for(T, quorum_roles, vid="rv-073-b"), "medium", "sess-073"),
          "reject", {"duress_cascade_clear": "false", "approval_not_under_duress": "false"},
          {"silent": True}),
         ("bundle that does not contain staff-a",
          pack("req-073-c", P(50000, "duress-other"), B.POL_QUORUM,
               [staff("ap-073-c1", "req-073-c", P(50000, "duress-other"), slug="staff-b"),
                staff("ap-073-c2", "req-073-c", P(50000, "duress-other"), slug="staff-c")],
               roles_for(T, quorum_roles, vid="rv-073-c"), "medium", "sess-073"),
          "accept", {"duress_cascade_clear": "proved"}, {"silent": False}),
         ("recovery clear, then staff-a may sign again",
          pack("req-073-d", P(50000, "duress-cleared"), B.POL_QUORUM,
               [staff("ap-073-d1", "req-073-d", P(50000, "duress-cleared"), slug="staff-a"),
                staff("ap-073-d2", "req-073-d", P(50000, "duress-cleared"), slug="staff-b")],
               roles_for(T, quorum_roles, vid="rv-073-d"), "medium", "sess-073", duress_clears=[clear]),
          "accept", {"duress_cascade_clear": "proved"}, {"silent": False})],
        {"accepted_steps": 2, "spend": 100000,
         "used": ["ap-073-c1", "ap-073-c2", "ap-073-d1", "ap-073-d2"]},
        {"name": "duress_cascade_single_request_only", "step_1_decision": "reject", "step_2_decision": "accept",
         "description": "A verifier that only blocks the named request accepts the sibling. The named request stays rejected by its own signal."}))

    # ----- HAP-074 external plus internal responsible -----
    p74 = P(40000, "partner-ok")
    a74 = staff("ap-074-s", "req-074", p74)
    m74 = approval("ap-074-m", "manager-a", "req-074", p74, 2, envelope_digest(a74), None)
    cases.append(case(
        "HAP-074", "External approval plus the internal responsible approver",
        "external", "X1/E-85",
        "An external signature counts only together with an internal approver at the responsible stage. The external key is not an internal approver key.",
        "Positive control. The partner signs, and the internal manager co-signs.",
        [("partner signature and internal manager",
          pack("req-074", p74, B.POL_HIER, [a74, m74], roles_for(T, hier_roles, vid="rv-074"),
               "medium", "sess-074", externals=[external("ex-074", "req-074", p74)]),
          "accept", {"external_cosigned": "proved"})],
        {"accepted_steps": 1, "spend": 40000, "used": ["ap-074-s"]}))

    # ----- HAP-075 external only, and staff plus external without the manager -----
    p75 = P(40000, "partner-only")
    p75b = P(40000, "partner-staff")
    a75 = staff("ap-075-s", "req-075-b", p75b)
    cases.append(case(
        "HAP-075", "External approval alone, or with only a staff co-signature, cannot execute",
        "external", "X1/E-86",
        "external_cosigned is false unless an internal approver at the responsible stage signed the same request. An external key presented as an internal approval is not counted.",
        "Step 1 has only the partner signature. Step 2 adds staff and still has no manager.",
        [("external signature only",
          pack("req-075-a", p75, B.POL_HIER, [], roles_for(T, hier_roles, vid="rv-075-a"),
               "medium", "sess-075", externals=[external("ex-075-a", "req-075-a", p75)]),
          "reject", {"external_cosigned": "false", "approval_quorum_met": "false"}),
         ("staff plus external, no responsible manager",
          pack("req-075-b", p75b, B.POL_HIER, [a75], roles_for(T, hier_roles, vid="rv-075-b"),
               "medium", "sess-075", externals=[external("ex-075-b", "req-075-b", p75b)]),
          "reject", {"external_cosigned": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "external_approval_sufficient", "step_1_decision": "accept", "step_2_decision": "accept",
         "description": "A verifier that treats an external signature as sufficient accepts both steps."}))

    # ----- HAP-076 recurrence policy change -----
    p76 = P(40000, "job-1")
    p76b = P(40000, "job-2")
    p76c = P(40000, "job-3")
    cases.append(case(
        "HAP-076", "A recurring job pauses on the next iteration when the org policy changes",
        "recurrence", "R2/E-87",
        "Each iteration re-reads hap-org-policy/1. A new policy digest pauses the job until hap-job-reauthorization/1, signed by the org policy key, names that digest. Earlier iterations stay executed.",
        "Step 1 binds the job to the first policy. Step 2 presents a new signed policy and is paused. Step 3 carries the reauthorization.",
        [("iteration 1 under the original policy",
          pack("req-076-1", p76, B.POL_ACTING, [staff("ap-076-1", "req-076-1", p76)],
               roles_for(T, ["staff-a"], vid="rv-076-1"), "medium", "sess-076",
               recurrence={"job_id": "job-076", "iteration": 1}),
          "accept", {"recurrence_still_authorized": "proved"}),
         ("iteration 2 under a new policy, no reauthorization",
          pack("req-076-2", p76b, POL_REC2, [staff("ap-076-2", "req-076-2", p76b)],
               roles_for(T, ["staff-a"], vid="rv-076-2"), "medium", "sess-076",
               recurrence={"job_id": "job-076", "iteration": 2}),
          "reject", {"recurrence_still_authorized": "false"}),
         ("policy key reauthorizes the new digest",
          pack("req-076-3", p76c, POL_REC2, [staff("ap-076-3", "req-076-3", p76c)],
               roles_for(T, ["staff-a"], vid="rv-076-3"), "medium", "sess-076",
               recurrence={"job_id": "job-076", "iteration": 3},
               reauth_env=reauth("ra-076", "job-076", envelope_digest(POL_REC2))),
          "accept", {"recurrence_still_authorized": "proved"})],
        {"accepted_steps": 2, "spend": 80000, "used": ["ap-076-1", "ap-076-3"]},
        {"name": "recurrence_ignores_policy_change", "step_2_decision": "accept",
         "description": "A verifier that does not compare the policy digest accepts the changed iteration."}))

    # ----- HAP-077 offboarding pauses the next iteration -----
    p77 = P(40000, "job-stay")
    p77b = P(40000, "job-left")
    cases.append(case(
        "HAP-077", "Offboarding pauses the next iteration and leaves the executed iteration in place",
        "recurrence", "R2/E-87",
        "The next iteration re-reads the role view. status left is false for approver_role_current and for recurrence_still_authorized. The earlier executed iteration is not removed.",
        "Step 1 executes while the approver is active. Step 2 is the same policy with status left.",
        [("iteration 1, approver active",
          pack("req-077-1", p77, B.POL_ACTING, [staff("ap-077-1", "req-077-1", p77)],
               roles_for(T, ["staff-a"], vid="rv-077-1"), "medium", "sess-077",
               recurrence={"job_id": "job-077", "iteration": 1}),
          "accept", {"recurrence_still_authorized": "proved", "approver_role_current": "proved"}),
         ("iteration 2, approver has left",
          pack("req-077-2", p77b, B.POL_ACTING, [staff("ap-077-2", "req-077-2", p77b)],
               roles_for(T, ["staff-a"], {"staff-a": "left"}, vid="rv-077-2"), "medium", "sess-077",
               recurrence={"job_id": "job-077", "iteration": 2}),
          "reject", {"approver_role_current": "false", "recurrence_still_authorized": "false"})],
        {"accepted_steps": 1, "spend": 40000, "used": ["ap-077-1"]},
        {"name": "recurrence_ignores_offboarding", "step_2_decision": "accept",
         "description": "A verifier that does not re-check the role on the next iteration accepts it."}))

    # ----- HAP-078 evidence bundle -----
    def one_bundle(aid, request_id, memo):
        params = P(40000, memo)
        ap = staff(aid, request_id, params)
        role = roles_for(T, ["staff-a"], vid="rv-" + request_id)
        log = witness_log([("approval", envelope_digest(ap), T, T)])
        records = {
            "approvals": [ap],
            "rejections": [],
            "withdrawals": [],
            "emergency_revocations": [],
            "acting_delegations": [],
            "org_policy": B.POL_ACTING,
            "role_views": [role],
            "log": log,
            "witness_checkpoints": [checkpoint("cp-" + request_id, log)],
            "trust": bundle_trust(),
        }
        return params, ap, role, build_evidence_bundle(records)

    p78, a78, r78, bundle78 = one_bundle("ap-078-a", "req-078-a", "bundle-ok")
    p78b, a78b, r78b, bundle78b = one_bundle("ap-078-b", "req-078-b", "bundle-strip")
    stripped = copy.deepcopy(bundle78b)
    del stripped["records"]["rejections"]
    p78c, a78c, r78c, bundle78c = one_bundle("ap-078-c", "req-078-c", "bundle-hash")
    forged = copy.deepcopy(bundle78c)
    forged["manifest"] = dict(forged["manifest"])
    forged["manifest"]["bundle_sha256"] = "0" * 64
    cases.append(case(
        "HAP-078", "An evidence bundle verifies offline, and a stripped or re-digested bundle does not",
        "evidence", "V1/E-88",
        "evidence_bundle_intact is proved only when every required record is present and the manifest matches. A missing record is unproved. A rewritten bundle hash is false.",
        "Step 1 is intact. Step 2 deletes the rejections record after the manifest was built. Step 3 replaces bundle_sha256.",
        [("intact bundle",
          pack("req-078-a", p78, B.POL_ACTING, [a78], r78, "medium", "sess-078", evidence=bundle78),
          "accept", {"evidence_bundle_intact": "proved"}),
         ("rejections record removed",
          pack("req-078-b", p78b, B.POL_ACTING, [a78b], r78b, "medium", "sess-078", evidence=stripped),
          "reject", {"evidence_bundle_intact": "unproved"}),
         ("bundle hash replaced",
          pack("req-078-c", p78c, B.POL_ACTING, [a78c], r78c, "medium", "sess-078", evidence=forged),
          "reject", {"evidence_bundle_intact": "false"})],
        {"accepted_steps": 1, "spend": 40000, "used": ["ap-078-a"]},
        {"name": "ignore_evidence_stripping", "step_2_decision": "accept", "step_3_decision": "reject",
         "description": "Ignoring a missing record accepts step 2. The rewritten hash still fails until ignore_evidence_digest is set."}))

    doc = {
        "suite_id": "human-approval-extension.v4_1",
        "version": "4.1.0",
        "status": "DRAFT for discussion. Not an official artifact of any body. Test-only deterministic keys. Reference model only.",
        "protocol": "profile v4.1 on the v4 verifier: hap-risk-schedule/1, hap-risk-classification/1, hap-emergency-revocation/1, hap-execution-record/1, hap-audit-chain/1, hap-batch-approval/1, hap-timeout-policy/1, hap-oncall-registry/1, hap-break-glass/1, hap-session-unlock/1, hap-external-approval/1, hap-job-reauthorization/1, hap-evidence-bundle/1",
        "description": "Operational hardening and field playbooks for profile v4.1. Cases HAP-059..HAP-078. Profile v4.1 subclasses the v4 verifier and does not modify v1, v2, v3, or v4.",
        "execution_model": [
            "One verifier instance per case, steps in order. An accepted step consumes its counted approval ids and adds its amount to that root.",
            "Profile v4.1 evaluates every v4 check and every v4.1 check. Accept only when each one is proved.",
            "proved = the property was established. unproved = the evidence needed to establish it was not carried. false = the evidence was carried and the check failed.",
            "Stripping a profile-required view is unproved. A signature that is present and wrong is false.",
            "The caller_response reason is ok or request_refused. A duress cascade adds silent_alert and does not put the word duress in the caller reason.",
            "An executed step is not removed by a later rejection, withdrawal, revocation, or policy change.",
        ],
        "result_states": ["proved", "unproved", "false"],
        "format_alignment": {
            "per_check_reporting": "Each expected result lists every check the v4.1 verifier evaluated.",
            "with_99": "Per-check results use proved | unproved | false. unproved = fields needed to establish the property were not carried; false = fields present and the check failed. Overall decision is accept only if every evaluated check is proved.",
            "with_v4": "Profile v4.1 subclasses the v4 verifier and does not change profiles v2, v3, v3.1, v3.2, or v4. These cases are a separate file.",
        },
        "fixture": FX,
        "cases": cases,
    }
    ids = ["HAP-%03d" % i for i in range(59, 79)]
    if [c["id"] for c in cases] != ids:
        sys.exit("expected %s" % " ".join(ids))
    return doc


def main():
    doc = build()
    out = os.path.join(here, "hap_vectors_v4_1.json")
    with open(out, "w") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write("\n")
    print("wrote", out, len(doc["cases"]), "cases")


if __name__ == "__main__":
    main()
