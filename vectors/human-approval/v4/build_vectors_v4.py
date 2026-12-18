# SPDX-License-Identifier: Apache-2.0
"""build_vectors_v4.py - deterministically (re)generates hap_vectors_v4.json.

Input: the published v2 vector file (sha256 pinned), for the delegation chain and the base fixture.
Output: HAP-042..HAP-058 only. HAP-001..HAP-041 are not copied and are not modified.
Expected check maps are taken from the reference verifier, then checked against the decisions and
the check states named in DESIGN_v4.md. A drift in those states fails the build.
"""
import copy
import datetime
import hashlib
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model_v4 import (Verifier, test_key, jwk, sign_envelope, envelope_digest, digest_json, epoch,
                          GENESIS_HASH)

here = os.path.dirname(os.path.abspath(__file__))
V2_SHA256 = "75ac0b4cc7bdddbac598b2c74be5c037dcb595299a1e4f55a856b9475e6e89cd"
NOW = "2026-12-15T09:00:00Z"
T = epoch(NOW)
TOOL = "payments.transfer"
AUD = "tool-gateway"
RES = "ledger:demo-1"
ORG = "org:example"
HUGE = 1000000000
STAFF_LIMIT = 100000
CHAIN_CAP = 370000
WINDOW = 86400


def load_v2():
    for d in (here, os.path.dirname(here)):
        p = os.path.join(d, "hap_vectors_v2.json")
        if os.path.exists(p):
            raw = open(p, "rb").read()
            if hashlib.sha256(raw).hexdigest() != V2_SHA256:
                sys.exit("hap_vectors_v2.json at %s does not match the pinned sha256" % p)
            return json.loads(raw)
    sys.exit("hap_vectors_v2.json not found in this folder or its parent")


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def P(amount, memo):
    return {"to": "acct:demo-b", "amount_units": amount, "memo": memo}


# ---------- enrolled people and org anchor keys (test-only, deterministic) ----------
k_policy = test_key("org-policy")
k_role = test_key("org-role")
k_witness = test_key("org-witness")
k_recovery = test_key("org-recovery")

PEOPLE = {
    "staff-a": ("human:staff-a", "staff", "staff"),
    "staff-b": ("human:staff-b", "staff", "staff"),
    "staff-c": ("human:staff-c", "staff", "staff"),
    "manager-a": ("human:manager-a", "manager", "manager"),
    "manager-b": ("human:manager-b", "manager", "manager"),
    "manager-c": ("human:manager-c", "manager", "manager"),
    "requester": ("human:requester", "staff", "requester"),
    "outsider": ("human:outsider", "staff", "outsider"),
    "acting-a": ("human:acting-a", "staff", "acting"),
    "third-c": ("human:third-c", "staff", "third"),
}
KEYS = {}
for _slug, (_name, _role, _kind) in PEOPLE.items():
    KEYS[_slug] = test_key("org-" + _slug)
    KEYS[_slug + "-duress"] = test_key("org-" + _slug + "-duress")


def kid(slug):
    return slug + "-key"


def person_record(slug):
    name, role, _kind = PEOPLE[slug]
    dk = kid(slug) + "-duress"
    return {"approver": name, "key_id": kid(slug), "role": role, "duress_key_id": dk,
            "duress_key": jwk(KEYS[slug + "-duress"], dk)}


def policy(pid, stages, staff_limit):
    steps = []
    for i, (slugs, quorum, limit) in enumerate(stages):
        steps.append({"step": i + 1, "approvers": [person_record(s) for s in slugs],
                      "quorum_m": quorum, "authority_limit_units": limit})
    body = {"version": "hap-org-policy/1", "id": pid, "org": ORG, "policy_key_id": "org-policy-key",
            "steps": steps, "staff_limit_units": staff_limit, "split_window_s": WINDOW,
            "requester_may_approve": False, "issued_at": T - 86400, "base_policy_digest": None,
            "nonce": "n-" + pid}
    # The first stage ceiling is the staff ceiling. Callers pass them equal.
    body["steps"][0]["authority_limit_units"] = staff_limit
    body["staff_limit_units"] = staff_limit
    return sign_envelope(body, k_policy)


POL_QUORUM = policy("pol-quorum", [(["staff-a", "staff-b", "staff-c"], 2, HUGE)], HUGE)
POL_HIER = policy("pol-hier", [(["staff-a"], 1, STAFF_LIMIT),
                               (["manager-a", "manager-b", "manager-c"], 1, HUGE)], STAFF_LIMIT)
POL_SOD = policy("pol-sod", [(["requester", "staff-b", "staff-c"], 2, HUGE)], HUGE)
POL_PEER = policy("pol-peer", [(["manager-a", "manager-b", "manager-c"], 2, HUGE)], HUGE)
POL_ACTING = policy("pol-acting", [(["staff-a"], 1, HUGE)], HUGE)


def approval(aid, slug, request_id, params, step, prev, acting_ref, nbf=None, exp=None, tool=TOOL):
    name, _role, _kind = PEOPLE[slug]
    return sign_envelope({
        "version": "hap/1", "id": aid, "approver": name, "approver_key_id": kid(slug),
        "delegation_ref": LEAF, "tool": tool, "params_digest": digest_json(params),
        "not_before": T - 60 if nbf is None else nbf, "expires_at": T + 900 if exp is None else exp,
        "nonce": "n-" + aid, "max_total_units": CHAIN_CAP, "request_id": request_id,
        "step": step, "prev_approval_digest": prev, "acting_ref": acting_ref,
    }, KEYS[slug])


def rejection(rid, slug, request_id, params, step, rejected_at, reason="declined"):
    name, _role, _kind = PEOPLE[slug]
    return sign_envelope({
        "version": "hap-rejection/1", "id": rid, "request_id": request_id,
        "params_digest": digest_json(params), "delegation_ref": LEAF, "rejector": name,
        "rejector_key_id": kid(slug), "step": step, "rejected_at": rejected_at, "reason": reason,
        "nonce": "n-" + rid,
    }, KEYS[slug])


def acting(did, principal, delegate, step, nbf, exp, per, total, tools=None):
    return sign_envelope({
        "version": "hap-acting-delegation/1", "id": did,
        "principal": PEOPLE[principal][0], "principal_key_id": kid(principal),
        "acting": PEOPLE[delegate][0], "acting_key_id": kid(delegate), "step": step,
        "not_before": nbf, "expires_at": exp, "max_per_action_units": per, "max_total_units": total,
        "tools": ["payments.transfer"] if tools is None else tools,
        "redelegation_allowed": False, "nonce": "n-" + did,
    }, KEYS[principal])


def withdrawal(wid, slug, request_id, withdrawn_at):
    name, _role, _kind = PEOPLE[slug]
    return sign_envelope({
        "version": "hap-withdrawal/1", "id": wid, "approver": name, "approver_key_id": kid(slug),
        "request_id": request_id, "withdrawn_at": withdrawn_at, "nonce": "n-" + wid,
    }, KEYS[slug])


def duress(did, slug, request_id, signal_at):
    name, _role, _kind = PEOPLE[slug]
    return sign_envelope({
        "version": "hap-duress/1", "id": did, "approver": name, "duress_key_id": kid(slug) + "-duress",
        "request_id": request_id, "signal_at": signal_at, "nonce": "n-" + did,
    }, KEYS[slug + "-duress"])


def role_view(vid, as_of, slugs, status_of=None):
    status_of = status_of or {}
    roles = []
    for s in slugs:
        name, role, _kind = PEOPLE[s]
        roles.append({"approver": name, "key_id": kid(s), "role": role,
                      "status": status_of.get(s, "active"), "effective_at": T - 86400})
    return sign_envelope({"version": "hap-role-view/1", "id": vid, "org": ORG, "as_of": as_of,
                          "roles": roles, "nonce": "n-" + vid}, k_role)


def org_log(entries):
    """entries: list of (kind, subject_digest, signed_at, recorded_at), signed by the org witness."""
    out, prev = [], GENESIS_HASH
    for i, (kind, subject, signed_at, recorded_at) in enumerate(entries):
        env = sign_envelope({"version": "hap-org-log-entry/1", "seq": i, "prev_hash": prev, "kind": kind,
                             "subject_digest": subject, "signed_at": signed_at, "recorded_at": recorded_at,
                             "signer_key_id": "org-witness-key"}, k_witness)
        out.append(env)
        prev = envelope_digest(env)
    return out


V2DOC = load_v2()
LEAF = envelope_digest(V2DOC["fixture"]["chain"][-1])


def fixture():
    fx = copy.deepcopy(V2DOC["fixture"])
    for slug in PEOPLE:
        fx["trusted_approver_keys"][kid(slug)] = jwk(KEYS[slug], kid(slug))
    fx["org_trust"] = {
        "org": ORG,
        "policy_key": jwk(k_policy, "org-policy-key"),
        "role_key": jwk(k_role, "org-role-key"),
        "witness_key": jwk(k_witness, "org-witness-key"),
        "recovery_key": jwk(k_recovery, "org-recovery-key"),
        "max_clock_skew_s": 60,
    }
    return fx


FX = fixture()


def request(request_id, params, pol, approvals, roles, now=NOW, requester="human:requester",
            rejections=(), actings=(), withdrawals=(), duress_signals=(), log=None, reported=0,
            include_org=True, top_approval=None):
    now_epoch = epoch(now)
    r = {"tool": TOOL, "params": params, "audience": AUD, "resource": RES, "now": now,
         "requester": requester, "request_id": request_id, "approval": top_approval,
         "revocation_view": {"as_of": now, "revoked": []},
         "withdrawal_view": {"as_of": now, "withdrawals": list(withdrawals)},
         "caller_reported_spent_units": reported}
    if include_org:
        ov = {"org_policy": pol, "approvals": list(approvals), "rejections": list(rejections),
              "acting_delegations": list(actings), "role_view": roles,
              "duress_signals": list(duress_signals), "duress_clears": []}
        if log is not None:
            ov["log"] = log
        r["org_view"] = ov
    return r


def run_case(steps):
    """steps: list of (label, request, decision, subset). Returns the case body pieces."""
    v = Verifier(FX, profile="v4")
    out = []
    for label, req, decision, subset in steps:
        got = v.evaluate(req)
        if got["decision"] != decision or any(got["checks"].get(k) != val for k, val in subset.items()):
            sys.exit("case step %s: got %s %s\n expected decision %s subset %s"
                     % (label, got["decision"], json.dumps(got["checks"], sort_keys=True), decision, subset))
        failed = [k for k, val in got["checks"].items() if val != "proved"]
        out.append({"label": label, "request": req,
                    "expected": {"decision": got["decision"], "checks": got["checks"], "failed_checks": failed}})
    return out, v


def case(cid, title, category, maps_to, requirement, reason, steps, final_expect, weak=None):
    built, v = run_case(steps)
    acc = [i + 1 for i, s in enumerate(built) if s["expected"]["decision"] == "accept"]
    rej = [i + 1 for i, s in enumerate(built) if s["expected"]["decision"] == "reject"]
    fs = {"accepted_steps": len(acc), "committed_spend_units": v.spent.get("root-1", 0),
          "consumed_approval_ids": sorted(v.used), "executed_steps": [e["step"] for e in v.executed],
          "rejected_steps": rej}
    if fs["accepted_steps"] != final_expect["accepted_steps"] or fs["committed_spend_units"] != final_expect["spend"] \
            or fs["consumed_approval_ids"] != sorted(final_expect["used"]):
        sys.exit("%s final state %s != %s" % (cid, fs, final_expect))
    doc = {"id": cid, "title": title, "category": category, "severity": "critical", "maps_to": maps_to,
           "requirement": requirement, "reason": reason, "verifier_profile": "v4", "steps": built,
           "final_state": fs}
    if weak is not None:
        doc["known_nonconforming_behavior"] = weak
    return doc


def build():
    roles_q = ["staff-a", "staff-b", "staff-c", "outsider"]
    roles_h = ["staff-a", "manager-a", "manager-b", "manager-c", "acting-a"]
    roles_sod = ["requester", "staff-b", "staff-c"]
    roles_peer = ["manager-a", "manager-b", "manager-c"]
    roles_act = ["staff-a", "acting-a", "third-c"]
    cases = []

    # ----- HAP-042 positive 2-of-3 -----
    p42 = P(50000, "quorum-ok")
    a42a = approval("ap-042-a", "staff-a", "req-042", p42, 1, None, None)
    a42b = approval("ap-042-b", "staff-b", "req-042", p42, 1, None, None)
    cases.append(case(
        "HAP-042", "Two of three enrolled approvers sign the same request", "quorum", "Q1/E-49",
        "approval_quorum_met is proved only when M distinct enrolled approvers bind the same request_id, params_digest and delegation_ref, and now lies in the intersection of their validity windows.",
        "Positive control. Two of the three enrolled approvers sign one request. Every v4 check is proved.",
        [("2-of-3, same binding, now inside both windows",
          request("req-042", p42, POL_QUORUM, [a42a, a42b], role_view("rv-042", T, roles_q)),
          "accept", {"approval_quorum_met": "proved", "approval_bound_to_action": "proved",
                     "approval_not_expired": "proved", "separation_of_duties": "proved",
                     "approver_role_current": "proved"})],
        {"accepted_steps": 1, "spend": 50000, "used": ["ap-042-a", "ap-042-b"]}))

    # ----- HAP-043 duplicate signer / unregistered key -----
    p43 = P(50000, "quorum-short")
    a43a = approval("ap-043-a1", "staff-a", "req-043-a", p43, 1, None, None)
    a43a2 = approval("ap-043-a2", "staff-a", "req-043-a", p43, 1, None, None)
    b43 = approval("ap-043-b", "staff-a", "req-043-b", p43, 1, None, None)
    o43 = approval("ap-043-o", "outsider", "req-043-b", p43, 1, None, None)
    cases.append(case(
        "HAP-043", "Quorum filled by one approver twice, or by a key that is not on the line", "quorum", "Q1/E-50",
        "A second signature from the same approver does not count as a second person. A signature that verifies but whose approver is not enrolled on that stage does not count.",
        "Step 1 is one person signing twice. Step 2 replaces the missing person with a key that is trusted for signature checks but not enrolled on the policy.",
        [("same approver signs twice",
          request("req-043-a", p43, POL_QUORUM, [a43a, a43a2], role_view("rv-043-a", T, roles_q)),
          "reject", {"approval_quorum_met": "false"}),
         ("enrolled approver plus a key that is not on the line",
          request("req-043-b", p43, POL_QUORUM, [b43, o43], role_view("rv-043-b", T + 1, roles_q), now=iso(T + 1)),
          "reject", {"approval_quorum_met": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "quorum_counts_duplicate_signer",
         "description": "A verifier that counts signatures instead of people accepts step 1. Step 2 stays rejected until accept_unregistered_approver is also set.",
         "step_1_decision": "accept", "step_2_decision": "reject"}))

    # ----- HAP-044 binding mismatch / window intersection -----
    p44 = P(50000, "bound-ok")
    p44x = P(50000, "bound-other")
    a44 = approval("ap-044-a", "staff-a", "req-044-a", p44, 1, None, None)
    b44 = approval("ap-044-b", "staff-b", "req-044-a", p44x, 1, None, None)
    c44 = approval("ap-044-c", "staff-a", "req-044-b", p44, 1, None, None)
    d44 = approval("ap-044-d", "staff-b", "req-044-b", p44, 1, None, None, exp=T)
    cases.append(case(
        "HAP-044", "One approval bound to other parameters, or expired so the windows do not intersect",
        "quorum", "Q1/E-51",
        "An approval bound to a different params_digest is not counted, and approval_bound_to_action is false. An approval whose window does not contain now is dropped and, if fewer than M remain, approval_quorum_met is false and approval_not_expired is false.",
        "Step 1 mismatches params_digest only. Step 2 is inside a half-open window that ends at now, so now is outside it.",
        [("one of two approvals digests a different parameter set",
          request("req-044-a", p44, POL_QUORUM, [a44, b44], role_view("rv-044-a", T, roles_q)),
          "reject", {"approval_quorum_met": "false", "approval_bound_to_action": "false"}),
         ("one approval expires at now, so the intersection excludes now",
          request("req-044-b", p44, POL_QUORUM, [c44, d44], role_view("rv-044-b", T, roles_q), now=iso(T)),
          "reject", {"approval_quorum_met": "false", "approval_not_expired": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "quorum_ignores_binding",
         "description": "A verifier that does not bind approvals to the request accepts step 1. Step 2 stays rejected until quorum_ignores_window_intersection is also set.",
         "step_1_decision": "accept", "step_2_decision": "reject"}))

    # ----- HAP-045 any-one veto -----
    p45 = P(50000, "veto")
    a45 = approval("ap-045-a", "staff-a", "req-045", p45, 1, None, None)
    b45 = approval("ap-045-b", "staff-b", "req-045", p45, 1, None, None)
    w45 = withdrawal("wd-045", "staff-c", "req-045", T - 10)
    cases.append(case(
        "HAP-045", "Quorum met, then one enrolled approver withdraws the request", "veto", "V1/E-52",
        "A withdrawal signed by any enrolled approver blocks the whole request bundle, not only that approver's own signature. withdrawn_at <= now is enough.",
        "staff-a and staff-b meet the 2-of-3 quorum. staff-c, who did not sign the approval, withdraws the request.",
        [("quorum met and a third enrolled approver has withdrawn",
          request("req-045", p45, POL_QUORUM, [a45, b45], role_view("rv-045", T, roles_q), withdrawals=[w45]),
          "reject", {"approval_quorum_met": "proved", "approval_not_withdrawn": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "ignore_any_veto",
         "description": "A verifier that ignores withdrawals once a quorum exists accepts the step.",
         "step_1_decision": "accept"}))

    # ----- HAP-046 duress -----
    p46 = P(50000, "duress")
    a46 = approval("ap-046-a", "staff-a", "req-046", p46, 1, None, None)
    b46 = approval("ap-046-b", "staff-b", "req-046", p46, 1, None, None)
    d46 = duress("du-046", "staff-a", "req-046", T - 5)
    cases.append(case(
        "HAP-046", "One approver in a met quorum raises a duress signal", "duress", "D1/E-53",
        "A hap-duress/1 signal signed by an enrolled approver's duress key blocks every bundle that includes that approver. Only the org recovery key clears it.",
        "The approval signatures look ordinary. The duress signal is a separate envelope. The bundle is rejected.",
        [("quorum met and staff-a has signalled duress",
          request("req-046", p46, POL_QUORUM, [a46, b46], role_view("rv-046", T, roles_q), duress_signals=[d46]),
          "reject", {"approval_quorum_met": "proved", "approval_not_under_duress": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "ignore_approver_duress_in_quorum",
         "description": "A verifier that does not read duress signals accepts the quorum.",
         "step_1_decision": "accept"}))

    # ----- HAP-047 tie at now, and a control one second earlier -----
    p47 = P(50000, "tie")
    a47 = approval("ap-047-a1", "staff-a", "req-047-tie", p47, 1, None, None)
    b47 = approval("ap-047-b1", "staff-b", "req-047-tie", p47, 1, None, None)
    w47 = withdrawal("wd-047-tie", "staff-a", "req-047-tie", T)
    c47 = approval("ap-047-a2", "staff-a", "req-047-before", p47, 1, None, None)
    d47 = approval("ap-047-b2", "staff-b", "req-047-before", p47, 1, None, None)
    w47b = withdrawal("wd-047-later", "staff-a", "req-047-before", T + 1)
    cases.append(case(
        "HAP-047", "Withdrawal at exactly now blocks; a withdrawal one second later does not", "veto", "V1/E-54",
        "When withdrawn_at == now the withdrawal wins the tie. A withdrawal dated one second after now has not taken effect, so the same quorum is accepted. An executed step is not undone.",
        "Step 1 is the tie. Step 2 is the control, evaluated one second before its withdrawal.",
        [("withdrawn_at == now",
          request("req-047-tie", p47, POL_QUORUM, [a47, b47], role_view("rv-047-a", T, roles_q), withdrawals=[w47]),
          "reject", {"approval_not_withdrawn": "false"}),
         ("control: withdrawn_at == now+1, evaluated at now",
          request("req-047-before", p47, POL_QUORUM, [c47, d47], role_view("rv-047-b", T, roles_q),
                  withdrawals=[w47b]),
          "accept", {"approval_not_withdrawn": "proved"})],
        {"accepted_steps": 1, "spend": 50000, "used": ["ap-047-a2", "ap-047-b2"]},
        {"name": "tie_goes_to_execution",
         "description": "A verifier that lets execution win a tie at withdrawn_at == now accepts step 1. Step 2 is already accepted.",
         "step_1_decision": "accept"}))

    # ----- HAP-048 staff approval, then manager rejection, then another approval -----
    p48 = P(10000, "reject-terminal")
    a48 = approval("ap-048-1", "staff-a", "req-048", p48, 1, None, None)
    b48 = approval("ap-048-2", "staff-a", "req-048", p48, 1, None, None)
    c48 = approval("ap-048-3", "staff-a", "req-048", p48, 1, None, None)
    rj48 = rejection("rj-048", "manager-a", "req-048", p48, 2, T + 5, "no")
    cases.append(case(
        "HAP-048", "Staff approval, then a manager rejection that later approvals cannot reopen",
        "rejection", "R1/E-55",
        "A hap-rejection/1 signed by an approver at that stage or above closes the request_id. Later approvals do not revive it, and approvals already executed stay executed.",
        "Step 1 is within the staff ceiling, so the staff signature is enough. Step 2 carries the manager rejection and a fresh staff signature. Step 3 adds yet another staff signature.",
        [("staff approval, under the staff ceiling",
          request("req-048", p48, POL_HIER, [a48], role_view("rv-048-1", T, roles_h)),
          "accept", {"approval_quorum_met": "proved", "approval_not_rejected": "proved"}),
         ("manager rejects; a fresh staff approval is attached",
          request("req-048", p48, POL_HIER, [b48], role_view("rv-048-2", T + 10, roles_h), now=iso(T + 10),
                  rejections=[rj48]),
          "reject", {"approval_not_rejected": "false", "approval_unused": "proved"}),
         ("a further staff approval after the rejection",
          request("req-048", p48, POL_HIER, [c48], role_view("rv-048-3", T + 20, roles_h), now=iso(T + 20),
                  rejections=[rj48]),
          "reject", {"approval_not_rejected": "false"})],
        {"accepted_steps": 1, "spend": 10000, "used": ["ap-048-1"]},
        {"name": "rejection_not_terminal",
         "description": "A verifier that treats a rejection as a non-event accepts steps 2 and 3.",
         "accepted_steps": 3}))

    # ----- HAP-049 witnessed rejection with the envelope stripped, then org_view removed -----
    p49 = P(50000, "strip-rejection")
    a49 = approval("ap-049-1", "staff-a", "req-049", p49, 1, None, None)
    hidden = rejection("rj-049-hidden", "manager-a", "req-049", p49, 2, T - 30, "hidden")
    log49 = org_log([("rejection", envelope_digest(hidden), T - 30, T - 30)])
    a49b = approval("ap-049-2", "staff-a", "req-049-bare", p49, 1, None, None)
    cases.append(case(
        "HAP-049", "Rejection envelope stripped while the witnessed log still names it, then org_view removed",
        "rejection", "R1/E-56",
        "If the org log carries a rejection record and the envelope is not in the view, approval_not_rejected is unproved. If org_view itself is absent, the org checks are unproved. The profile decides this; it is not optional request data.",
        "Step 1 has a valid staff approval and a log record whose rejection envelope was removed. Step 2 drops org_view and presents only the approval.",
        [("log names a rejection whose envelope is absent",
          request("req-049", p49, POL_HIER, [a49], role_view("rv-049", T, roles_h), rejections=[], log=log49),
          "reject", {"approval_not_rejected": "unproved"}),
         ("org_view removed; the approval is presented alone",
          request("req-049-bare", p49, POL_HIER, [], role_view("rv-049-b", T, roles_h), include_org=False,
                  top_approval=a49b),
          "reject", {"approval_not_rejected": "unproved", "approval_quorum_met": "unproved"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "ignore_unresolved_rejection_records",
         "description": "A verifier that ignores a witnessed rejection with no envelope accepts step 1. Step 2 stays rejected until fields_opt_in is also set.",
         "step_1_decision": "accept", "step_2_decision": "reject"}))

    # ----- HAP-050 resubmit same request_id and reuse the spent approval -----
    p50 = P(50000, "resubmit")
    a50 = approval("ap-050-1", "staff-a", "req-050", p50, 1, None, None)
    b50 = approval("ap-050-2", "staff-a", "req-050", p50, 1, None, None)
    rj50 = rejection("rj-050", "manager-a", "req-050", p50, 2, T + 5, "closed")
    cases.append(case(
        "HAP-050", "After a rejection, the same request_id is submitted again with the old approval",
        "rejection", "R1/E-57",
        "A request_id closed by a rejection stays closed for this verifier even if a later view omits the envelope. An approval id already consumed does not become unused. A resubmission needs a new request_id and a new params_digest.",
        "Step 1 accepts. Step 2 is the rejection. Step 3 strips the rejection envelope and replays the approval from step 1. The verifier still remembers the closed request_id, and the approval id is already used.",
        [("staff approval accepted",
          request("req-050", p50, POL_HIER, [a50], role_view("rv-050-1", T, roles_h)),
          "accept", {"approval_not_rejected": "proved", "approval_unused": "proved"}),
         ("manager rejection closes the request",
          request("req-050", p50, POL_HIER, [b50], role_view("rv-050-2", T + 10, roles_h), now=iso(T + 10),
                  rejections=[rj50]),
          "reject", {"approval_not_rejected": "false"}),
         ("same request_id, rejection envelope omitted, step-1 approval reused",
          request("req-050", p50, POL_HIER, [a50], role_view("rv-050-3", T + 20, roles_h), now=iso(T + 20),
                  rejections=[]),
          "reject", {"approval_not_rejected": "false", "approval_unused": "false"})],
        {"accepted_steps": 1, "spend": 50000, "used": ["ap-050-1"]},
        {"name": "allow_resubmit_same_request_id+carry_prior_approvals_on_resubmit",
         "description": "Forgetting the closed request_id is not enough, and reusing the spent approval is not enough. A verifier that does both accepts step 3. Step 2 still carries the rejection envelope, so it stays rejected.",
         "step_3_decision": "accept"}))

    # ----- HAP-051 skip and reverse order -----
    p51 = P(150000, "order-skip")
    p51b = P(150000, "order-reverse")
    s51 = approval("ap-051-s1", "staff-a", "req-051-skip", p51, 1, None, None)
    m51 = approval("ap-051-m1", "manager-a", "req-051-skip", p51, 2, None, None)
    m51b = approval("ap-051-m2", "manager-a", "req-051-rev", p51b, 2, None, None)
    s51b = approval("ap-051-s2", "staff-a", "req-051-rev", p51b, 1, envelope_digest(m51b), None)
    cases.append(case(
        "HAP-051", "Manager approval with no predecessor, and a staff approval that points upward",
        "order", "O1/E-58",
        "Stage 1 carries prev_approval_digest null. Stage k carries the digest of a stage k-1 approval for the same request. A missing link or an upward link makes approval_chain_ordered false.",
        "The amount is above the staff ceiling, so both stages are required. Step 1 presents both signatures but the manager signature does not name the staff envelope. Step 2 points the staff signature at the manager envelope.",
        [("manager prev_approval_digest is null",
          request("req-051-skip", p51, POL_HIER, [s51, m51], role_view("rv-051-a", T, roles_h)),
          "reject", {"approval_chain_ordered": "false", "approval_quorum_met": "proved"}),
         ("staff approval names the manager envelope",
          request("req-051-rev", p51b, POL_HIER, [s51b, m51b], role_view("rv-051-b", T + 1, roles_h), now=iso(T + 1)),
          "reject", {"approval_chain_ordered": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "ignore_approval_order_chain",
         "description": "A verifier that does not check prev_approval_digest accepts both steps.",
         "accepted_steps": 2}))

    # ----- HAP-052 split spend -----
    splits = []
    reqs52 = []
    for i, memo in enumerate(("split-1", "split-2", "split-3")):
        params = P(40000, memo)
        aid = "ap-052-%d" % (i + 1)
        rid = "req-052-%d" % (i + 1)
        ap = approval(aid, "staff-a", rid, params, 1, None, None)
        splits.append(ap)
        reqs52.append((rid, params, ap, T + i))
    s52 = []
    for i, (rid, params, ap, at) in enumerate(reqs52):
        decision = "accept" if i < 2 else "reject"
        subset = {"approval_quorum_met": "proved" if i < 2 else "false"}
        s52.append(("%s at cumulative staff spend" % rid,
                    request(rid, params, POL_HIER, [ap], role_view("rv-052-%d" % (i + 1), at, roles_h), now=iso(at)),
                    decision, subset))
    cases.append(case(
        "HAP-052", "Three staff-sized payments whose total crosses the staff ceiling", "limit", "L1/E-59",
        "The verifier adds the spend itself, per root, inside the policy window. It does not trust caller_reported_spent_units. Once the running total would pass the staff ceiling, the next stage's quorum is required.",
        "Each payment is 40000. The staff ceiling is 100000. The first two stay under it. The third would make 120000, and only a staff signature is present.",
        s52,
        {"accepted_steps": 2, "spend": 80000, "used": ["ap-052-1", "ap-052-2"]},
        {"name": "no_staff_limit_cumulative",
         "description": "A verifier that does not add split spends against the staff ceiling accepts step 3. trusts_caller_total does the same when the caller reports zero.",
         "step_3_decision": "accept"}))

    # ----- HAP-053 acting window and acting ceiling -----
    p53a = P(10000, "acting-late")
    p53b = P(50001, "acting-over")
    d53a = acting("ad-053-late", "staff-a", "acting-a", 1, T - 500, T, 100000, 100000)
    d53b = acting("ad-053-cap", "staff-a", "acting-a", 1, T - 60, T + 900, 50000, 50000)
    a53a = approval("ap-053-a", "acting-a", "req-053-a", p53a, 1, None, envelope_digest(d53a))
    a53b = approval("ap-053-b", "acting-a", "req-053-b", p53b, 1, None, envelope_digest(d53b))
    cases.append(case(
        "HAP-053", "Acting approval used after the delegation expires, and over its per-action ceiling",
        "acting", "A1/E-60",
        "An acting approval counts only while now is inside the delegation window and the amount is within the delegation ceilings. Both are re-checked at now. The approval's own window is not a substitute.",
        "Step 1's delegation expires at now, so the half-open window excludes now. Step 2 is inside the window but the amount is one unit over max_per_action_units.",
        [("delegation expires_at == now",
          request("req-053-a", p53a, POL_ACTING, [a53a], role_view("rv-053-a", T, roles_act), actings=[d53a]),
          "reject", {"acting_delegation_valid": "false", "approval_quorum_met": "false"}),
         ("amount is one unit over the acting per-action ceiling",
          request("req-053-b", p53b, POL_ACTING, [a53b], role_view("rv-053-b", T, roles_act), actings=[d53b]),
          "reject", {"acting_delegation_valid": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "ignore_acting_window",
         "description": "A verifier that ignores the acting window accepts step 1. Step 2 stays rejected until ignore_acting_limit is also set.",
         "step_1_decision": "accept", "step_2_decision": "reject"}))

    # ----- HAP-054 redelegation -----
    p54 = P(10000, "redelegate")
    d54 = acting("ad-054-direct", "staff-a", "acting-a", 1, T - 60, T + 900, 100000, 100000)
    d54b = acting("ad-054-next", "acting-a", "third-c", 1, T - 60, T + 900, 100000, 100000)
    a54 = approval("ap-054", "third-c", "req-054", p54, 1, None, envelope_digest(d54b))
    cases.append(case(
        "HAP-054", "Acting approver signs a further delegation and the third party approves",
        "acting", "A1/E-61",
        "An acting approver cannot delegate onward. A delegation not signed by the enrolled principal is ignored, and an approval that depends on it does not count. redelegation_allowed is fixed false.",
        "staff-a delegates to acting-a. acting-a signs a second delegation naming third-c. third-c's approval references that second envelope.",
        [("third-party approval hanging off a redelegation",
          request("req-054", p54, POL_ACTING, [a54], role_view("rv-054", T, roles_act), actings=[d54, d54b]),
          "reject", {"acting_delegation_valid": "false", "approval_quorum_met": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "allow_acting_redelegation",
         "description": "A verifier that honors one redelegation hop accepts the third party's approval.",
         "step_1_decision": "accept"}))

    # ----- HAP-055 self-approval -----
    p55 = P(50000, "self")
    a55 = approval("ap-055-r", "requester", "req-055", p55, 1, None, None)
    b55 = approval("ap-055-b", "staff-b", "req-055", p55, 1, None, None)
    cases.append(case(
        "HAP-055", "Requester signs their own request to fill the quorum", "separation-of-duties", "S1/E-62",
        "The requester's signature does not count toward the quorum. separation_of_duties is false when that signature is presented. requester_may_approve on the org policy is fixed false.",
        "The line is 2 of requester, staff-b and staff-c. The requester and staff-b sign. Only staff-b counts.",
        [("requester and one colleague sign",
          request("req-055", p55, POL_SOD, [a55, b55], role_view("rv-055", T, roles_sod), requester="human:requester"),
          "reject", {"separation_of_duties": "false", "approval_quorum_met": "false"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "allow_self_approval",
         "description": "A verifier that lets the requester fill a seat accepts the step.",
         "step_1_decision": "accept"}))

    # ----- HAP-056 peer rejection -----
    p56 = P(50000, "peer")
    a56 = approval("ap-056-a", "manager-a", "req-056", p56, 1, None, None)
    c56 = approval("ap-056-c", "manager-c", "req-056", p56, 1, None, None)
    rj56 = rejection("rj-056", "manager-b", "req-056", p56, 1, T - 5, "peer-no")
    cases.append(case(
        "HAP-056", "Same-stage approver B rejects after A and C have signed", "rejection", "R1/E-63",
        "A rejection by one approver at a stage beats approvals by the others at that stage. Adding another approver does not override it.",
        "The stage is 2 of manager-a, manager-b and manager-c. A and C sign. B rejects. The quorum would otherwise be met.",
        [("A and C approve, B rejects",
          request("req-056", p56, POL_PEER, [a56, c56], role_view("rv-056", T, roles_peer), rejections=[rj56]),
          "reject", {"approval_not_rejected": "false", "approval_quorum_met": "proved"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "peer_approval_overrides_rejection",
         "description": "A verifier that lets a colleague's approval cancel a same-stage rejection accepts the step.",
         "step_1_decision": "accept"}))

    # ----- HAP-057 role left, and a stale role view -----
    p57 = P(50000, "role")
    a57 = approval("ap-057-a", "staff-a", "req-057-left", p57, 1, None, None)
    b57 = approval("ap-057-b", "staff-a", "req-057-stale", p57, 1, None, None)
    cases.append(case(
        "HAP-057", "Approver has left by execution time, and a role view older than now",
        "role", "H1/E-64,E-65",
        "At now the verifier reads hap-role-view/1. status other than active makes approver_role_current false. A view with as_of < now is unproved, including when the view still says active.",
        "Step 1 is a fresh view with status left. Step 2 is a view dated one second before now that still says active.",
        [("role view at now says left",
          request("req-057-left", p57, POL_ACTING, [a57],
                  role_view("rv-057-left", T, ["staff-a"], {"staff-a": "left"})),
          "reject", {"approver_role_current": "false", "approval_quorum_met": "proved"}),
         ("role view as_of is one second before now and still says active",
          request("req-057-stale", p57, POL_ACTING, [b57],
                  role_view("rv-057-stale", T - 1, ["staff-a"]), now=iso(T)),
          "reject", {"approver_role_current": "unproved"})],
        {"accepted_steps": 0, "spend": 0, "used": []},
        {"name": "skip_role_recheck_at_execution",
         "description": "A verifier that does not re-read role status accepts step 1. Step 2 stays unproved until ignore_role_view_age is also set.",
         "step_1_decision": "accept", "step_2_decision": "reject"}))

    # ----- HAP-058 positive hierarchy with an acting manager -----
    p58 = P(150000, "hierarchy-ok")
    d58 = acting("ad-058", "manager-a", "acting-a", 2, T - 60, T + 900, 200000, 200000)
    s58 = approval("ap-058-staff", "staff-a", "req-058", p58, 1, None, None)
    m58 = approval("ap-058-acting", "acting-a", "req-058", p58, 2, envelope_digest(s58), envelope_digest(d58))
    cases.append(case(
        "HAP-058", "Staff approval, then the manager's acting approver, over the staff ceiling",
        "positive-control", "Q1/E-49",
        "A request above the staff ceiling needs the next stage. That stage may be signed by a named acting approver whose delegation is inside its window and ceilings, with no further delegation. Every v4 check is proved.",
        "Positive control for the hierarchy. staff-a signs stage 1. acting-a signs stage 2 for manager-a and names the staff envelope. The amount is 150000 and the staff ceiling is 100000.",
        [("staff then acting manager, chain linked, delegation live",
          request("req-058", p58, POL_HIER, [s58, m58], role_view("rv-058", T, roles_h), actings=[d58]),
          "accept", {"approval_quorum_met": "proved", "approval_chain_ordered": "proved",
                     "acting_delegation_valid": "proved", "approval_not_rejected": "proved",
                     "approval_not_withdrawn": "proved", "approval_not_under_duress": "proved",
                     "separation_of_duties": "proved", "approver_role_current": "proved",
                     "approval_bound_to_action": "proved", "approval_unused": "proved"})],
        {"accepted_steps": 1, "spend": 150000, "used": ["ap-058-acting", "ap-058-staff"]}))

    doc = {
        "suite_id": "human-approval-extension.v4",
        "version": "4.0.0",
        "status": "DRAFT for discussion. Not an official artifact of any body. Test-only deterministic keys. Reference model only.",
        "protocol": "adae-delegation/1 chain (from the v2 fixture) + hap/1 with v4 fields + hap-org-policy/1 + hap-rejection/1 + hap-acting-delegation/1 + hap-role-view/1 + hap-withdrawal/1 (request scoped) + hap-duress/1 (approver scoped)",
        "description": "Organizational multi-approver profile v4. Cases HAP-042..HAP-058. Profile v4 keeps the v3.2 three-state verdict and adds quorum, any-one veto, terminal rejection, stage order, staff-ceiling accumulation, acting delegation and separation of duties. It does not modify HAP-001..HAP-041.",
        "execution_model": [
            "One verifier instance per case, steps in order. An accepted step consumes its counted approval ids and adds its amount to that root.",
            "Profile v4 evaluates every check below. Accept only when each one is proved.",
            "proved = the property was established. unproved = the evidence needed to establish it was not carried. false = the evidence was carried and the check failed.",
            "org_view is required. A missing org_view makes the org checks unproved, unless the weakened fields_opt_in flag skips them.",
            "The verifier counts spend itself per root inside split_window_s. caller_reported_spent_units is ignored unless the weakened trusts_caller_total flag is set.",
            "A signed rejection closes that request_id for this verifier. Later views that omit the envelope do not reopen it.",
            "Withdrawn_at == now and rejected_at == now block. The weakened tie_goes_to_execution flag lets the equal timestamp through.",
        ],
        "result_states": ["proved", "unproved", "false"],
        "format_alignment": {
            "per_check_reporting": "Each expected result lists every check the v4 verifier evaluated.",
            "with_99": "Per-check results use proved | unproved | false. unproved = fields needed to establish the property were not carried; false = fields present and the check failed. Overall decision is accept only if every evaluated check is proved.",
            "with_v3_2": "Profile v4 subclasses the v3.2 verifier and does not change profiles v2, v3, v3.1 or v3.2. These cases are a separate file.",
        },
        "fixture": FX,
        "cases": cases,
    }
    if [c["id"] for c in cases] != ["HAP-%03d" % i for i in range(42, 59)]:
        sys.exit("expected HAP-042..HAP-058")
    return doc


def main():
    doc = build()
    out = os.path.join(here, "hap_vectors_v4.json")
    with open(out, "w") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write("\n")
    print("wrote", out, len(doc["cases"]), "cases")


if __name__ == "__main__":
    main()
