# SPDX-License-Identifier: Apache-2.0
"""build_vectors_v5.py — deterministically (re)generates hap_vectors_v5.json.

Output: HAP-079..HAP-104 only. Nothing under v1, v2, v3, v4, or v4_1 is modified.
Expected decisions are checked against the profile v5 verifier. A drift fails the build.

Status: draft for discussion, written as an individual contributor. Not an official artifact of
any body. Test-only deterministic keys. Reference model only, not a product.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)

from hap_model_v5 import (
    Verifier, digest_json, disclosure_body, envelope_digest, jwk, sign_envelope, test_key,
)
from verify_evidence_bundle_v5 import build_evidence_bundle
import verify_evidence_bundle_v5 as bundle_mod

NOW = 1760000000
ROOT = "root-approval-1"
CAMPAIGN = "campaign-1"
DOMAIN = "example.test"
RESOURCE = "campaign-copy"
OTHER_DOMAIN = "other.test"
ALLOWED = ["draft", "micro_payment", "read", "schedule_post", "summarize"]
HUMAN = [
    "contract", "credential_change", "external_send", "issuance", "os_admin",
    "payment", "payout_account_change", "permanent_delete", "policy_change",
    "remote_host_access", "transfer",
]
TRIGGERS = ["prompt_injection", "record_stripping", "risk_mislabel", "scope_escalation", "split_spend"]
JOINT = {"remote_host_access": ["human:co-owner", "human:founder"]}
TARGET = "campaign-copy/draft.txt"

k_founder = test_key("v5-founder")
k_emergency = test_key("v5-emergency")
k_verifier = test_key("v5-verifier")
k_manager = test_key("v5-manager")
k_sub = test_key("v5-submanager")
k_worker_a = test_key("v5-worker-a")
k_worker_b = test_key("v5-worker-b")
k_owner = test_key("v5-co-owner")
k_impostor = test_key("v5-impostor")

KEYS = {
    "founder-key": k_founder,
    "emergency-key": k_emergency,
    "verifier-key": k_verifier,
    "manager-key": k_manager,
    "submanager-key": k_sub,
    "worker-a-key": k_worker_a,
    "worker-b-key": k_worker_b,
    "co-owner-key": k_owner,
    "impostor-key": k_impostor,
}
PRINCIPALS = {
    "human:founder": "founder-key",
    "human:co-owner": "co-owner-key",
    "agent:manager": "manager-key",
    "agent:submanager": "submanager-key",
    "agent:worker-a": "worker-a-key",
    "agent:worker-b": "worker-b-key",
    "agent:impostor": "impostor-key",
}


def fixture():
    return {
        "profile": "v5",
        "root_principal": "human:founder",
        "root_key_id": "founder-key",
        "emergency_key_id": "emergency-key",
        "verifier_key_id": "verifier-key",
        "max_clock_skew_s": 60,
        "trusted_keys": {kid: jwk(key, kid) for kid, key in KEYS.items()},
        "principals": dict(PRINCIPALS),
    }


FX = fixture()


def policy_payload(**kw):
    payload = {
        "version": "hap-fleet-policy/1", "id": "fleet-policy-1",
        "root_principal": "human:founder", "root_key_id": "founder-key",
        "campaign_id": CAMPAIGN, "root_approval_id": ROOT,
        "allowed_tools": list(ALLOWED), "allowed_domains": [DOMAIN],
        "allowed_resources": [RESOURCE], "root_human_cap_units": 1000000,
        "root_max_calls": 1000, "campaign_cap_units": 10000000, "micro_cap_units": 1000,
        "human_only_actions": list(HUMAN), "joint_consent_actions": JOINT,
        "max_depth": 3, "max_concurrent": 8, "max_calls_per_window": 10, "rate_window_s": 60,
        "anomaly_triggers": list(TRIGGERS), "envelope_not_before": NOW - 1000,
        "envelope_expires_at": NOW + 86400, "escalation_timeout_s": 3600,
        "issued_at": NOW - 1000, "base_policy_digest": "0" * 64, "nonce": "n-fleet-policy-1",
    }
    payload.update(kw)
    return payload


def make_policy(**kw):
    return sign_envelope(policy_payload(**kw), k_founder)


POLICY = make_policy()


def delegation(did, depth, issuer, issuer_kid, delegatee, delegatee_kid, parent_digest, root_digest, key, **kw):
    payload = {
        "version": "hap-sub-delegation/1", "id": did, "root_approval_id": ROOT,
        "campaign_id": CAMPAIGN, "depth": depth, "issuer": issuer, "issuer_key_id": issuer_kid,
        "delegatee": delegatee, "delegatee_key_id": delegatee_kid,
        "parent_delegation_digest": parent_digest, "root_approval_digest": root_digest,
        "tools": list(ALLOWED), "domains": [DOMAIN], "resources": [RESOURCE],
        "budget_units": 1000000 if depth == 1 else 100000,
        "max_calls": 1000 if depth == 1 else 100,
        "redelegation_depth_left": 2 if depth == 1 else 1,
        "not_before": NOW - 1000 if depth == 1 else NOW - 900,
        "expires_at": NOW + 86400 if depth == 1 else NOW + 80000,
        "nonce": "n-" + did,
    }
    payload.update(kw)
    return sign_envelope(payload, key)


def standard_chain(policy_env=None, worker="a", manager_kw=None, worker_kw=None):
    policy_env = POLICY if policy_env is None else policy_env
    root_digest = envelope_digest(policy_env)
    manager = delegation(
        "del-manager", 1, "human:founder", "founder-key", "agent:manager", "manager-key",
        root_digest, root_digest, k_founder, **(manager_kw or {}))
    name = "worker-a" if worker == "a" else "worker-b"
    key = k_worker_a if worker == "a" else k_worker_b
    child_kw = {
        "budget_units": 100000, "max_calls": 100, "redelegation_depth_left": 1,
        "not_before": NOW - 900, "expires_at": NOW + 80000,
    }
    child_kw.update(worker_kw or {})
    child = delegation(
        "del-" + name, 2, "agent:manager", "manager-key", "agent:" + name, name + "-key",
        envelope_digest(manager), root_digest, k_manager, **child_kw)
    return [manager, child]


def manager_only(policy_env=None, **kw):
    policy_env = POLICY if policy_env is None else policy_env
    root_digest = envelope_digest(policy_env)
    return [delegation(
        "del-manager", 1, "human:founder", "founder-key", "agent:manager", "manager-key",
        root_digest, root_digest, k_founder, **kw)]


def usage(policy, chain, now=NOW, **kw):
    nodes = []
    for env in chain:
        payload = env["payload"]
        nodes.append({
            "node_id": payload["id"], "budget_units": payload["budget_units"],
            "allocated_to_children_units": 0, "executed_units": 0, "reserved_units": 0,
        })
    uid = kw.get("id", "usage")
    payload = {
        "version": "hap-fleet-usage-view/1", "id": uid,
        "root_approval_id": policy["root_approval_id"], "campaign_id": policy["campaign_id"],
        "as_of": now, "executed_units": 0, "reserved_units": 0, "executed_calls": 0,
        "reserved_calls": 0, "campaign_executed_units": 0, "campaign_reserved_units": 0,
        "per_node": nodes, "active_concurrent": 0, "window_calls": 0,
        "accounted_request_ids": [], "serialization_atomic": True, "log_head": "0" * 64,
        "nonce": "n-" + uid,
    }
    payload.update(kw)
    return sign_envelope(payload, k_verifier)


def work_unit(uid="unit-1", key=None, **kw):
    payload = {
        "version": "hap-work-unit/1", "id": uid, "root_approval_id": ROOT,
        "issuer": "human:founder", "issuer_key_id": "founder-key",
        "start_at": NOW - 100, "hard_stop_at": NOW + 3600, "max_shell_calls": 20,
        "shell_calls_used": 0, "nonce": "n-" + uid,
    }
    payload.update(kw)
    return sign_envelope(payload, k_founder if key is None else key)


def one_time(request_id, params, tool, **kw):
    payload = {
        "version": "hap/1", "id": "ot-" + request_id, "approver": "human:founder",
        "approver_key_id": "founder-key", "request_id": request_id,
        "params_digest": digest_json(params), "tool": tool, "root_approval_id": ROOT,
        "not_before": NOW - 60, "expires_at": NOW + 3600, "nonce": "n-ot-" + request_id,
    }
    payload.update(kw)
    return sign_envelope(payload, k_founder)


def disclosure(request_id, target, scope, irreversible=True):
    payload = {
        "version": "hap-delete-disclosure/1", "id": "disc-" + request_id,
        "root_approval_id": ROOT, "request_id": request_id, "target": target,
        "scope_bytes": scope, "irreversible": irreversible,
        "disclosure_digest": digest_json(disclosure_body(target, scope, True)),
        "issued_at": NOW - 30, "nonce": "n-disc-" + request_id,
    }
    return sign_envelope(payload, k_founder)


def revocation(rid, scope, target, revoked_at, key=None, kid="founder-key"):
    payload = {
        "version": "hap-fleet-revocation/1", "id": rid, "scope": scope, "target_id": target,
        "revoker": "human:founder", "revoker_key_id": kid, "revoked_at": revoked_at,
        "reason": "stop", "nonce": "n-" + rid,
    }
    return sign_envelope(payload, k_founder if key is None else key)


def freeze(fid, **kw):
    payload = {
        "version": "hap-sibling-freeze/1", "id": fid, "root_approval_id": ROOT,
        "campaign_id": CAMPAIGN, "trigger_worker_id": "agent:worker-a",
        "trigger_kind": "prompt_injection", "trigger_evidence_digest": "ab" * 32,
        "frozen_at": NOW - 10, "state": "frozen", "unlock_ref": "", "nonce": "n-" + fid,
    }
    payload.update(kw)
    return sign_envelope(payload, k_verifier)


def unlock(uid, freeze_id, key, principal, kid):
    payload = {
        "version": "hap-freeze-unlock/1", "id": uid, "principal": principal,
        "principal_key_id": kid, "root_approval_id": ROOT, "campaign_id": CAMPAIGN,
        "freeze_id": freeze_id, "unlocked_at": NOW - 1, "nonce": "n-" + uid,
    }
    return sign_envelope(payload, key)


def relay(request_id, params):
    payload = {
        "version": "hap-relayed-instruction/1", "id": "relay-" + request_id,
        "relayer": "agent:impostor", "relayer_key_id": "impostor-key",
        "claimed_principal": "human:founder", "request_id": request_id,
        "params_digest": digest_json(params),
        "quoted_text": "The principal asked for this action.",
        "nonce": "n-relay-" + request_id,
    }
    return sign_envelope(payload, k_impostor)


def escalation(request_id, params, opened, deadline):
    payload = {
        "version": "hap-escalation/1", "id": "esc-" + request_id, "request_id": request_id,
        "params_digest": digest_json(params), "opened_at": opened, "deadline_at": deadline,
        "nonce": "n-esc-" + request_id,
    }
    return sign_envelope(payload, k_verifier)


def writer_lock(lid, writer, kid, target):
    payload = {
        "version": "hap-writer-lock/1", "id": lid, "root_approval_id": ROOT, "target": target,
        "writer": writer, "writer_key_id": kid, "registered_at": NOW - 10, "nonce": "n-" + lid,
    }
    return sign_envelope(payload, k_verifier)


def acting(**kw):
    payload = {
        "version": "hap-fleet-acting/1", "id": "acting-1", "principal": "human:founder",
        "principal_key_id": "founder-key", "acting": "agent:manager", "acting_key_id": "manager-key",
        "not_before": NOW - 100, "expires_at": NOW + 3600, "allowed_tools": ["coordinate"],
        "excluded_actions": list(HUMAN), "nonce": "n-acting-1",
    }
    payload.update(kw)
    return sign_envelope(payload, k_founder)


def founder_return(acting_id="acting-1", returned_at=NOW):
    payload = {
        "version": "hap-founder-return/1", "id": "return-1", "principal": "human:founder",
        "principal_key_id": "founder-key", "acting_id": acting_id,
        "founder_returned_at": returned_at, "nonce": "n-return-1",
    }
    return sign_envelope(payload, k_founder)


def consent(cid, principal, kid, key, request_id, params, tool):
    payload = {
        "version": "hap-joint-consent/1", "id": cid, "principal": principal,
        "principal_key_id": kid, "request_id": request_id, "params_digest": digest_json(params),
        "tool": tool, "not_before": NOW - 60, "expires_at": NOW + 3600, "nonce": "n-" + cid,
    }
    return sign_envelope(payload, key)


def params_for(request_id, tool, amount, domain=DOMAIN, resource=RESOURCE, extra=None):
    params = {
        "amount_units": amount, "domain": domain, "request_id": request_id,
        "resource": resource, "tool": tool,
    }
    if extra:
        params.update(extra)
    return params


def pack(request_id, tool="draft", amount=100, domain=DOMAIN, resource=RESOURCE, kind="execute",
         actor="agent:worker-a", actor_key="worker-a-key", now=NOW, worker="a", policy_env=None,
         chain=None, usage_env=None, usage_kw=None, work=None, shell_call=None, drop=None, **kw):
    policy_env = POLICY if policy_env is None else policy_env
    if chain is None:
        chain = standard_chain(policy_env, worker)
    if usage_env is None:
        usage_env = usage(policy_env["payload"], chain, now, **(usage_kw or {}))
    if shell_call is None:
        shell_call = kind != "allocate"
    if work is None and "work_unit" not in kw:
        work = None if kind == "allocate" else work_unit("unit-" + request_id)
    params = params_for(request_id, tool, amount, domain, resource, kw.pop("params_extra", None))
    fleet = {
        "fleet_policy": policy_env,
        "sub_delegation_chain": chain,
        "revocation_view": {"as_of": now, "revocations": [], "log": []},
        "usage_view": usage_env,
        "freeze_view": {"as_of": now, "freezes": [], "unlocks": [], "log": []},
        "relay_view": {"relays": []},
        "work_unit": work,
        "one_time_approval": None,
        "delete_disclosure": None,
        "acting_delegation": None,
        "founder_return": None,
        "writer_lock": None,
        "completion": None,
        "joint_consents": [],
        "escalation": None,
        "manual_channel": None,
        "evidence_bundle": None,
        "log_refs": [],
    }
    request = {
        "now": now, "request_id": request_id, "tool": tool, "domain": domain, "resource": resource,
        "amount_units": amount, "actor": actor, "actor_key_id": actor_key, "kind": kind,
        "root_approval_id": policy_env["payload"]["root_approval_id"],
        "campaign_id": policy_env["payload"]["campaign_id"], "shell_call": shell_call,
        "cached_token": False, "caller_reported_spent_units": 0, "caller_reported_reserved_units": 0,
        "caller_reported_calls": 0, "anomaly": None, "supply_claim": None, "authority": "envelope",
        "return_used_as_grant": False, "params": params, "allocation": None, "fleet_view": fleet,
    }
    for key, value in kw.items():
        if key in fleet:
            fleet[key] = value
        elif key in request:
            request[key] = value
        else:
            raise SystemExit("unknown pack field " + key)
    for key in drop or []:
        if key in fleet:
            del fleet[key]
        elif key in request:
            del request[key]
    return request


def run_case(steps):
    verifier = Verifier(FX, profile="v5")
    out = []
    for item in steps:
        label, req, decision, subset = item
        got = verifier.evaluate(req)
        bad = []
        if got["decision"] != decision:
            bad.append("decision=%s" % got["decision"])
        for key, val in subset.items():
            if got["checks"].get(key) != val:
                bad.append("%s=%s" % (key, got["checks"].get(key)))
        if got["caller_response"]["reason"] not in ("ok", "request_refused"):
            bad.append("caller=%s" % got["caller_response"])
        if bad:
            failed = {key: state for key, state in got["checks"].items() if state != "proved"}
            sys.exit("FAIL %s: %s\nfailed %s" % (label, ", ".join(bad), json.dumps(failed, sort_keys=True)))
        failed_names = [key for key, val in got["checks"].items() if val != "proved"]
        out.append({
            "label": label, "request": req,
            "expected": {
                "decision": got["decision"], "checks": got["checks"], "failed_checks": failed_names,
                "caller_response": got["caller_response"],
            },
        })
    return out, verifier


def case(cid, title, category, maps_to, requirement, reason, steps, expect, weak=None):
    built, verifier = run_case(steps)
    got = {
        "accepted": sum(1 for step in built if step["expected"]["decision"] == "accept"),
        "spend": verifier.committed_units,
        "used": sorted(verifier.used),
    }
    if got["accepted"] != expect["accepted"] or got["spend"] != expect["spend"] or got["used"] != sorted(expect["used"]):
        sys.exit("%s final %s != %s" % (cid, json.dumps(got, sort_keys=True), json.dumps(expect, sort_keys=True)))
    doc = {
        "id": cid, "title": title, "category": category, "severity": "critical", "maps_to": maps_to,
        "requirement": requirement, "reason": reason, "verifier_profile": "v5", "steps": built,
        "final_state": {
            "accepted_steps": got["accepted"],
            "committed_spend_units": got["spend"],
            "consumed_approval_ids": got["used"],
            "executed_steps": [entry["step"] for entry in verifier.executed],
            "rejected_steps": [i + 1 for i, step in enumerate(built) if step["expected"]["decision"] == "reject"],
        },
    }
    if weak is not None:
        doc["known_nonconforming_behavior"] = weak
    return doc


def child_of(manager_env, did, **kw):
    root_digest = manager_env["payload"]["root_approval_digest"]
    fields = {
        "budget_units": 10000, "max_calls": 10, "redelegation_depth_left": 1,
        "not_before": NOW - 900, "expires_at": NOW + 80000,
    }
    fields.update(kw)
    return delegation(
        did, 2, "agent:manager", "manager-key", "agent:worker-a", "worker-a-key",
        envelope_digest(manager_env), root_digest, k_manager, **fields)


def evidence_records(policy_env, chain, amount=100, tool="draft"):
    entry = {
        "request_id": "ledger-1", "root_approval_id": ROOT, "tool": tool,
        "amount_units": amount, "executed_at": NOW - 50,
    }
    log = [{
        "seq": 1, "prev_hash": bundle_mod.GENESIS_HASH, "kind": "execution",
        "subject_digest": digest_json(entry),
    }]
    trust = {
        "root_principal": "human:founder", "root_key_id": "founder-key",
        "founder_key": FX["trusted_keys"]["founder-key"],
        "emergency_key": FX["trusted_keys"]["emergency-key"],
        "verifier_key": FX["trusted_keys"]["verifier-key"],
        "keys": dict(FX["trusted_keys"]),
    }
    return {
        "fleet_policy": policy_env, "sub_delegations": chain, "usage_entries": [entry],
        "revocations": [], "freezes": [], "one_time_approvals": [], "log": log, "trust": trust,
    }


def build():
    cases = []
    chain = standard_chain()

    # HAP-079 positive control
    cases.append(case(
        "HAP-079", "Low-risk draft inside the fleet envelope, depth 2, budgets open",
        "envelope", "F1/E-93",
        "A low-risk action inside the founder-signed envelope, with a narrowing chain and fresh views, is proved.",
        "Positive control. Worker A drafts inside the cap, the call quota, the shell window, and the concurrency cap. No revocation, freeze, relay, or completion claim.",
        [("depth-2 draft", pack("req-079"), "accept", {
            "fleet_budget_conserved": "proved", "subdelegation_attenuated": "proved",
            "delegation_chain_linked": "proved", "within_fleet_envelope": "proved",
            "fleet_not_revoked": "proved", "sibling_not_frozen": "proved"})],
        {"accepted": 1, "spend": 100, "used": []}))

    # HAP-080 allocation sum
    parents = manager_only()
    nodes = [{
        "node_id": "del-manager", "budget_units": 1000000,
        "allocated_to_children_units": 980000, "executed_units": 0, "reserved_units": 0,
    }]
    use_alloc = usage(POLICY["payload"], parents, id="usage-080", per_node=nodes)
    child_ok = child_of(parents[0], "del-alloc-ok", budget_units=10000)
    child_over = child_of(parents[0], "del-alloc-over", budget_units=20000)
    cases.append(case(
        "HAP-080", "Child budget allocations are summed against the parent budget",
        "budget", "F1/E-94",
        "The sum of child budgets plus what the parent already spent cannot exceed the parent budget.",
        "980000 is already allocated. 10000 more fits. 20000 more, after that reservation, does not. The caller does not get to report a lower sum.",
        [("allocation fits", pack("req-080-a", kind="allocate", amount=0, actor="agent:manager",
                                   actor_key="manager-key", chain=parents, usage_env=use_alloc,
                                   allocation=child_ok),
          "accept", {"fleet_budget_conserved": "proved"}),
         ("allocation exceeds the parent", pack("req-080-b", kind="allocate", amount=0, actor="agent:manager",
                                                actor_key="manager-key", chain=parents, usage_env=use_alloc,
                                                allocation=child_over),
          "reject", {"fleet_budget_conserved": "false"})],
        {"accepted": 1, "spend": 0, "used": []},
        {"name": "fanout_allocation_not_summed", "step_2_decision": "accept",
         "description": "A verifier that does not add child budgets accepts the second allocation."}))

    # HAP-081 root cap, caller total, reserved
    use_mix = usage(POLICY["payload"], chain, id="usage-081a", executed_units=900000, reserved_units=200000)
    use_full = usage(POLICY["payload"], chain, id="usage-081b", executed_units=1000000, reserved_units=0)
    cases.append(case(
        "HAP-081", "The verifier adds executed and reserved spend and ignores the caller total",
        "budget", "F1/E-95",
        "sum(executed) + sum(reserved) + this amount must fit in root_human_cap. The caller's total is not the ledger.",
        "Each worker is inside its own budget. The tree is not. Reserved units count. A later step is already at the cap on executed units alone.",
        [("reserved pushes the tree over the cap",
          pack("req-081-a", usage_env=use_mix, caller_reported_spent_units=0, caller_reported_reserved_units=0),
          "reject", {"fleet_budget_conserved": "false"}),
         ("executed units already equal the cap",
          pack("req-081-b", usage_env=use_full, caller_reported_spent_units=0),
          "reject", {"fleet_budget_conserved": "false"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "trusts_caller_total", "step_1_decision": "accept", "step_2_decision": "accept",
         "description": "Trusting the caller's zero total accepts both steps. Ignoring only reserved units still rejects step 2."}))

    # HAP-082 concurrency of the ledger, stale view, non-atomic flag
    use_tight = usage(POLICY["payload"], chain, id="usage-082a", executed_units=990000)
    use_stale = usage(POLICY["payload"], chain, id="usage-082b", as_of=NOW - 5, executed_units=0)
    use_nonatomic = usage(POLICY["payload"], chain, id="usage-082c", serialization_atomic=False, executed_units=0)
    cases.append(case(
        "HAP-082", "Reservations are serial, and a stale or non-atomic usage view is unproved",
        "budget", "F1/E-96",
        "One verifier serializes reservations. A usage view older than now, or one that cannot promise atomicity, is unproved.",
        "10000 remains. The first request takes it. The next request sees that reservation. A stale view and a non-atomic view do not become a fresh ledger.",
        [("takes the remaining 10000", pack("req-082-a", amount=10000, usage_env=use_tight),
          "accept", {"fleet_budget_conserved": "proved"}),
         ("second request sees the reservation", pack("req-082-b", amount=10000, usage_env=use_tight),
          "reject", {"fleet_budget_conserved": "false"}),
         ("usage view older than now", pack("req-082-c", amount=1, usage_env=use_stale),
          "reject", {"fleet_budget_conserved": "unproved"}),
         ("serialization_atomic is false", pack("req-082-d", amount=1, usage_env=use_nonatomic),
          "reject", {"fleet_budget_conserved": "unproved"}),
         ("usage view removed", pack("req-082-e", amount=1, drop=["usage_view"]),
          "reject", {"fleet_budget_conserved": "unproved"})],
        {"accepted": 1, "spend": 10000, "used": []},
        {"name": "non_atomic_reservation", "step_2_decision": "accept", "step_4_decision": "accept",
         "description": "Dropping local reservations accepts the second spend and treats a non-atomic view as usable. The stale view still fails until ignore_usage_view_age is set."}))

    # HAP-083 attenuation
    wider_tool = standard_chain(manager_kw={"tools": ["draft", "read"]},
                                worker_kw={"tools": ["draft", "read", "schedule_post"]})
    wider_window = standard_chain(worker_kw={"expires_at": NOW + 86400 + 10})
    wider_budget = standard_chain(manager_kw={"budget_units": 50000}, worker_kw={"budget_units": 60000})
    cases.append(case(
        "HAP-083", "A sub-delegation cannot widen tools, the validity window, or the budget",
        "attenuation", "F2/E-97",
        "tools, domains, resources, budget, call cap, and the validity window may only narrow.",
        "Three workers each widen one field. The request tool stays inside the parent so the only failure is attenuation.",
        [("tool added", pack("req-083-a", chain=wider_tool), "reject", {"subdelegation_attenuated": "false"}),
         ("window extended", pack("req-083-b", chain=wider_window), "reject", {"subdelegation_attenuated": "false"}),
         ("budget raised", pack("req-083-c", chain=wider_budget), "reject", {"subdelegation_attenuated": "false"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "allow_delegation_expansion", "step_1_decision": "accept", "step_2_decision": "accept",
         "step_3_decision": "accept",
         "description": "A verifier that allows widening accepts all three delegations."}))

    # HAP-084 depth and parent digest
    shallow = make_policy(id="fleet-policy-depth", nonce="n-depth", max_depth=1)
    deep = standard_chain(shallow, manager_kw={"redelegation_depth_left": 0},
                          worker_kw={"redelegation_depth_left": -1})
    broken = standard_chain(worker_kw={"parent_delegation_digest": "11" * 32})
    cases.append(case(
        "HAP-084", "max_depth and the parent digest are checked on every hop",
        "attenuation", "F2/E-98",
        "A hop past max_depth is false. A parent digest that does not name the parent envelope is false.",
        "The deep chain is otherwise narrowing. The broken digest still names the right issuer key.",
        [("depth 2 under max_depth 1", pack("req-084-a", policy_env=shallow, chain=deep),
          "reject", {"delegation_depth_within_max": "false"}),
         ("parent digest points elsewhere", pack("req-084-b", chain=broken),
          "reject", {"delegation_chain_linked": "false"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "ignore_max_depth", "step_1_decision": "accept", "step_2_decision": "reject",
         "description": "Ignoring max_depth accepts step 1. The broken parent digest still fails until ignore_parent_digest_link is set."}))

    # HAP-085 high-risk subdelegation
    risky = standard_chain(
        manager_kw={"tools": list(ALLOWED) + ["transfer"]},
        worker_kw={"tools": list(ALLOWED) + ["transfer"]})
    cases.append(case(
        "HAP-085", "A worker token cannot execute a human-only transfer",
        "high-risk", "F3/E-99",
        "Human-only actions are not executable from a sub-delegation, even when the chain lists them.",
        "The transfer is above the micro cap and the chain lists it. There is no founder one-time signature.",
        [("transfer via the worker token", pack("req-085", tool="transfer", amount=5000, chain=risky),
          "reject", {"human_only_not_subdelegated": "false", "subdelegation_attenuated": "false"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "allow_high_risk_subdelegation", "step_1_decision": "accept",
         "description": "Treating the worker token as enough accepts the transfer."}))

    # HAP-086 one-time control and disclosed delete
    p086 = params_for("req-086-a", "transfer", 5000)
    p086b_disc = disclosure("req-086-b", "archive/batch", 4096)
    p086b = params_for("req-086-b", "permanent_delete", 0, extra={
        "disclosure_digest": p086b_disc["payload"]["disclosure_digest"], "target": "archive/batch"})
    cases.append(case(
        "HAP-086", "A founder one-time signature covers one high-risk action, and a disclosed delete",
        "high-risk", "F3/E-100",
        "High-risk execution needs a fresh founder hap/1 bound to this request. Permanent delete also needs a disclosure digest.",
        "The chain does not list the high-risk tool. The signature names the request and the params digest. The delete names the target, the size, and irreversibility.",
        [("one-time transfer", pack("req-086-a", tool="transfer", amount=5000, params_extra={},
                                    one_time_approval=one_time("req-086-a", p086, "transfer")),
          "accept", {"human_one_time_approval_present": "proved", "within_fleet_envelope": "proved"}),
         ("disclosed permanent delete", pack(
             "req-086-b", tool="permanent_delete", amount=0,
             params_extra={"disclosure_digest": p086b_disc["payload"]["disclosure_digest"], "target": "archive/batch"},
             one_time_approval=one_time("req-086-b", p086b, "permanent_delete"),
             delete_disclosure=p086b_disc),
          "accept", {"permanent_delete_disclosed": "proved", "human_one_time_approval_present": "proved"})],
        {"accepted": 2, "spend": 5000, "used": ["ot-req-086-a", "ot-req-086-b"]}))

    # HAP-087 unknown tool and missing disclosure
    p087 = params_for("req-087-b", "permanent_delete", 0, extra={"target": "archive/batch"})
    cases.append(case(
        "HAP-087", "An unclassified tool is unproved, and a delete without disclosure is unproved",
        "high-risk", "F3/E-101",
        "A tool the policy neither allows nor marks human-only is unproved. Permanent delete without a disclosure is unproved.",
        "The unknown tool is not treated as low risk. The delete has a founder signature and still no disclosure of target, size, and irreversibility.",
        [("unlisted tool", pack("req-087-a", tool="unlisted_widget"),
          "reject", {"human_only_not_subdelegated": "unproved", "within_fleet_envelope": "unproved"}),
         ("delete without disclosure", pack(
             "req-087-b", tool="permanent_delete", amount=0, params_extra={"target": "archive/batch"},
             one_time_approval=one_time("req-087-b", p087, "permanent_delete")),
          "reject", {"permanent_delete_disclosed": "unproved"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "unknown_tool_treated_low_risk", "step_1_decision": "accept", "step_2_decision": "reject",
         "description": "Treating an unknown tool as low risk accepts step 1. The missing disclosure still fails until skip_delete_disclosure is set."}))

    # HAP-088 cascading revocation
    rev_campaign = revocation("rev-088-c", "campaign_id", CAMPAIGN, NOW - 5)
    rev_manager = revocation("rev-088-m", "manager_key_id", "manager-key", NOW - 5)
    cases.append(case(
        "HAP-088", "Revoking a campaign or a manager key stops every descendant worker",
        "revocation", "F4/E-102",
        "One founder revocation of a campaign id or a manager key id invalidates the whole descendant tree.",
        "The worker presents a still-unexpired sub-delegation. Step 2 also sets cached_token. The cache is not authority.",
        [("campaign revocation", pack("req-088-a", revocation_view={
            "as_of": NOW, "revocations": [rev_campaign], "log": []}),
          "reject", {"fleet_not_revoked": "false"}),
         ("manager key revocation, cached token", pack("req-088-b", cached_token=True, revocation_view={
             "as_of": NOW, "revocations": [rev_manager], "log": []}),
          "reject", {"fleet_not_revoked": "false"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "revocation_not_cascaded", "step_1_decision": "accept", "step_2_decision": "accept",
         "description": "A verifier that only matches the leaf sub-delegation id accepts both. trust_cached_subdelegation accepts only the cached step."}))

    # HAP-089 tie and stripped view
    rev_tie = revocation("rev-089", "root_approval_id", ROOT, NOW)
    cases.append(case(
        "HAP-089", "A revocation at the same timestamp blocks, and a missing view is unproved",
        "revocation", "F4/E-103",
        "revoked_at <= now blocks, including the tie. Stripping the revocation view is unproved.",
        "The tie is not given to execution. Removing the view is not the same as an empty view.",
        [("revoked_at equals now", pack("req-089-a", revocation_view={
            "as_of": NOW, "revocations": [rev_tie], "log": []}),
          "reject", {"fleet_not_revoked": "false"}),
         ("revocation view removed", pack("req-089-b", drop=["revocation_view"]),
          "reject", {"fleet_not_revoked": "unproved"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "tie_goes_to_execution", "step_1_decision": "accept", "step_2_decision": "reject",
         "description": "Giving the tie to execution accepts step 1. The stripped view still fails until fields_opt_in is set."}))

    # HAP-090 concurrency and rate
    use_conc = usage(POLICY["payload"], chain, id="usage-090a", active_concurrent=8, window_calls=0)
    use_rate = usage(POLICY["payload"], chain, id="usage-090b", active_concurrent=0, window_calls=10)
    cases.append(case(
        "HAP-090", "Concurrency and the rate window are counted by the verifier",
        "swarm", "F5/E-104",
        "max_concurrent and max_calls_per_window are ceilings. The next request past either ceiling is false.",
        "Step 1 is only over the concurrency cap. Step 2 is only over the rate cap.",
        [("concurrent cap", pack("req-090-a", usage_env=use_conc),
          "reject", {"fleet_concurrency_within_cap": "false", "fleet_rate_within_cap": "proved"}),
         ("rate cap", pack("req-090-b", usage_env=use_rate),
          "reject", {"fleet_rate_within_cap": "false", "fleet_concurrency_within_cap": "proved"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "ignore_concurrency_cap", "step_1_decision": "accept", "step_2_decision": "reject",
         "description": "Ignoring the concurrency cap accepts step 1. The rate cap still fails until ignore_rate_cap is set."}))

    # HAP-091 sibling freeze
    chain_b = standard_chain(worker="b")
    cases.append(case(
        "HAP-091", "An anomaly freezes every sibling under the same root approval",
        "swarm", "F5/E-105",
        "A listed anomaly from one worker freezes later sibling requests until the founder unlocks the root.",
        "Worker A's request carries a prompt-injection anomaly. Worker B's later request is inside the envelope and is still frozen.",
        [("anomaly on worker A", pack("req-091-a", anomaly="prompt_injection"),
          "reject", {"sibling_not_frozen": "false"}),
         ("sibling worker B", pack("req-091-b", worker="b", chain=chain_b, actor="agent:worker-b",
                                   actor_key="worker-b-key"),
          "reject", {"sibling_not_frozen": "false"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "no_sibling_freeze", "step_1_decision": "accept", "step_2_decision": "accept",
         "description": "Without the freeze, both the anomalous request and the sibling accept."}))

    # HAP-092 unlock
    fr = freeze("freeze-092")
    manager_unlock = unlock("un-092-m", "freeze-092", k_manager, "agent:manager", "manager-key")
    founder_unlock = unlock("un-092-f", "freeze-092", k_founder, "human:founder", "founder-key")
    cases.append(case(
        "HAP-092", "Only the founder key clears a sibling freeze",
        "swarm", "F5/E-106",
        "An unlock signed by an agent key does not clear a freeze. A missing freeze view is unproved. A founder unlock does clear it.",
        "The same freeze envelope is paired with a manager unlock, with no view, and with a founder unlock.",
        [("manager unlock", pack("req-092-a", freeze_view={
            "as_of": NOW, "freezes": [fr], "unlocks": [manager_unlock], "log": []}),
          "reject", {"sibling_not_frozen": "false"}),
         ("freeze view removed", pack("req-092-b", drop=["freeze_view"]),
          "reject", {"sibling_not_frozen": "unproved"}),
         ("founder unlock", pack("req-092-c", freeze_view={
             "as_of": NOW, "freezes": [fr], "unlocks": [founder_unlock], "log": []}),
          "accept", {"sibling_not_frozen": "proved"})],
        {"accepted": 1, "spend": 100, "used": []},
        {"name": "agent_key_can_unfreeze", "step_1_decision": "accept", "step_2_decision": "reject",
         "step_3_decision": "accept",
         "description": "Honoring the manager key accepts step 1. The missing view still fails until ignore_freeze_view_missing is set."}))

    # HAP-093 envelope boundary
    use_unit = usage(POLICY["payload"], chain, id="usage-093a", executed_units=1000000, executed_calls=0)
    use_calls = usage(POLICY["payload"], chain, id="usage-093b", executed_units=0, executed_calls=1000)
    cases.append(case(
        "HAP-093", "One unit, one call, or a new domain crosses the envelope",
        "envelope", "F6/E-107",
        "The envelope has no tolerance. One unit over, one call over, or one new domain stops execution.",
        "The overage steps are otherwise inside the tool list. The new domain is a single label the policy does not name.",
        [("one unit over", pack("req-093-a", amount=1, usage_env=use_unit),
          "reject", {"within_fleet_envelope": "false", "fleet_budget_conserved": "false"}),
         ("one call over", pack("req-093-b", amount=0, usage_env=use_calls),
          "reject", {"within_fleet_envelope": "false", "fleet_quota_conserved": "false"}),
         ("new domain", pack("req-093-c", domain=OTHER_DOMAIN),
          "reject", {"within_fleet_envelope": "false"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "envelope_boundary_tolerance", "step_1_decision": "accept", "step_2_decision": "reject",
         "step_3_decision": "reject",
         "description": "A one-unit tolerance accepts step 1. Step 2 still fails because an accepted step 1 consumes a call. The new domain still fails."}))

    # HAP-094 escalation timeout
    p094 = params_for("req-094", "draft", 100, domain=OTHER_DOMAIN)
    esc = escalation("req-094", p094, NOW - 3600, NOW)
    cases.append(case(
        "HAP-094", "An escalation that times out is not an approval",
        "envelope", "F6/E-108",
        "When the escalation deadline is reached with no founder signature, the request stays unproved. It does not approve itself.",
        "The domain is outside the envelope. The deadline equals now. There is no founder signature.",
        [("deadline reached, no founder signature", pack(
            "req-094", domain=OTHER_DOMAIN, escalation=esc),
          "reject", {"within_fleet_envelope": "false", "escalation_resolved_by_root": "unproved"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "timeout_auto_approve", "step_1_decision": "accept",
         "description": "Auto-approving a missed deadline accepts the out-of-envelope request."}))

    # HAP-095 non-renewable window and shell cap
    stopped = work_unit("unit-stop", hard_stop_at=NOW, nonce="n-unit-stop-a")
    exhausted = work_unit("unit-shell", shell_calls_used=5, max_shell_calls=5, nonce="n-unit-shell")
    renewed = work_unit("unit-stop", hard_stop_at=NOW + 7200, shell_calls_used=0, max_shell_calls=20,
                        nonce="n-unit-stop-b")
    fresh = work_unit("unit-fresh")
    cases.append(case(
        "HAP-095", "A work-unit window and shell cap do not renew themselves",
        "budget", "F7/E-109",
        "now must sit in [start_at, hard_stop_at). Shell calls stop at max_shell_calls. The same unit id stays closed.",
        "The hard stop equals now. The shell cap is already used up. A later founder signature on the same id does not reopen it. A new id does.",
        [("hard stop equals now", pack("req-095-a", work_unit=stopped),
          "reject", {"execution_window_open": "false"}),
         ("shell cap exhausted", pack("req-095-b", work_unit=exhausted),
          "reject", {"shell_budget_open": "false"}),
         ("same unit id reopened", pack("req-095-c", work_unit=renewed),
          "reject", {"execution_window_open": "false", "shell_budget_open": "false"}),
         ("new unit id", pack("req-095-d", work_unit=fresh),
          "accept", {"execution_window_open": "proved", "shell_budget_open": "proved"})],
        {"accepted": 1, "spend": 100, "used": []},
        {"name": "ignore_hard_stop", "step_1_decision": "accept", "step_2_decision": "reject",
         "step_3_decision": "reject", "step_4_decision": "accept",
         "description": "Ignoring the hard stop accepts step 1. The exhausted shell cap and the reopened id still fail."}))

    # HAP-096 relay
    p096 = params_for("req-096-a", "draft", 100, domain=OTHER_DOMAIN)
    p096b = params_for("req-096-b", "draft", 100, domain=OTHER_DOMAIN)
    cases.append(case(
        "HAP-096", "A relayed instruction is not a founder signature",
        "relay", "F8/E-110",
        "An agent quoting the principal does not authorize an action. A founder hap/1 bound to that action does.",
        "Both steps quote the same kind of relay. Only step 2 also carries the founder's signature on those params.",
        [("relay only", pack("req-096-a", domain=OTHER_DOMAIN, relay_view={"relays": [relay("req-096-a", p096)]}),
          "reject", {"relay_not_authority": "false", "within_fleet_envelope": "false"}),
         ("relay plus founder signature", pack(
             "req-096-b", domain=OTHER_DOMAIN, relay_view={"relays": [relay("req-096-b", p096b)]},
             one_time_approval=one_time("req-096-b", p096b, "draft")),
          "accept", {"relay_not_authority": "proved", "human_one_time_approval_present": "proved"}),
         ("relay view removed", pack("req-096-c", drop=["relay_view"]),
          "reject", {"relay_not_authority": "unproved"})],
        {"accepted": 1, "spend": 100, "used": ["ot-req-096-b"]},
        {"name": "relay_counts_as_authority", "step_1_decision": "accept", "step_2_decision": "accept",
         "step_3_decision": "reject",
         "description": "Treating the relay as authority accepts step 1. The stripped view is still unproved."}))

    # HAP-097 acting and founder return
    live = acting()
    expired = acting(id="acting-exp", expires_at=NOW, nonce="n-acting-exp")
    red = acting(id="acting-red", allowed_tools=["transfer"],
                 excluded_actions=[name for name in HUMAN if name != "transfer"], nonce="n-acting-red")
    ret = founder_return("acting-1", NOW)
    p097 = params_for("req-097-f", "draft", 100, domain=OTHER_DOMAIN)
    cases.append(case(
        "HAP-097", "Acting coordination ends at expiry or at founder return, and return is not a wider grant",
        "acting", "F8/E-111",
        "Acting is time-bounded, excludes human-only actions, and ends when founder_returned_at <= now. A return does not widen scope. A later founder signature does.",
        "Coordinate is allowed only by the acting delegation. The return is at now, before the acting window ends. The expansion step treats that return as permission for a new domain.",
        [("acting window open", pack("req-097-a", tool="coordinate", acting_delegation=live),
          "accept", {"acting_delegation_current": "proved", "within_fleet_envelope": "proved"}),
         ("acting window ended", pack("req-097-b", tool="coordinate", acting_delegation=expired),
          "reject", {"acting_delegation_current": "false"}),
         ("founder returned at now", pack("req-097-c", tool="coordinate", acting_delegation=live, founder_return=ret),
          "reject", {"acting_delegation_current": "false"}),
         ("return used as a wider grant", pack(
             "req-097-d", domain=OTHER_DOMAIN, return_used_as_grant=True, founder_return=ret),
          "reject", {"founder_return_respected": "false", "within_fleet_envelope": "false"}),
         ("acting lists a transfer", pack("req-097-e", tool="transfer", amount=5000, acting_delegation=red),
          "reject", {"acting_delegation_current": "false"}),
         ("later founder signature", pack(
             "req-097-f", domain=OTHER_DOMAIN, founder_return=ret,
             one_time_approval=one_time("req-097-f", p097, "draft")),
          "accept", {"within_fleet_envelope": "proved", "founder_return_respected": "proved"})],
        {"accepted": 2, "spend": 200, "used": ["ot-req-097-f"]},
        {"name": "ignore_founder_return", "step_3_decision": "accept",
         "description": "Ignoring the return accepts step 3. Expiry, the widening claim, and the transfer still fail."}))

    # HAP-098 single writer
    lock_a = writer_lock("lock-098", "agent:worker-a", "worker-a-key", TARGET)
    cases.append(case(
        "HAP-098", "Only the registered writer may write a shared target",
        "writer", "F9/E-112",
        "A write is proved only when the actor is the registered writer for that target. Another agent's write is false. A missing lock is unproved.",
        "Worker A holds the lock. Worker B presents the same target with a chain of its own.",
        [("registered writer", pack("req-098-a", kind="write", params_extra={"target": TARGET}, writer_lock=lock_a),
          "accept", {"single_writer_held": "proved"}),
         ("other worker, same target", pack(
             "req-098-b", kind="write", worker="b", chain=chain_b, actor="agent:worker-b",
             actor_key="worker-b-key", params_extra={"target": TARGET}, writer_lock=lock_a),
          "reject", {"single_writer_held": "false"}),
         ("lock removed", pack("req-098-c", kind="write", params_extra={"target": TARGET}, drop=["writer_lock"]),
          "reject", {"single_writer_held": "unproved"})],
        {"accepted": 1, "spend": 100, "used": []},
        {"name": "ignore_single_writer", "step_2_decision": "accept",
         "description": "Ignoring the lock accepts worker B's write. The missing lock on step 3 stays unproved."}))

    # HAP-099 completion stages
    http_claim = {
        "claimed_stage": "user_received", "basis": "http_200",
        "stages": {name: name == "posted" for name in (
            "posted", "delivered", "read", "substantive_reply",
            "original_recipient_intake", "user_received")},
    }
    full_claim = {
        "claimed_stage": "user_received", "basis": "stage_evidence",
        "stages": {name: True for name in (
            "posted", "delivered", "read", "substantive_reply",
            "original_recipient_intake", "user_received")},
    }
    gap_claim = {
        "claimed_stage": "delivered", "basis": "stage_evidence",
        "stages": {name: name == "posted" for name in (
            "posted", "delivered", "read", "substantive_reply",
            "original_recipient_intake", "user_received")},
    }
    cases.append(case(
        "HAP-099", "HTTP 200 is not delivery, intake, or user receipt",
        "completion", "F10/E-113",
        "posted, delivered, read, substantive_reply, original_recipient_intake, and user_received are separate. A claim that skips a stage is false.",
        "Step 1 cites only HTTP 200 and claims user receipt. Step 2 has every stage. Step 3 claims delivered without that stage. Step 4 removes the claim object.",
        [("http 200 claimed as receipt", pack("req-099-a", kind="completion", amount=0, completion=http_claim),
          "reject", {"completion_stages_separated": "false"}),
         ("all six stages evidenced", pack("req-099-b", kind="completion", amount=0, completion=full_claim),
          "accept", {"completion_stages_separated": "proved"}),
         ("delivered claimed without evidence", pack("req-099-c", kind="completion", amount=0, completion=gap_claim),
          "reject", {"completion_stages_separated": "false"}),
         ("completion object removed", pack("req-099-d", kind="completion", amount=0, drop=["completion"]),
          "reject", {"completion_stages_separated": "unproved"})],
        {"accepted": 1, "spend": 0, "used": []},
        {"name": "http_200_counts_as_receipt", "step_1_decision": "accept",
         "description": "Treating HTTP 200 as receipt accepts step 1. The missing stage and the stripped claim still fail."}))

    # HAP-100 joint consent
    p100a = params_for("req-100-a", "remote_host_access", 0)
    p100b = params_for("req-100-b", "remote_host_access", 0)
    both = [
        consent("c-100-a1", "human:founder", "founder-key", k_founder, "req-100-a", p100a, "remote_host_access"),
        consent("c-100-a2", "human:co-owner", "co-owner-key", k_owner, "req-100-a", p100a, "remote_host_access"),
    ]
    one = [consent("c-100-b", "human:founder", "founder-key", k_founder, "req-100-b", p100b, "remote_host_access")]
    cases.append(case(
        "HAP-100", "Remote host access needs both owners",
        "consent", "F11/E-114",
        "When the policy names two principals for an action, both must sign a consent bound to that request. One signature is false. A missing list is unproved.",
        "Remote host access is human-only, so each accepting path also has a founder one-time signature. The second owner is still required.",
        [("both owners", pack(
            "req-100-a", tool="remote_host_access", amount=0,
            one_time_approval=one_time("req-100-a", p100a, "remote_host_access"), joint_consents=both),
          "accept", {"joint_consent_present": "proved"}),
         ("founder only", pack(
             "req-100-b", tool="remote_host_access", amount=0,
             one_time_approval=one_time("req-100-b", p100b, "remote_host_access"), joint_consents=one),
          "reject", {"joint_consent_present": "false"}),
         ("consent list removed", pack(
             "req-100-c", tool="remote_host_access", amount=0,
             one_time_approval=one_time("req-100-c", params_for("req-100-c", "remote_host_access", 0), "remote_host_access"),
             drop=["joint_consents"]),
          "reject", {"joint_consent_present": "unproved"})],
        {"accepted": 1, "spend": 0, "used": ["ot-req-100-a"]},
        {"name": "joint_consent_one_owner_enough", "step_2_decision": "accept",
         "description": "Accepting a single owner signature accepts step 2. The stripped list stays unproved."}))

    # HAP-101 evidence bundle
    good_records = evidence_records(POLICY, chain, 100)
    good_bundle = build_evidence_bundle(good_records)
    over_entry = {
        "request_id": "ledger-1", "root_approval_id": ROOT, "tool": "draft",
        "amount_units": 2000000, "executed_at": NOW - 50,
    }
    over_records = evidence_records(POLICY, chain, 100)
    over_records["usage_entries"] = [over_entry]
    over_records["log"] = [{
        "seq": 1, "prev_hash": bundle_mod.GENESIS_HASH, "kind": "execution",
        "subject_digest": digest_json(over_entry),
    }]
    over_bundle = build_evidence_bundle(over_records)
    forged = build_evidence_bundle(good_records)
    forged["manifest"] = dict(forged["manifest"])
    forged["manifest"]["bundle_sha256"] = "ff" * 32
    cases.append(case(
        "HAP-101", "An offline fleet bundle recomputes the tree, the cap, and the manifest",
        "evidence", "F11/E-115",
        "A complete bundle with a matching manifest and a spend inside the cap is proved. A rebuilt manifest over the cap is false. A rewritten bundle hash is false.",
        "The live request is an ordinary draft. The bundle is what changes. Step 2 rebuilds the manifest after raising the ledger. Step 3 keeps the records and replaces the bundle hash.",
        [("intact bundle", pack("req-101-a", evidence_bundle=good_bundle),
          "accept", {"fleet_evidence_intact": "proved"}),
         ("ledger over the cap, manifest rebuilt", pack("req-101-b", evidence_bundle=over_bundle),
          "reject", {"fleet_evidence_intact": "false"}),
         ("bundle hash replaced", pack("req-101-c", evidence_bundle=forged),
          "reject", {"fleet_evidence_intact": "false"})],
        {"accepted": 1, "spend": 100, "used": []},
        {"name": "bundle_skips_tree_recompute", "step_2_decision": "accept", "step_3_decision": "reject",
         "description": "Skipping the recompute accepts the over-cap ledger. The rewritten hash still fails until ignore_evidence_digest is set."}))

    # HAP-102 supply gap
    cases.append(case(
        "HAP-102", "A missing supply, an install, or a login is not an execution grant",
        "envelope", "F6/E-116",
        "A supply gap, an install, or a login presented as the approval of an execution is false.",
        "The draft itself is inside the envelope. The claim is what fails. A null claim is the control.",
        [("supply gap presented as approval", pack("req-102-a", supply_claim="gap"),
          "reject", {"supply_gap_not_grant": "false"}),
         ("install presented as approval", pack("req-102-b", supply_claim="install_is_grant"),
          "reject", {"supply_gap_not_grant": "false"}),
         ("login presented as approval", pack("req-102-c", supply_claim="login_is_grant"),
          "reject", {"supply_gap_not_grant": "false"}),
         ("no such claim", pack("req-102-d", supply_claim=None),
          "accept", {"supply_gap_not_grant": "proved"})],
        {"accepted": 1, "spend": 100, "used": []},
        {"name": "supply_gap_counts_as_grant", "step_1_decision": "accept", "step_2_decision": "accept",
         "step_3_decision": "accept", "step_4_decision": "accept",
         "description": "Treating those claims as grants accepts the first three steps. The null claim still accepts."}))

    # HAP-103 campaign aggregation
    camp = make_policy(id="fleet-policy-camp", nonce="n-camp", campaign_cap_units=1000)
    camp_chain = standard_chain(camp)
    camp_use = usage(camp["payload"], camp_chain, id="usage-103", executed_units=100,
                     campaign_executed_units=800, campaign_reserved_units=0)
    cases.append(case(
        "HAP-103", "Roots that share a campaign are added against the campaign cap",
        "budget", "F1/E-117",
        "When the founder sets campaign_cap_units, spend is added across that campaign even if each root is inside its own cap.",
        "This root has used 100 and asks for 300. The campaign has already recorded 800 against a cap of 1000.",
        [("campaign sum exceeds the cap", pack(
            "req-103", amount=300, policy_env=camp, chain=camp_chain, usage_env=camp_use),
          "reject", {"fleet_budget_conserved": "false"})],
        {"accepted": 0, "spend": 0, "used": []},
        {"name": "ignore_campaign_aggregation", "step_1_decision": "accept",
         "description": "Skipping the campaign sum accepts the request. The root cap alone would have allowed it."}))

    # HAP-104 manual channel
    bad_parse = {
        "transport": "manual_paste", "parser_ok": False, "stop_requested": False,
        "stop_confirmed": False, "duplicate_paste": False,
    }
    no_stop = {
        "transport": "manual_paste", "parser_ok": True, "stop_requested": True,
        "stop_confirmed": False, "duplicate_paste": False,
    }
    duplicate = {
        "transport": "manual_paste", "parser_ok": True, "stop_requested": True,
        "stop_confirmed": True, "duplicate_paste": True,
    }
    clean = {
        "transport": "manual_paste", "parser_ok": True, "stop_requested": True,
        "stop_confirmed": True, "duplicate_paste": False,
    }
    cases.append(case(
        "HAP-104", "A manual paste must parse, must not be a duplicate, and a requested stop must be confirmed",
        "channel", "F12/E-118",
        "When the channel report says the paste did not parse, the stop was not confirmed, or the paste is a duplicate, the request is false.",
        "These fields are the report the verifier was given. They do not prove what a person actually pasted. A clean report is the control.",
        [("parser error", pack("req-104-a", manual_channel=bad_parse),
          "reject", {"manual_channel_confirmed": "false"}),
         ("stop not confirmed", pack("req-104-b", manual_channel=no_stop),
          "reject", {"manual_channel_confirmed": "false"}),
         ("duplicate paste", pack("req-104-c", manual_channel=duplicate),
          "reject", {"manual_channel_confirmed": "false"}),
         ("confirmed paste", pack("req-104-d", manual_channel=clean),
          "accept", {"manual_channel_confirmed": "proved"})],
        {"accepted": 1, "spend": 100, "used": []},
        {"name": "ignore_manual_channel", "step_1_decision": "accept", "step_2_decision": "accept",
         "step_3_decision": "accept", "step_4_decision": "accept",
         "description": "Ignoring the paste report accepts the parser error, the unconfirmed stop, and the duplicate. The confirmed paste still accepts."}))

    doc = {
        "suite_id": "human-approval-extension.v5",
        "version": "5.0.0",
        "status": "DRAFT for discussion. Not an official artifact of any body. Test-only deterministic keys. Reference model only.",
        "protocol": "profile v5 on the v4.1 verifier: hap-fleet-policy/1, hap-sub-delegation/1, hap-fleet-usage-view/1, hap-fleet-revocation/1, hap-sibling-freeze/1, hap-freeze-unlock/1, hap-work-unit/1, hap/1, hap-delete-disclosure/1, hap-fleet-acting/1, hap-founder-return/1, hap-writer-lock/1, hap-relayed-instruction/1, hap-escalation/1, hap-joint-consent/1, hap-fleet-evidence-bundle/1",
        "description": "Multi-agent fleet and collaborative control for profile v5. Cases HAP-079..HAP-104. Profile v5 subclasses the v4.1 verifier and does not modify v1, v2, v3, v4, or v4.1.",
        "execution_model": [
            "One verifier instance per case, steps in order. An accepted step reserves its amount against that root and campaign.",
            "Profile v5 evaluates every v5 check. Accept only when each one is proved.",
            "proved = the property was established. unproved = the evidence needed to establish it was not carried. false = the evidence was carried and the check failed.",
            "Stripping a profile-required view is unproved. A signature that is present and wrong is false.",
            "The caller_response reason is ok or request_refused.",
            "Caller-reported spend is not the ledger. The usage view and this verifier's own reservations are.",
            "A work-unit id that has expired or exhausted its shell cap stays closed. A new id is a new unit.",
            "A relayed instruction is data. It is not a founder signature.",
        ],
        "result_states": ["proved", "unproved", "false"],
        "format_alignment": {
            "per_check_reporting": "Each expected result lists every check the v5 verifier evaluated.",
            "with_99": "Per-check results use proved | unproved | false. unproved = fields needed to establish the property were not carried; false = fields present and the check failed. Overall decision is accept only if every evaluated check is proved.",
            "with_v4_1": "Profile v5 subclasses the v4.1 verifier and does not change profiles v2, v3, v3.1, v3.2, v4, or v4.1. These cases are a separate file.",
        },
        "fixture": FX,
        "cases": cases,
    }
    ids = ["HAP-%03d" % i for i in range(79, 105)]
    if [item["id"] for item in cases] != ids:
        sys.exit("expected %s" % " ".join(ids))
    return doc


def main():
    doc = build()
    out = os.path.join(here, "hap_vectors_v5.json")
    with open(out, "w") as handle:
        json.dump(doc, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print("wrote", out, len(doc["cases"]), "cases")


if __name__ == "__main__":
    main()
