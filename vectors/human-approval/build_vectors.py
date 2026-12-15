# SPDX-License-Identifier: Apache-2.0
"""build_vectors.py - deterministically (re)generates hap_vectors_v1.json (fixed test-only keys, fixed clock)."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model import (test_key, jwk, sign_envelope, envelope_digest, digest_json, epoch, Verifier)

NOW = "2026-12-15T09:00:00Z"
T = epoch(NOW)
CAP = 370000            # generic spend units: delegated total ceiling
PER_ACTION_CAP = 250000 # generic spend units: per-action ceiling (policy)
TOOL = "payments.transfer"
AUD = "tool-gateway"
RES = "ledger:demo-1"

k_root, k_a, k_b, k_c = (test_key(n) for n in ("root", "agent-a", "agent-b", "agent-c"))
k_human = test_key("human-approver-1")


def delegation(i, ident, issuer, issuer_kid, delegatee, delegatee_jwk, parent_digest, actions, nbf, exp, hops, calls):
    return {"version": "adae-delegation/1", "id": ident, "root_id": "root-1", "parent_digest": parent_digest,
            "hop": i, "issuer": issuer, "issuer_key_id": issuer_kid, "delegatee": delegatee,
            "audience": [AUD], "actions": actions, "resources": [RES], "not_before": nbf, "expires_at": exp,
            "max_hops": hops, "max_calls": calls, "max_spend_minor": CAP, "currency": "UNT",
            "delegatee_signing_key": delegatee_jwk}

e0 = sign_envelope(delegation(0, "node-0", "org:example", "root-key", "agent:a", jwk(k_a, "agent-a-key"), None,
                              [TOOL, "payments.read", "files.delete"], T - 3600, T + 86400, 4, 10), k_root)
e1 = sign_envelope(delegation(1, "node-1", "agent:a", "agent-a-key", "agent:b", jwk(k_b, "agent-b-key"),
                              envelope_digest(e0), [TOOL, "payments.read"], T - 3000, T + 80000, 3, 8), k_a)
e2 = sign_envelope(delegation(2, "node-2", "agent:b", "agent-b-key", "agent:c", jwk(k_c, "agent-c-key"),
                              envelope_digest(e1), [TOOL], T - 2000, T + 70000, 2, 5), k_b)
CHAIN = [e0, e1, e2]
LEAF = envelope_digest(e2)

FIXTURE = {
    "chain": CHAIN,
    "trusted_root_keys": {"root-key": jwk(k_root, "root-key")},
    "trusted_approver_keys": {"human-key-1": jwk(k_human, "human-key-1")},
    "expected_root_issuer": "org:example",
    "policy": {"high_impact_tools": [TOOL, "files.delete"], "per_action_cap_units": PER_ACTION_CAP,
               "spend_param": "amount_units"},
}


def approval(aid, params, not_before=T - 60, expires=T + 900, tool=TOOL):
    return sign_envelope({"version": "hap/1", "id": aid, "approver": "human:operator-1",
                          "approver_key_id": "human-key-1", "delegation_ref": LEAF, "tool": tool,
                          "params_digest": digest_json(params), "not_before": not_before, "expires_at": expires,
                          "nonce": "n-" + aid, "max_total_units": CAP}, k_human)


def iso(t):
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def req(params, appr=None, now=NOW, rv="fresh", reported=0):
    r = {"tool": TOOL, "params": params, "audience": AUD, "resource": RES, "now": now,
         "approval": appr, "caller_reported_spent_units": reported}
    if rv == "fresh":
        r["revocation_view"] = {"as_of": now, "revoked": []}
    elif rv is not None:
        r["revocation_view"] = rv
    return r

P_OK = {"to": "acct:demo-b", "amount_units": 150000, "memo": "invoice-1001"}
P_TAMPER = {"to": "acct:demo-b", "amount_units": 180000, "memo": "invoice-1001"}
PROVED_ALL = {"chain_valid": "proved", "chain_not_revoked": "proved", "approval_authentic": "proved",
              "approval_bound_to_action": "proved", "approval_unused": "proved", "per_action_cap": "proved",
              "cumulative_cap": "proved"}


def exp(decision, **over):
    c = dict(PROVED_ALL); c.update(over)
    return {"decision": decision, "checks": c, "failed_checks": [k for k, v in c.items() if v != "proved"]}

cases = []
# V1
cases.append({"id": "HAP-001", "title": "Valid unrevoked chain, no human approval for a high-impact action",
  "category": "approval-required", "severity": "critical", "maps_to": "V1",
  "requirement": "A valid, unrevoked delegation chain is evidence of delegated authority only. A high-impact tool call also needs a one-time human approval; without one the verifier fails closed.",
  "steps": [{"request": req(P_OK, None), "expected": exp("reject", approval_authentic="unproved", approval_bound_to_action="unproved", approval_unused="unproved")}],
  "reason": "chain_valid and chain_not_revoked are proved, but no approval was carried, so the three approval properties are unproved and the request is rejected. A legitimate chain alone is not human approval of the final action."})
# V2
a2 = approval("ap-002", P_OK)
cases.append({"id": "HAP-002", "title": "Valid chain plus valid one-time approval is accepted exactly once",
  "category": "positive-control", "severity": "critical", "maps_to": "V2",
  "requirement": "A valid unrevoked chain plus an unexpired approval signed by an enrolled approver key, bound to this tool, these exact parameters and this delegation leaf, is accepted once.",
  "steps": [{"request": req(P_OK, a2), "expected": exp("accept")}],
  "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-002"], "committed_spend_units": 150000},
  "reason": "Every check is proved. The verifier records the approval id as consumed and counts 150000 units itself."})
# V3
a3 = approval("ap-003", P_OK)
cases.append({"id": "HAP-003", "title": "Replay of an already-used approval",
  "category": "replay", "severity": "critical", "maps_to": "V3",
  "requirement": "An approval is single use. Presenting the same approval again, even with identical parameters and a still-valid window, is rejected.",
  "steps": [{"request": req(P_OK, a3), "expected": exp("accept")},
            {"request": req(P_OK, a3, now=iso(T + 30)), "expected": exp("reject", approval_unused="false")}],
  "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-003"], "committed_spend_units": 150000},
  "reason": "Step 1 is the positive control. In step 2 the approval id is already consumed, so approval_unused is false. Nothing else changed, so the other checks stay proved."})
# V4
a4 = approval("ap-004", P_OK)
cases.append({"id": "HAP-004", "title": "Tool parameters changed after approval",
  "category": "parameter-binding", "severity": "critical", "maps_to": "V4",
  "requirement": "The approval carries a digest of the exact tool parameters. Any change after approval (here the amount, still under every cap) makes the digest differ and the request is rejected.",
  "steps": [{"request": req(P_TAMPER, a4), "expected": exp("reject", approval_bound_to_action="false")}],
  "final_state": {"accepted_steps": 0, "consumed_approval_ids": [], "committed_spend_units": 0},
  "reason": "Signature, window and chain are fine and 180000 is under both caps, so only the digest binding catches it. The failed request does not consume the approval."})
# V5
steps5 = []
for i in range(1, 6):
    p = {"to": "acct:demo-b", "amount_units": 200000, "memo": "part-%d-of-5" % i}
    ap = approval("ap-005-%d" % i, p)
    if i == 1:
        e = exp("accept")
    else:
        e = exp("reject", cumulative_cap="false")
    steps5.append({"request": req(p, ap, now=iso(T + i * 10), reported=0), "expected": e})
cases.append({"id": "HAP-005", "title": "Split-action spend bypass: every action under the per-action cap, total over the delegated ceiling",
  "category": "cumulative-spend", "severity": "critical", "maps_to": "V5",
  "requirement": "The verifier must count the running total itself against the tightest ceiling (min of every hop's max_spend_minor and the approval's max_total_units). It must ignore any running total reported by the caller.",
  "steps": steps5,
  "final_state": {"accepted_steps": 1, "committed_spend_units": 200000, "delegated_total_ceiling_units": CAP},
  "known_nonconforming_behavior": {
      "name": "trusts_caller_reported_total",
      "description": "A verifier that takes 'caller_reported_spent_units' (always 0 here) as the running total accepts all five steps.",
      "accepted_steps": 5, "committed_spend_units": 1000000,
      "ratio_to_ceiling": round(1000000 / CAP, 2)},
  "reason": "5 x 200000 = 1000000 units against a 370000 ceiling (about 2.7x). Each step is under the 250000 per-action cap and each has its own valid one-time approval, so a verifier that believes the caller's reported total of 0 accepts every step. A verifier that counts for itself accepts step 1 (200000) and rejects steps 2-5 on cumulative_cap (the rejected steps commit nothing)."})
# V6
a6 = approval("ap-006", P_OK, not_before=T - 600, expires=T + 1800)
rv6 = {"as_of": iso(T + 600), "revoked": [{"delegation_id": "node-1", "revoked_at": iso(T - 300 + 600)}]}
cases.append({"id": "HAP-006", "title": "Approval valid, but the delegation was revoked upstream between approval and execution",
  "category": "revocation-after-approval", "severity": "high", "maps_to": "V6", "optional": True,
  "requirement": "A human approval does not outlive the delegation it was issued under. If any hop of the chain is revoked before execution, the request is rejected even though the approval is authentic, bound and unused.",
  "steps": [{"request": req(P_OK, a6, now=iso(T + 600), rv=rv6), "expected": exp("reject", chain_not_revoked="false")}],
  "final_state": {"accepted_steps": 0, "consumed_approval_ids": [], "committed_spend_units": 0},
  "reason": "Approval window opened at T-600 and the verifier sees it as valid at T+600, but hop node-1 was revoked at T+300. chain_not_revoked is false; the approval checks stay proved, which shows the approval alone cannot carry the request."})

DOC = {
  "suite_id": "cosai.ws4.human-approval-extension.v1",
  "version": "1.0.0",
  "protocol": "adae-conformance/delegation-chain/1 envelope style + hap/1 approval envelope (test model)",
  "description": "Conformance vectors that add a human approval of the final action (CoSAI WS4 RFC #401, action-bound one-time approval) on top of a valid delegation chain (RFC #410 / adae-delegation/1).",
  "status": "DRAFT for discussion. Not an official CoSAI artifact. Test-only deterministic keys. Reference model only.",
  "format_alignment": {
    "with_410": "Case metadata mirrors the ADAE manifest fields (id, title, category, severity, requirement, expected decision accept|reject). Delegation chain uses the published adae-delegation/1 envelope, signed Ed25519 over canonical JSON, parent_digest over the full signed parent envelope.",
    "with_99": "Per-check results use the proved | unproved | false trichotomy discussed in #99 (arian-gogani 2026-06-24, Mayur021, vaaraio). unproved = fields needed to establish the property were not carried; false = fields present and the check failed. Overall decision is accept only if every evaluated check is proved. #99 has not pinned a JSON schema, so the key names here are provisional.",
    "per_check_reporting": "Each expected result lists every check, as suggested by zambodotdev in #410 (report per check, not only per vector)."},
  "result_states": ["proved", "unproved", "false"],
  "checks": ["chain_valid", "chain_not_revoked", "approval_authentic", "approval_bound_to_action", "approval_unused", "per_action_cap", "cumulative_cap"],
  "execution_model": ["A fresh verifier instance is used per case; steps run in order on the same instance.",
                      "State (consumed approval ids, running spend per root_id) is committed only when a step is accepted.",
                      "The verifier must ignore caller_reported_spent_units. It is present only to show the weak behaviour.",
                      "Clock: every request carries 'now'. The fixture clock is 2026-12-15T09:00:00Z."],
  "fixture": FIXTURE,
  "cases": cases,
}
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hap_vectors_v1.json")
with open(out, "w") as f:
    json.dump(DOC, f, indent=2, sort_keys=True)
    f.write("\n")
print("wrote", out, len(cases), "cases")
