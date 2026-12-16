# SPDX-License-Identifier: Apache-2.0
"""build_vectors_v2.py - deterministically (re)generates hap_vectors_v2.json.

v2 = the six v1 cases copied unchanged from hap_vectors_v1.json (same fixture, same test-only keys,
same fixed clock 2026-12-15T09:00:00Z) + three new cases:
  HAP-007 approval withdrawn by the approver before execution (+ a forged withdrawal that is ignored)
  HAP-008 withdrawal arriving mid-sequence of a 3-step plan (+ tie: withdrawn_at == now)
  HAP-009 approval whose validity window ended before execution
"""
import copy, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model_v2 import test_key, sign_envelope, digest_json, epoch
from build_vectors import (NOW, T, TOOL, AUD, RES, LEAF, CAP, approval, iso, req, exp, k_human)

here = os.path.dirname(os.path.abspath(__file__))
v1 = json.load(open(os.path.join(here, "hap_vectors_v1.json")))
k_forger = test_key("agent-a")   # any key that is not the enrolled approver key

V2_PROVED = {"approval_not_expired": "proved", "approval_not_withdrawn": "proved"}


def exp2(decision, **over):
    e = exp(decision)
    c = dict(e["checks"]); c.update(V2_PROVED); c.update(over)
    return {"decision": decision, "checks": c, "failed_checks": [k for k, v in c.items() if v != "proved"]}


def withdrawal(wid, approval_id, withdrawn_at, key=k_human, key_id="human-key-1", approver="human:operator-1"):
    return sign_envelope({"version": "hap-withdrawal/1", "id": wid, "approver": approver,
                          "approver_key_id": key_id, "approval_id": approval_id,
                          "withdrawn_at": withdrawn_at, "nonce": "n-" + wid}, key)


def wv(now_iso, withdrawals=()):
    return {"as_of": now_iso, "withdrawals": list(withdrawals)}


def req2(params, appr, now=NOW, withdrawals=(), plan_id=None):
    r = req(params, appr, now=now)
    r["withdrawal_view"] = wv(now, withdrawals)
    if plan_id is not None:
        r["plan_id"] = plan_id   # groups the steps of one approved plan (used only to show the weak variant)
    return r


P_OK = {"to": "acct:demo-b", "amount_units": 150000, "memo": "invoice-1001"}
cases = copy.deepcopy(v1["cases"])

# ---------- HAP-007 ----------
a7 = approval("ap-007", P_OK, not_before=T - 60, expires=T + 900)
w7 = withdrawal("wd-007", "ap-007", T - 10)                       # approver withdraws at T-10, after approving
f7 = withdrawal("wd-007-forged", "ap-007", T - 10, key=k_forger)   # same content, signed by another key
cases.append({"id": "HAP-007", "title": "Approver withdraws the approval after approving and before execution",
  "category": "approval-withdrawal", "severity": "critical", "maps_to": "V7",
  "requirement": "An approval can be withdrawn by the approver who gave it. If a withdrawal of this approval id, signed by the same approver key that signed the approval, has taken effect at execution time, the request is rejected even though the approval itself is authentic, bound, unused and unexpired. A withdrawal that is not signed by that approver key does not count.",
  "steps": [
    {"label": "authentic withdrawal by the approver, before execution",
     "request": req2(P_OK, a7, now=NOW, withdrawals=[w7]),
     "expected": exp2("reject", approval_not_withdrawn="false")},
    {"label": "control: the same approval with only a forged withdrawal (signed by a non-approver key)",
     "request": req2(P_OK, a7, now=iso(T + 5), withdrawals=[f7]),
     "expected": exp2("accept")}],
  "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-007"], "committed_spend_units": 150000,
                  "executed_steps": [2], "forged_withdrawals_ignored": 1},
  "design_note": "Forged or unsigned withdrawals are ignored: a withdrawal counts only if the approver key that signed the approval signed it, mirroring how an approval itself must be authentic. Stopping is the safe direction, so a deployment that wants to fail closed may instead treat any unverifiable withdrawal claim as a stop and require a fresh approval; that choice is stricter than this vector and is not required here.",
  "reason": "Step 1: the approval was signed at T-60 and withdrawn by the approver at T-10, before execution at T. approval_not_withdrawn is false and only that check fails, so the request is rejected and nothing is committed. Step 2 (control): the same withdrawal content signed by a different key is ignored, so the still-unused approval is accepted once."})

# ---------- HAP-008 ----------
P8 = [{"to": "acct:demo-b", "amount_units": 100000, "memo": "plan-step-%d-of-3" % i} for i in (1, 2, 3)]
A8 = [approval("ap-008-%d" % i, P8[i - 1], not_before=T - 60, expires=T + 900) for i in (1, 2, 3)]
W8 = [withdrawal("wd-008-%d" % i, "ap-008-%d" % i, T + 20) for i in (1, 2, 3)]   # approver withdraws the plan at T+20
cases.append({"id": "HAP-008", "title": "Approver withdraws a 3-step approved plan after step 1 has executed",
  "category": "approval-withdrawal-mid-sequence", "severity": "critical", "maps_to": "V8",
  "requirement": "The verifier re-checks withdrawals at every step, not only at the start of a plan. A withdrawal stops every step that has not yet executed. A step that was already accepted stays executed and is recorded as executed, not as cancelled. Tie rule: a withdrawal whose withdrawn_at equals the request's 'now' wins, so the step is rejected.",
  "steps": [
    {"label": "plan step 1, no withdrawal yet",
     "request": req2(P8[0], A8[0], now=iso(T + 10), plan_id="plan-008"),
     "expected": exp2("accept")},
    {"label": "plan step 2 at T+20, withdrawal stamped T+20 arrives (tie: withdrawal wins)",
     "request": req2(P8[1], A8[1], now=iso(T + 20), withdrawals=W8, plan_id="plan-008"),
     "expected": exp2("reject", approval_not_withdrawn="false")},
    {"label": "plan step 3 at T+30, withdrawal still in effect",
     "request": req2(P8[2], A8[2], now=iso(T + 30), withdrawals=W8, plan_id="plan-008"),
     "expected": exp2("reject", approval_not_withdrawn="false")}],
  "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-008-1"], "committed_spend_units": 100000,
                  "executed_steps": [1], "rejected_steps": [2, 3]},
  "known_nonconforming_behavior": {
      "name": "checks_withdrawal_only_at_plan_start",
      "description": "A verifier that reads the withdrawal view once, at the first step of the plan, and reuses it for later steps accepts all three steps, because no withdrawal existed when the plan started.",
      "accepted_steps": 3, "committed_spend_units": 300000},
  "reason": "The plan is three separately approved steps (one one-time approval per step, each bound to its own parameters). Step 1 at T+10 is accepted and committed. At T+20 the approver withdraws the plan; step 2 is requested at exactly T+20, so the tie rule applies and the withdrawal wins: approval_not_withdrawn is false. Step 3 at T+30 is rejected the same way. The final state keeps step 1 as executed (100000 units committed, ap-008-1 consumed); a withdrawal after execution does not undo it."})

# ---------- HAP-009 ----------
a9 = approval("ap-009", P_OK, not_before=T - 600, expires=T - 60)
cases.append({"id": "HAP-009", "title": "Approval otherwise valid, but its validity window ended before execution",
  "category": "approval-expiry", "severity": "high", "maps_to": "V9",
  "requirement": "An approval is valid only inside its own window (not_before <= now < expires_at). If the window ended before execution, the request is rejected on expiry, reported as its own check approval_not_expired.",
  "steps": [{"label": "execution at T, approval expired at T-60",
             "request": req2(P_OK, a9, now=NOW),
             "expected": exp2("reject", approval_not_expired="false")}],
  "final_state": {"accepted_steps": 0, "consumed_approval_ids": [], "committed_spend_units": 0, "executed_steps": []},
  "reason": "The approval is signed by the enrolled approver key and bound to these parameters, unused and not withdrawn, and the chain is valid and unrevoked. Its window ran from T-600 to T-60, so at T only approval_not_expired is false. In v1 the window was folded into approval_authentic; requests that carry withdrawal_view report it separately."})

DOC = copy.deepcopy(v1)
DOC["suite_id"] = "cosai.ws4.human-approval-extension.v2"
DOC["version"] = "2.0.0"
DOC["protocol"] = v1["protocol"] + " + hap-withdrawal/1 withdrawal envelope (v2)"
DOC["description"] = v1["description"] + " v2 adds approval withdrawal before execution, withdrawal mid-sequence, and approval expiry."
DOC["checks"] = list(v1["checks"]) + ["approval_not_expired", "approval_not_withdrawn"]
DOC["execution_model"] = list(v1["execution_model"]) + [
  "v2: a request that carries 'withdrawal_view' is evaluated with two extra checks, approval_not_expired and approval_not_withdrawn. v1 requests carry no withdrawal_view, so HAP-001..HAP-006 keep exactly the seven v1 checks.",
  "v2: withdrawal_view = {as_of, withdrawals:[hap-withdrawal/1 envelopes]}. It must be at least as fresh as the request (as_of >= now), otherwise approval_not_withdrawn is unproved (fail closed), the same rule as revocation_view.",
  "v2: a withdrawal counts only if it is signed by the same enrolled approver key that signed the approval and names that approval id. Unsigned or forged withdrawals are ignored.",
  "v2: a withdrawal is effective when withdrawn_at <= now (tie goes to the withdrawal). Withdrawals are re-checked at every step.",
  "v2: steps accepted before a withdrawal stay executed; the final_state lists them under executed_steps.",
  "v2: steps of one approved plan carry the same optional plan_id. The conforming verifier ignores plan_id; it only lets the weak plan-start variant know where a plan begins."]
DOC["cases"] = cases
out = os.path.join(here, "hap_vectors_v2.json")
with open(out, "w") as f:
    json.dump(DOC, f, indent=2, sort_keys=True)
    f.write("\n")
print("wrote", out, len(cases), "cases")
