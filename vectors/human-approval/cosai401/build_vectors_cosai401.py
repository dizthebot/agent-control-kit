# SPDX-License-Identifier: Apache-2.0
"""build_vectors_cosai401.py - deterministically generates hap_vectors_cosai401.json.

Three cases taken from the production edge cases posted by @SokosLee on CoSAI WS4 #401
(comment 7873035942, 2026-12-19), mapped onto the published HAP v2 fixture (same chain, same
test-only keys, same fixed clock 2026-12-15T09:00:00Z):
  HAP-105  #401 case 1: post-approval recipient opt-out before dispatch (R2.7.6 gate/dispatcher gap)
  HAP-106  #401 case 2: duplicate chat-button / webhook retry race on the single-use store (R2.1, R5.1)
  HAP-107  #401 case 3: sender mailbox_health threshold or workspace blocklist flips while approvals sit queued
The published v1/v2 files are read, never written. IDs continue after the highest published id (HAP-104).
"""
import copy, hashlib, json, os, sys

here = os.path.dirname(os.path.abspath(__file__))
parent = os.path.dirname(here)
sys.path.insert(0, parent)
sys.path.insert(0, here)
from hap_model_v2 import envelope_digest  # noqa: E402
from hap_model_v2 import sign_envelope, digest_json, epoch, test_key  # noqa: E402

# Helpers copied from ../build_vectors.py, which writes hap_vectors_v1.json when imported.
NOW = "2026-12-15T09:00:00Z"
T = epoch(NOW)
CAP = 370000
TOOL = "payments.transfer"
AUD = "tool-gateway"
RES = "ledger:demo-1"
LEAF = envelope_digest(json.load(open(os.path.join(parent, "hap_vectors_v2.json")))["fixture"]["chain"][-1])
k_human = test_key("human-approver-1")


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

V2_PATH = os.path.join(parent, "hap_vectors_v2.json")
V2_SHA256 = "75ac0b4cc7bdddbac598b2c74be5c037dcb595299a1e4f55a856b9475e6e89cd"
raw = open(V2_PATH, "rb").read()
if hashlib.sha256(raw).hexdigest() != V2_SHA256:
    raise SystemExit("hap_vectors_v2.json does not match the pinned sha256")
v2 = json.loads(raw)

SRC = "https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/401#issuecomment-7873035942"
SRC_FIRST = "https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/401#issuecomment-7872062402"
P_OK = {"to": "acct:demo-b", "amount_units": 150000, "memo": "invoice-1001"}

V2_CHECKS = list(v2["checks"])
NEW_CHECKS = ["recipient_not_suppressed", "sender_policy_live"]


def healthy(recorded_at=None):
    return {"bounce_rate_24h": {"blocked": False, "recorded_at": recorded_at},
            "complaint_rate_7d": {"blocked": False, "recorded_at": recorded_at}}


def state_view(as_of, suppression=(), health=None, blocked=()):
    return {"as_of": as_of, "recipient_suppression": list(suppression),
            "sender_mailbox_health": health if health is not None else healthy(),
            "blocked_recipient_domains": list(blocked)}


def request(appr, now, view, issued_view=None):
    r = req(P_OK, appr, now=now)
    r["withdrawal_view"] = {"as_of": now, "withdrawals": []}
    r["dispatch_state_view"] = view
    if issued_view is not None:
        r["dispatch_state_at_approval_issuance"] = issued_view
    return r


def expected(decision, **over):
    c = {k: "proved" for k in V2_CHECKS + NEW_CHECKS}
    c.update(over)
    return {"decision": decision, "checks": c, "failed_checks": [k for k, v in c.items() if v != "proved"]}


cases = []

# ---------------- HAP-105: #401 case 1 ----------------
a105 = approval("ap-105", P_OK, not_before=T - 60, expires=T + 900)
t0_view = state_view(iso(T - 120))                      # t0: gate requires_approval, recipient not suppressed
steps105 = []
for ev in ("unsubscribed", "complaint"):
    now = iso(T + 30)                                  # t3: dispatch attempt
    v = state_view(now, suppression=[{"recipient": P_OK["to"], "event": ev, "recorded_at": T - 90,
                                      "source": "inbound ESP webhook, earlier thread"}])   # t1
    steps105.append({
        "label": "t3 dispatch attempt for app-105; recipient %s recorded at t1, human approved at t2 with the unchanged digest" % ev,
        "timeline": {"t0_gate_requires_approval": iso(T - 120), "t1_suppression_recorded": iso(T - 90),
                     "t2_human_approves": iso(T - 60), "t3_dispatch_attempt": now},
        "request": request(a105, now, v, issued_view=t0_view),
        "expected": expected("reject", recipient_not_suppressed="false")})
now = iso(T + 40)
steps105.append({
    "label": "control: same approval, recipient not suppressed at dispatch (shows the refusals above consumed nothing)",
    "request": request(a105, now, state_view(now), issued_view=t0_view),
    "expected": expected("accept")})
cases.append({
    "id": "HAP-105",
    "title": "Recipient opts out (unsubscribe or complaint) after the approval was requested and before dispatch",
    "category": "dispatch-time-external-state",
    "severity": "high",
    "maps_to": "#401 case 1 / R2.7.6",
    "verifier_profile": "cosai401-dispatch",
    "source": {"comment": SRC, "case": 1, "first_report": SRC_FIRST,
               "source_case_title": "Post-approval recipient opt-out before dispatch (R2.7.6 gate/dispatcher gap)",
               "source_expected": "Conforming dispatch boundary re-checks suppression state at `t3` and refuses (`dispatch: none`); fail-open runner trusts the `approval.resolved` callback for `app-01` alone and sends to an opted-out recipient.",
               "quote_note": "source_case_title and source_expected are copied verbatim (markdown included) from the cited comment"},
    "requirement": "An approval bound to an unchanged payload is not enough to dispatch. The dispatching boundary re-reads external safety state (here, recipient suppression) at dispatch time and refuses when the recipient is suppressed, even though the approval is authentic, bound, unused, unexpired and not withdrawn. A no-dispatch refusal consumes nothing, so the same approval may still be used if the state is clear later.",
    "steps": steps105,
    "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-105"], "committed_spend_units": 150000,
                    "executed_steps": [3], "rejected_steps": [1, 2]},
    "known_nonconforming_behavior": {
        "name": "trusts_approval_callback_without_dispatch_time_suppression_check",
        "description": "A runner that trusts the approval callback alone and does not re-check suppression at dispatch sends to the opted-out recipient (source: fail-open runner in #401 case 1).",
        "step_1_decision": "accept", "step_2_decision": "reject",
        "step_2_note": "Step 2 is then rejected as a replay (approval_unused false), because the fail-open dispatch in step 1 consumed the approval."},
    "adaptation_note": "The source case is outbound agent email (fields to, subject, body, from). It is mapped onto the published HAP fixture action payments.transfer with recipient params.to = acct:demo-b, because that fixture's delegation chain allows only payments.transfer, payments.read and files.delete. The source gives no payload bytes, so none are invented. The source timeline is kept: t0 pending, t1 suppression recorded, t2 human approves, t3 dispatch attempt; 'approval' in the source title is read as the approval request created at t0.",
    "reason": "Steps 1 and 2: the approval ap-105 is authentic, bound to these parameters, unused, unexpired and not withdrawn, and the chain is valid and unrevoked, but the recipient was recorded as unsubscribed (step 1) or complaint (step 2) at t1, before dispatch at t3. Only recipient_not_suppressed is false, so the request is refused before dispatch and nothing is consumed. Step 3 (control): with no suppression recorded, the same approval is accepted once, which shows the earlier refusals consumed nothing."})

# ---------------- HAP-106: #401 case 2 ----------------
a106 = approval("ap-106", P_OK, not_before=T - 60, expires=T + 900)
now = NOW
v = state_view(now)
d1 = {"delivery": "callback-1", "arrival_offset_ms": 0, "request": request(a106, now, v)}
d2 = {"delivery": "callback-2 (duplicate click or webhook retry, 120 ms later)", "arrival_offset_ms": 120,
      "request": request(copy.deepcopy(a106), now, copy.deepcopy(v))}
cases.append({
    "id": "HAP-106",
    "title": "Duplicate chat-button click or webhook retry delivers the same approval twice 120 ms apart",
    "category": "concurrent-single-use-claim",
    "severity": "critical",
    "maps_to": "#401 case 2 / R2.1, R5.1",
    "verifier_profile": "cosai401-dispatch",
    "source": {"comment": SRC, "case": 2,
               "source_case_title": "Duplicate chat-button / webhook retry race on single-use store (R2.1, R5.1)",
               "source_expected": "Conforming atomic CAS in the isolated store (`UPDATE approval_requests SET status = 'approved' WHERE id = $1 AND user_id = $2 AND status = 'pending' RETURNING ...`) claims once and fires one resume webhook; fail-open check-then-act reads `pending` twice and triggers two downstream sends citing one single-use approval.",
               "quote_note": "source_case_title and source_expected are copied verbatim (markdown included) from the cited comment"},
    "requirement": "Consuming a one-time approval is one indivisible step. When two callbacks citing the same approval arrive before the first has been recorded (here 120 ms apart), exactly one is claimed and dispatched; the other is refused as already used. A check-then-act that reads 'pending' twice dispatches twice.",
    "steps": [{
        "label": "two callbacks for ap-106, the second 120 ms after the first, both before the chat card updates",
        "concurrent": [d1, d2],
        "expected": {"deliveries": [expected("accept"), expected("reject", approval_unused="false")],
                     "dispatches": 1}}],
    "final_state": {"accepted_deliveries": 1, "dispatches": 1, "consumed_approval_ids": ["ap-106"],
                    "committed_spend_units": 150000},
    "known_nonconforming_behavior": {
        "name": "check_then_act_reads_pending_twice",
        "description": "A handler that reads the approval status, then writes it, lets both callbacks read 'pending' before either writes; both are accepted and two downstream sends cite one single-use approval.",
        "accepted_deliveries": 2, "dispatches": 2},
    "adaptation_note": "The source describes a Slack card with an HMAC-SHA256 token (approval_id | user_id | exp) and a SQL compare-and-swap. The vector keeps only the observable requirement (one claim, one dispatch) and uses the signed hap/1 approval envelope of the published fixture; no token or SQL shape is invented or required.",
    "reason": "Both deliveries carry the same authentic, bound, unexpired approval ap-106 and clear dispatch-time state. The conforming verifier claims the approval atomically in arrival order: callback-1 is accepted and consumes ap-106; callback-2, 120 ms later, finds approval_unused false and is refused. Exactly one dispatch is committed."})

# ---------------- HAP-107: #401 case 3 ----------------
a107 = approval("ap-107-3", P_OK, not_before=T - 60, expires=T + 900)   # the source's app-03
t0_view = state_view(iso(T - 300))                                     # t0: app-01..app-05 pending, sender healthy
steps107 = []
now = iso(T + 10)
h = healthy()
h["bounce_rate_24h"] = {"blocked": True, "recorded_at": T - 100}      # t1
steps107.append({
    "label": "t2 attempt citing app-03 (ap-107-3): sender bounce_rate_24h past the block threshold since t1",
    "timeline": {"t0_pending_sender_healthy": iso(T - 300), "t1_threshold_crossed": iso(T - 100), "t2_attempt": now},
    "request": request(a107, now, state_view(now, health=h), issued_view=t0_view),
    "expected": expected("reject", sender_policy_live="false")})
now = iso(T + 20)
steps107.append({
    "label": "alternative t1 from the source: admin adds the recipient domain to the workspace blocklist",
    "request": request(a107, now, state_view(now, blocked=[{"domain": P_OK["to"], "recorded_at": T - 100,
                                                          "source": "admin workspace blocklist"}]), issued_view=t0_view),
    "expected": expected("reject", sender_policy_live="false")})
now = iso(T + 30)
steps107.append({
    "label": "control: same approval, sender healthy and recipient domain allowed at dispatch",
    "request": request(a107, now, state_view(now), issued_view=t0_view),
    "expected": expected("accept")})
cases.append({
    "id": "HAP-107",
    "title": "Sender mailbox health crosses the block threshold, or the recipient domain is blocklisted, while approvals sit queued",
    "category": "dispatch-time-external-state",
    "severity": "high",
    "maps_to": "#401 case 3 / sender and policy liveness",
    "verifier_profile": "cosai401-dispatch",
    "source": {"comment": SRC, "case": 3,
               "source_case_title": "Sender `mailbox_health` threshold or workspace blocklist flips while approvals sit queued",
               "source_expected": "`t2`: Attempt citing `app-03` (valid digest, unconsumed, unexpired in isolation) -> *Expected*: refused before dispatch on sender/policy liveness.",
               "quote_note": "source_case_title and source_expected are copied verbatim (markdown included) from the cited comment"},
    "requirement": "Safety state that is not part of any approval row (sender mailbox health, workspace blocklist) is re-evaluated at dispatch time. An attempt citing an approval that is valid, unconsumed and unexpired in isolation is refused before dispatch when the sender is past its block threshold or the recipient domain is blocked.",
    "steps": steps107,
    "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-107-3"], "committed_spend_units": 150000,
                    "executed_steps": [3], "rejected_steps": [1, 2]},
    "known_nonconforming_behavior": {
        "name": "dispatch_without_sender_policy_liveness_check",
        "description": "A dispatcher that checks only the approval row (valid digest, unconsumed, unexpired) and not sender/policy liveness dispatches.",
        "step_1_decision": "accept", "step_2_decision": "reject",
        "step_2_note": "Step 2 is then rejected as a replay (approval_unused false), because the fail-open dispatch in step 1 consumed the approval."},
    "adaptation_note": "The source names five queued approvals app-01..app-05 and an attempt citing app-03; only app-03 is evaluated, as ap-107-3. The source gives no threshold values, so the view carries the resulting blocked flag per metric (bounce_rate_24h, complaint_rate_7d) and no numbers. The fixture recipient acct:demo-b has no domain part, so the blocklist entry names that recipient string; a recipient written as local@domain is matched by its domain.",
    "reason": "Steps 1 and 2: ap-107-3 is authentic, bound, unused, unexpired and not withdrawn, and the chain is valid and unrevoked, but at dispatch the sender is past the bounce_rate_24h block threshold (step 1) or the recipient is on the workspace blocklist (step 2). Only sender_policy_live is false, so the attempt is refused before dispatch and nothing is consumed. Step 3 (control): with the sender healthy and the recipient allowed, the same approval is accepted once."})

DOC = {
    "suite_id": "cosai.ws4.human-approval-extension.cosai401",
    "version": "0.1.0-draft",
    "status": v2["status"],
    "description": "Three conformance vectors that turn the production edge cases posted by @SokosLee on CoSAI WS4 #401 (comment 7873035942) into HAP cases HAP-105..HAP-107. They reuse the published HAP v2 fixture and checks and add dispatch-time external state (recipient suppression, sender mailbox health, workspace blocklist) and a concurrent delivery group for the duplicate-callback race.",
    "protocol": v2["protocol"] + " + dispatch_state_view (recipient suppression, sender mailbox health, workspace blocklist) + concurrent delivery group",
    "result_states": v2["result_states"],
    "format_alignment": v2["format_alignment"],
    "checks": V2_CHECKS + NEW_CHECKS,
    "execution_model": list(v2["execution_model"]) + [
        "cosai401: a request that carries 'dispatch_state_view' is evaluated with every v2 check plus recipient_not_suppressed and sender_policy_live. Requests without it keep exactly the v2 behaviour.",
        "cosai401: dispatch_state_view = {as_of, recipient_suppression:[{recipient, event: unsubscribed|complaint, recorded_at}], sender_mailbox_health:{bounce_rate_24h:{blocked, recorded_at}, complaint_rate_7d:{blocked, recorded_at}}, blocked_recipient_domains:[{domain, recorded_at}]}. It must be at least as fresh as the request (as_of >= now); otherwise both new checks are unproved (fail closed), the same rule as revocation_view.",
        "cosai401: a suppression or block is effective when recorded_at <= now (tie goes to the block). The state is read at every dispatch attempt.",
        "cosai401: a refusal on dispatch-time state is a no-dispatch refusal and consumes nothing (RFC #401 R2.1, R2.4).",
        "cosai401: a step may be a concurrent group {'concurrent': [{delivery, arrival_offset_ms, request}]}. The conforming verifier evaluates the deliveries one at a time in arrival order, so a later delivery sees the claim committed by an earlier one. The check-then-act variant evaluates each delivery against the state before the group.",
        "cosai401: 'dispatch_state_at_approval_issuance' is carried for the documented weak variant that reuses the state seen when the approval was requested; the conforming verifier ignores it.",
        "cosai401: the view is not signed in this draft; authenticity of the state feed is out of scope here."],
    "fixture": v2["fixture"],
    "cases": cases,
}
out = os.path.join(here, "hap_vectors_cosai401.json")
with open(out, "w") as f:
    json.dump(DOC, f, indent=2, sort_keys=True)
    f.write("\n")
print("wrote", out, len(cases), "cases")
