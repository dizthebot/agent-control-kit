# SPDX-License-Identifier: Apache-2.0
"""build_vectors_v3_2.py - deterministically (re)generates hap_vectors_v3_2.json, standalone.

Input: the published v2 vector file hap_vectors_v2.json (sha256 pinned below), looked up in this folder
first and then in the parent folder (the repository layout keeps v1/v2 files one level up).
Output: hap_vectors_v3_2.json =
  HAP-001..HAP-009  v2 cases, copied unchanged
  HAP-010..HAP-019  v3.0: learning only tightens, device-bound owner key, hash-chained log, owner cut-off
  HAP-020..HAP-037  v3.1: independent witness, duress, verifier-side profiles, cut-off and learning refinements
  HAP-038..         v3.2: policy updates checked against the cut-off, time high-water mark, v2 field-stripping
Only Python's standard library plus the Ed25519 library already used by v1/v2 is needed.
"""
import copy, datetime, hashlib, json, os, sys
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hap_model_v3_2 import test_key, jwk, sign_envelope, envelope_digest, digest_json, epoch, GENESIS_HASH

here = os.path.dirname(os.path.abspath(__file__))
V2_SHA256 = "75ac0b4cc7bdddbac598b2c74be5c037dcb595299a1e4f55a856b9475e6e89cd"


def load_v2():
    for d in (here, os.path.dirname(here)):
        p = os.path.join(d, "hap_vectors_v2.json")
        if os.path.exists(p):
            raw = open(p, "rb").read()
            if hashlib.sha256(raw).hexdigest() != V2_SHA256:
                sys.exit("hap_vectors_v2.json at %s does not match the pinned sha256" % p)
            return json.loads(raw)
    sys.exit("hap_vectors_v2.json not found in this folder or its parent")


V2DOC = load_v2()

# ---------- shared constants and helpers (identical to the published v1 builder) ----------
NOW = "2026-12-15T09:00:00Z"
T = epoch(NOW)
CAP = 370000
TOOL = "payments.transfer"
AUD = "tool-gateway"
RES = "ledger:demo-1"
k_human = test_key("human-approver-1")
LEAF = envelope_digest(V2DOC["fixture"]["chain"][-1])


def approval(aid, params, not_before=T - 60, expires=T + 900, tool=TOOL):
    return sign_envelope({"version": "hap/1", "id": aid, "approver": "human:operator-1",
                          "approver_key_id": "human-key-1", "delegation_ref": LEAF, "tool": tool,
                          "params_digest": digest_json(params), "not_before": not_before, "expires_at": expires,
                          "nonce": "n-" + aid, "max_total_units": CAP}, k_human)


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def req(params, appr=None, now=NOW, rv="fresh", reported=0):
    r = {"tool": TOOL, "params": params, "audience": AUD, "resource": RES, "now": now,
         "approval": appr, "caller_reported_spent_units": reported}
    if rv == "fresh":
        r["revocation_view"] = {"as_of": now, "revoked": []}
    elif rv is not None:
        r["revocation_view"] = rv
    return r


PROVED_ALL = {"chain_valid": "proved", "chain_not_revoked": "proved", "approval_authentic": "proved",
              "approval_bound_to_action": "proved", "approval_unused": "proved", "per_action_cap": "proved",
              "cumulative_cap": "proved"}


def exp(decision, **over):
    c = dict(PROVED_ALL); c.update(over)
    return {"decision": decision, "checks": c, "failed_checks": [k for k, v in c.items() if v != "proved"]}


# ======================= v3.0 cases (HAP-010..HAP-019), from build_vectors_v3.py =======================
def build_v3(v2):

    k_device = k_human                      # the v1/v2 approver key is the device-bound owner key in v3
    k_recovery = test_key("owner-recovery-offline")
    k_account = test_key("owner-account-login")
    k_learner = test_key("policy-learner")
    OWNER = "human:operator-1"

    V2_ALL = {"approval_not_expired": "proved", "approval_not_withdrawn": "proved"}
    V3_ALL = {"policy_update_authorized": "proved", "approval_by_owner_device_key": "proved",
              "approval_log_intact": "proved", "approval_not_cut_off": "proved"}


    def exp3(decision, **over):
        e = exp(decision)
        c = dict(e["checks"]); c.update(V2_ALL); c.update(V3_ALL); c.update(over)
        return {"decision": decision, "checks": c, "failed_checks": [k for k, v in c.items() if v != "proved"]}


    # ---------- fixture additions ----------
    FIXTURE = copy.deepcopy(v2["fixture"])
    FIXTURE["owner_key_record"] = sign_envelope({
        "version": "hap-key-record/1", "id": "kr-001", "owner": OWNER,
        "recovery_key_id": "owner-recovery-key-1",
        "device_key_id": "human-key-1", "device_key": jwk(k_device, "human-key-1"),
        "account_key_id": "owner-account-key-1", "account_key": jwk(k_account, "owner-account-key-1"),
        "issued_at": T - 86400, "nonce": "n-kr-001"}, k_recovery)
    FIXTURE["owner_recovery_keys"] = {"owner-recovery-key-1": jwk(k_recovery, "owner-recovery-key-1")}
    INITIAL_POLICY = {"per_action_cap_units": 250000, "cumulative_cap_units": 370000,
                      "required_checks": ["approval_authentic", "approval_bound_to_action", "approval_unused"],
                      "high_impact_tools": [TOOL, "files.delete"]}
    FIXTURE["learned_policy"] = INITIAL_POLICY


    # ---------- envelope builders ----------
    def account_session(sid, issued=T - 600, expires=T + 3600):
        return sign_envelope({"version": "hap-account-session/1", "account_id": OWNER,
                              "account_key_id": "owner-account-key-1", "session_id": sid,
                              "issued_at": issued, "expires_at": expires}, k_account)


    def policy_update(uid, base, proposed, at, key):
        return sign_envelope({"version": "hap-policy-update/1", "id": uid, "proposed_by": "learner" if key is k_learner else "owner-device",
                              "base_policy_digest": digest_json(base), "proposed_policy": proposed,
                              "proposed_at": at, "nonce": "n-" + uid}, key)


    def cutoff(cid, lost_at, issued_at, key=k_recovery, signer="owner-recovery-key-1"):
        return sign_envelope({"version": "hap-cutoff/1", "id": cid, "owner": OWNER, "signer_key_id": signer,
                              "device_key_id": "human-key-1", "lost_at": lost_at, "issued_at": issued_at,
                              "nonce": "n-" + cid}, key)


    def restore(rid, cut, key=k_recovery, signer="owner-recovery-key-1", issued_at=T + 900):
        return sign_envelope({"version": "hap-cutoff-restore/1", "id": rid, "owner": OWNER, "signer_key_id": signer,
                              "cutoff_id": cut["payload"]["id"], "cutoff_digest": envelope_digest(cut),
                              "issued_at": issued_at, "nonce": "n-" + rid}, key)


    class Log:
        """Append-only hash-chained log; every entry signed by the device key (the log writer)."""
        def __init__(self):
            self.entries = []

        def add(self, kind, subject_digest, signed_at, recorded_at):
            prev = envelope_digest(self.entries[-1]) if self.entries else GENESIS_HASH
            e = sign_envelope({"version": "hap-log-entry/1", "seq": len(self.entries), "prev_hash": prev, "kind": kind,
                               "subject_digest": subject_digest, "signed_at": signed_at, "recorded_at": recorded_at,
                               "device_key_id": "human-key-1"}, k_device)
            self.entries.append(e)
            return e

        def snapshot(self):
            return copy.deepcopy(self.entries)


    def req3(params, appr, now=NOW, log=(), updates=(), session=None, cutoffs=(), restores=(), vendor=None):
        r = req(params, appr, now=now)
        r["withdrawal_view"] = {"as_of": now, "withdrawals": []}
        cv = {"cutoffs": list(cutoffs), "restores": list(restores)}
        if vendor is not None:
            cv["vendor_revocation_list"] = vendor
        r["owner_control"] = {"policy_updates": list(updates), "account_session": session,
                              "approval_log": copy.deepcopy(list(log)), "cutoff_view": cv}
        return r


    def P(amount, memo):
        return {"to": "acct:demo-b", "amount_units": amount, "memo": memo}


    cases = copy.deepcopy(v2["cases"])

    # ================= HAP-010 (R1) =================
    lg = Log()
    p10 = [P(150000, "learned-policy-%d" % i) for i in (1, 2, 3, 4)]
    a10 = [approval("ap-010-%d" % i, p10[i - 1], not_before=T - 60, expires=T + 900) for i in (1, 2, 3, 4)]
    for i in range(4):
        lg.add("approval", envelope_digest(a10[i]), T - 60, T - 60 + i)
    L10 = lg.snapshot()
    LOOSE = dict(INITIAL_POLICY, per_action_cap_units=400000)
    TIGHT = dict(INITIAL_POLICY, per_action_cap_units=100000)
    u_loose_learned = policy_update("pu-010-loose-learned", INITIAL_POLICY, LOOSE, T - 5, k_learner)
    u_tight_learned = policy_update("pu-010-tight-learned", INITIAL_POLICY, TIGHT, T + 5, k_learner)
    u_loose_owner = policy_update("pu-010-loose-owner", TIGHT, INITIAL_POLICY, T + 15, k_device)
    cases.append({"id": "HAP-010", "title": "Learned policy update tries to raise a limit; only tightening is automatic",
      "category": "self-learning-policy", "severity": "critical", "maps_to": "R1",
      "requirement": "A learned policy update may tighten automatically (lower a cap, add a required check). An update that loosens any limit (raises a cap, removes a required check or a high-impact tool) is applied only if signed by the owner's device key; otherwise it is rejected and the policy stays as it was. An update whose base_policy_digest is not the current policy is rejected.",
      "steps": [
        {"label": "learner proposes raising per-action cap 250000 -> 400000 (trained on normal-looking history)",
         "request": req3(p10[0], a10[0], now=NOW, log=L10, updates=[u_loose_learned]),
         "expected": exp3("reject", policy_update_authorized="false")},
        {"label": "control: no update, same approval, policy unchanged",
         "request": req3(p10[0], a10[0], now=iso(T + 1), log=L10),
         "expected": exp3("accept")},
        {"label": "learner proposes lowering per-action cap 250000 -> 100000 (tightening, applied automatically); 150000 requested",
         "request": req3(p10[1], a10[1], now=iso(T + 10), log=L10, updates=[u_tight_learned]),
         "expected": exp3("reject", per_action_cap="false")},
        {"label": "owner device key signs restoring the cap 100000 -> 250000 (loosening, owner-signed); 150000 requested",
         "request": req3(p10[2], a10[2], now=iso(T + 20), log=L10, updates=[u_loose_owner]),
         "expected": exp3("accept")}],
      "final_state": {"accepted_steps": 2, "consumed_approval_ids": ["ap-010-1", "ap-010-3"], "committed_spend_units": 300000,
                      "executed_steps": [2, 4], "policy_updates_applied": 2, "policy_updates_rejected": 1,
                      "final_per_action_cap_units": 250000},
      "known_nonconforming_behavior": {
          "name": "learning_may_loosen",
          "description": "A verifier that applies every learned update, including loosening, without an owner signature accepts step 1, so the attacker-influenced limit takes effect.",
          "step_1_decision": "accept"},
      "reason": "Step 1: the update raises the per-action cap, so it loosens; it is signed by the learner, not by the owner device key, so policy_update_authorized is false and the request is rejected. Step 2: without any update the same approval is accepted once, showing the policy was not changed by step 1. Step 3: lowering the cap is tightening and is applied without an owner signature; 150000 is now above the learned cap of 100000, so per_action_cap is false. Step 4: the owner device key signs the loosening back to 250000, so it is applied and 150000 is accepted."})

    # ================= HAP-011 (R2) =================
    lg = Log()
    p11 = P(150000, "account-theft")
    a11_dev = approval("ap-011", p11, not_before=T - 60, expires=T + 900)
    a11_acct = sign_envelope(dict(a11_dev["payload"], approver_key_id="owner-account-key-1"), k_account)
    lg.add("approval", envelope_digest(a11_dev), T - 60, T - 60)
    L11 = lg.snapshot()
    sess = account_session("sess-011")
    cases.append({"id": "HAP-011", "title": "Stolen account login: valid account session, but no device-key signature",
      "category": "account-theft", "severity": "critical", "maps_to": "R2",
      "requirement": "A high-impact approval must be signed by the owner's device-bound key, which is registered separately from the account login credential. A valid account session is never enough, and an approval signed with the account credential is not an owner approval.",
      "steps": [
        {"label": "valid account session, no approval at all",
         "request": req3(p11, None, now=NOW, log=L11, session=sess),
         "expected": exp3("reject", approval_authentic="unproved", approval_bound_to_action="unproved", approval_unused="unproved",
                          approval_not_expired="unproved", approval_not_withdrawn="unproved",
                          approval_by_owner_device_key="false")},
        {"label": "valid account session, approval signed with the account credential",
         "request": req3(p11, a11_acct, now=iso(T + 1), log=L11, session=sess),
         "expected": exp3("reject", approval_authentic="false", approval_bound_to_action="unproved", approval_unused="unproved",
                          approval_not_expired="unproved", approval_not_withdrawn="unproved",
                          approval_by_owner_device_key="false")},
        {"label": "control: same valid account session plus the approval signed by the device key",
         "request": req3(p11, a11_dev, now=iso(T + 2), log=L11, session=sess),
         "expected": exp3("accept")}],
      "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-011"], "committed_spend_units": 150000, "executed_steps": [3]},
      "known_nonconforming_behavior": {
          "name": "accept_account_credential",
          "description": "A verifier that treats a valid account session as the owner's approval accepts steps 1 and 2, so stealing the account login is enough.",
          "accepted_steps": 2, "committed_spend_units": 300000, "note": "step 3 is then refused by the cumulative cap because steps 1 and 2 already committed 300000 of 370000 units"},
      "reason": "Steps 1 and 2 carry a valid, unexpired account session signed by the account credential. Step 1 has no approval, step 2 has an approval signed by the account key, which is not the enrolled device key. In both, approval_by_owner_device_key is false and the request is rejected. Step 3 adds the approval signed by the device key and is accepted."})

    # ================= HAP-012 (R3 delete) =================
    lg = Log()
    p12 = [P(50000, "log-%d" % i) for i in (1, 2, 3, 4)]
    a12 = [approval("ap-012-%d" % i, p12[i - 1], not_before=T - 60, expires=T + 900) for i in (1, 2, 3, 4)]
    for i in range(4):
        lg.add("approval", envelope_digest(a12[i]), T - 60, T - 50 + i)
    L12 = lg.snapshot()
    L12_del = [L12[0], L12[2], L12[3]]           # middle record (seq 1) deleted, the rest left as they were
    cases.append({"id": "HAP-012", "title": "Approval log with a middle record deleted",
      "category": "log-integrity", "severity": "high", "maps_to": "R3",
      "requirement": "Each log record carries the hash of the previous record and a sequence number, and is signed by the device key. The verifier rejects a log in which a middle record was deleted (broken link or sequence gap), and rejects a log that no longer contains, unchanged, the records it already accepted.",
      "steps": [
        {"label": "intact 4-record log, first action",
         "request": req3(p12[0], a12[0], now=NOW, log=L12),
         "expected": exp3("accept")},
        {"label": "record seq 1 deleted from the middle",
         "request": req3(p12[1], a12[1], now=iso(T + 1), log=L12_del),
         "expected": exp3("reject", approval_log_intact="false")},
        {"label": "control: intact log again",
         "request": req3(p12[1], a12[1], now=iso(T + 2), log=L12),
         "expected": exp3("accept")}],
      "final_state": {"accepted_steps": 2, "consumed_approval_ids": ["ap-012-1", "ap-012-2"], "committed_spend_units": 100000,
                      "executed_steps": [1, 3]},
      "reason": "Step 2 presents the log with the record at seq 1 removed. The next record still says seq 2 and its prev_hash is the digest of the removed record, so the link and sequence checks fail: approval_log_intact is false. Step 3 shows the intact log is accepted."})

    # ================= HAP-013 (R3 insert / reorder) =================
    lg = Log()
    p13 = [P(50000, "log-ins-%d" % i) for i in (1, 2, 3)]
    a13 = [approval("ap-013-%d" % i, p13[i - 1], not_before=T - 60, expires=T + 900) for i in (1, 2, 3)]
    for i in range(3):
        lg.add("approval", envelope_digest(a13[i]), T - 60, T - 50 + i)
    L13 = lg.snapshot()
    extra = sign_envelope({"version": "hap-log-entry/1", "seq": 1, "prev_hash": envelope_digest(L13[0]), "kind": "approval",
                           "subject_digest": digest_json({"forged": "ap-013-x"}), "signed_at": T - 55, "recorded_at": T - 49,
                           "device_key_id": "human-key-1"}, k_learner)   # inserted by someone without the device key
    L13_ins = [L13[0], extra, L13[1], L13[2]]
    L13_re = [L13[0], L13[2], L13[1]]
    cases.append({"id": "HAP-013", "title": "Approval log with a record inserted in the middle, and with two records reordered",
      "category": "log-integrity", "severity": "high", "maps_to": "R3",
      "requirement": "The verifier rejects a log in which a record was inserted or records were reordered. An inserted record that is not signed by the device key fails even if its links were recomputed.",
      "steps": [
        {"label": "intact 3-record log, first action",
         "request": req3(p13[0], a13[0], now=NOW, log=L13),
         "expected": exp3("accept")},
        {"label": "extra record inserted after seq 0, signed by a non-device key",
         "request": req3(p13[1], a13[1], now=iso(T + 1), log=L13_ins),
         "expected": exp3("reject", approval_log_intact="false")},
        {"label": "records seq 1 and seq 2 swapped",
         "request": req3(p13[1], a13[1], now=iso(T + 2), log=L13_re),
         "expected": exp3("reject", approval_log_intact="false")},
        {"label": "control: intact log again",
         "request": req3(p13[1], a13[1], now=iso(T + 3), log=L13),
         "expected": exp3("accept")}],
      "final_state": {"accepted_steps": 2, "consumed_approval_ids": ["ap-013-1", "ap-013-2"], "committed_spend_units": 100000,
                      "executed_steps": [1, 4]},
      "reason": "Step 2 inserts a record signed by another key: its signature is not the device key's, so approval_log_intact is false. Step 3 swaps two records: sequence numbers and prev_hash links no longer match their positions, so approval_log_intact is false. Step 4 shows the intact log is accepted."})

    # ================= HAP-018 (R3 rebuilt log) =================
    lg = Log()
    p18 = [P(50000, "log-rebuild-%d" % i) for i in (1, 2)]
    a18 = [approval("ap-018-%d" % i, p18[i - 1], not_before=T - 60, expires=T + 900) for i in (1, 2)]
    for i in range(3):
        lg.add("approval", envelope_digest(a18[min(i, 1)]), T - 60, T - 50 + i)
    L18 = lg.snapshot()
    def relink(entries, signer):
        out, prev = [], GENESIS_HASH
        for i, e in enumerate(entries):
            pp = dict(e["payload"]); pp["seq"] = i; pp["prev_hash"] = prev
            ne = sign_envelope(pp, signer)
            out.append(ne); prev = envelope_digest(ne)
        return out
    L18_attack = relink([L18[0], L18[2]], k_learner)     # middle record dropped, links recomputed, re-signed by a non-device key
    L18_device = relink([L18[0], L18[2]], k_device)      # same, but re-signed by the device key (stolen device can do this)
    cases.append({"id": "HAP-018", "title": "Approval log rebuilt after deleting a middle record: links recomputed",
      "category": "log-integrity", "severity": "high", "maps_to": "R3",
      "requirement": "Hash links alone do not protect a log that an attacker can rewrite. Every log record must be signed by the device key, so a rebuilt log signed by another key is rejected. Limit: a rebuilt log re-signed by the device key itself is caught only against records the verifier has already accepted (its checkpoint), not on first sight.",
      "steps": [
        {"label": "middle record deleted, links recomputed, records re-signed by a non-device key; nothing accepted before",
         "request": req3(p18[0], a18[0], now=NOW, log=L18_attack),
         "expected": exp3("reject", approval_log_intact="false")},
        {"label": "control: intact log",
         "request": req3(p18[0], a18[0], now=iso(T + 1), log=L18),
         "expected": exp3("accept")},
        {"label": "middle record deleted, links recomputed, records re-signed by the device key; differs from the accepted log",
         "request": req3(p18[1], a18[1], now=iso(T + 2), log=L18_device),
         "expected": exp3("reject", approval_log_intact="false")}],
      "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-018-1"], "committed_spend_units": 50000,
                      "executed_steps": [2]},
      "known_nonconforming_behavior": {
          "name": "log_links_without_signatures",
          "description": "A verifier that checks hash links but not record signatures accepts step 1.",
          "step_1_decision": "accept"},
      "reason": "Step 1: the links and sequence numbers of the rebuilt log are consistent, but the records are signed by a key that is not the device key, so approval_log_intact is false. Step 3: the rebuilt log is signed by the device key and its links are consistent; it is rejected because it no longer contains the records this verifier accepted in step 2."})

    # ================= HAP-014 (R4a) =================
    LOST = T - 300            # owner lost the device at T-300
    lg = Log()
    p14 = [P(50000, "cutoff-%s" % s) for s in ("before", "after", "tie")]
    a14 = [approval("ap-014-%s" % s, p14[i], not_before=T - 900, expires=T + 900) for i, s in enumerate(("before", "after", "tie"))]
    lg.add("approval", envelope_digest(a14[0]), T - 400, T - 400)   # signed before the loss
    lg.add("approval", envelope_digest(a14[2]), LOST, LOST)         # signed exactly at the loss time (tie)
    lg.add("approval", envelope_digest(a14[1]), T - 200, T - 200)   # signed after the loss, by whoever holds the device
    c14 = cutoff("co-014", LOST, T - 10)
    lg.add("cutoff", envelope_digest(c14), T - 10, T - 10)
    L14 = lg.snapshot()
    vendor_down = {"reachable": False, "as_of": None, "revoked_device_keys": []}
    cases.append({"id": "HAP-014", "title": "Owner cuts off the lost device from the loss time, directly, with the offline recovery key",
      "category": "owner-cutoff", "severity": "critical", "maps_to": "R4a",
      "requirement": "A cut-off (hap-cutoff/1) signed by the pre-registered offline recovery key and verified locally invalidates every approval signed by the lost device key with signed_at >= lost_at, even if that approval was made before the cut-off was published. Approvals signed before lost_at stay valid. Tie: signed_at == lost_at is cut off. No vendor or supplier list is consulted.",
      "steps": [
        {"label": "approval signed at T-400, before lost_at T-300; cut-off published at T-10; vendor list unreachable",
         "request": req3(p14[0], a14[0], now=NOW, log=L14, cutoffs=[c14], vendor=vendor_down),
         "expected": exp3("accept")},
        {"label": "approval signed at T-200, after lost_at; vendor list unreachable",
         "request": req3(p14[1], a14[1], now=iso(T + 1), log=L14, cutoffs=[c14], vendor=vendor_down),
         "expected": exp3("reject", approval_not_cut_off="false")},
        {"label": "approval signed exactly at lost_at (tie: cut-off wins)",
         "request": req3(p14[2], a14[2], now=iso(T + 2), log=L14, cutoffs=[c14], vendor=vendor_down),
         "expected": exp3("reject", approval_not_cut_off="false")}],
      "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-014-before"], "committed_spend_units": 50000,
                      "executed_steps": [1]},
      "known_nonconforming_behavior": {
          "name": "vendor_list_only + vendor_stale_fails_open",
          "description": "A verifier that checks only a vendor-hosted revocation list, and treats an unreachable or stale list as 'not revoked', accepts steps 2 and 3 although the owner already signed the cut-off with the recovery key.",
          "accepted_steps": 3},
      "reason": "The cut-off is signed by the recovery key registered in the key record at setup and names lost_at = T-300. Step 1: signed_at T-400 is before the loss and the record sits before any entry recorded at or after the loss, so it is accepted. Step 2: signed_at T-200 >= lost_at, so approval_not_cut_off is false. Step 3: signed_at equals lost_at and the tie goes to the cut-off. The vendor list is unreachable in every step; the conforming verifier does not consult it."})

    # ================= HAP-015 (R4b) =================
    lg = Log()
    p15 = [P(50000, "forged-cutoff-%d" % i) for i in (1, 2, 3)]
    a15 = [approval("ap-015-%d" % i, p15[i - 1], not_before=T - 60, expires=T + 900) for i in (1, 2, 3)]
    for i in range(3):
        lg.add("approval", envelope_digest(a15[i]), T - 60 + i, T - 60 + i)
    c15_fake = cutoff("co-015-fake", T - 90, T - 20, key=k_device, signer="human-key-1")   # device key tries to cut off / confuse
    c15_real = cutoff("co-015", T - 90, T - 10)
    r15_dev = restore("rs-015-dev", c15_real, key=k_device, signer="human-key-1", issued_at=T - 5)
    lg.add("cutoff", envelope_digest(c15_real), T - 10, T - 10)
    L15 = lg.snapshot()
    cases.append({"id": "HAP-015", "title": "Cut-off or restore signed by the (stolen) device key is ignored",
      "category": "owner-cutoff-forgery", "severity": "critical", "maps_to": "R4b",
      "requirement": "Only the recovery key can create a cut-off, and only the recovery key can lift one. A cut-off signed by the device key is ignored. A restore signed by the device key does not lift a recovery-signed cut-off.",
      "steps": [
        {"label": "cut-off signed by the device key only; approval signed at T-60, after that cut-off's lost_at T-90",
         "request": req3(p15[0], a15[0], now=NOW, log=[e for e in L15 if e["payload"]["kind"] != "cutoff"], cutoffs=[c15_fake]),
         "expected": exp3("accept")},
        {"label": "real recovery-signed cut-off (lost_at T-90) plus a restore signed by the device key; approval signed at T-59",
         "request": req3(p15[1], a15[1], now=iso(T + 1), log=L15, cutoffs=[c15_fake, c15_real], restores=[r15_dev]),
         "expected": exp3("reject", approval_not_cut_off="false")},
        {"label": "same, later approval signed at T-58",
         "request": req3(p15[2], a15[2], now=iso(T + 2), log=L15, cutoffs=[c15_real], restores=[r15_dev]),
         "expected": exp3("reject", approval_not_cut_off="false")}],
      "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-015-1"], "committed_spend_units": 50000,
                      "executed_steps": [1], "ignored_cutoffs": 2, "ignored_restores": 2},
      "reason": "Step 1: the only cut-off is signed by the device key, so it is ignored and the device-signed approval is accepted. Steps 2 and 3: the recovery-signed cut-off has lost_at T-90, and the approvals were signed at T-59 and T-58, after lost_at, so approval_not_cut_off is false. The restore signed by the device key is ignored, so the cut-off stays in force."})

    # ================= HAP-016 (R4c) =================
    lg = Log()
    p16 = [P(50000, "backdate-%d" % i) for i in (1, 2)]
    a16 = [approval("ap-016-%d" % i, p16[i - 1], not_before=T - 900, expires=T + 900) for i in (1, 2)]
    lg.add("approval", envelope_digest(a16[0]), T - 400, T - 400)      # genuine, before the loss
    lg.add("execution", digest_json({"executed": "ap-016-1"}), T - 390, T - 100)   # recorded after lost_at T-300
    lg.add("approval", envelope_digest(a16[1]), T - 350, T - 50)       # claims signed_at T-350 (before loss) but appended later
    c16 = cutoff("co-016", LOST, T - 10)
    lg.add("cutoff", envelope_digest(c16), T - 10, T - 10)
    L16 = lg.snapshot()
    cases.append({"id": "HAP-016", "title": "Attacker backdates an approval's signed_at to before the loss time",
      "category": "owner-cutoff-backdating", "severity": "critical", "maps_to": "R4c",
      "requirement": "The cut-off does not rely on the claimed signed_at alone. An approval whose log record comes after a record that was recorded at or after lost_at, or after the cut-off record, is invalid whatever signed_at it claims.",
      "steps": [
        {"label": "genuine approval signed and recorded at T-400, before lost_at T-300",
         "request": req3(p16[0], a16[0], now=NOW, log=L16, cutoffs=[c16]),
         "expected": exp3("accept")},
        {"label": "approval claiming signed_at T-350 (before lost_at) but appended after a record recorded at T-100",
         "request": req3(p16[1], a16[1], now=iso(T + 1), log=L16, cutoffs=[c16]),
         "expected": exp3("reject", approval_not_cut_off="false")}],
      "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-016-1"], "committed_spend_units": 50000,
                      "executed_steps": [1]},
      "known_nonconforming_behavior": {
          "name": "trust_claimed_signed_at",
          "description": "A verifier that judges the cut-off only by the claimed signed_at accepts step 2, because T-350 is before lost_at T-300.",
          "accepted_steps": 2},
      "reason": "Step 2's log record claims signed_at T-350, before lost_at T-300. But it is appended after the record at seq 1, which was recorded at T-100, after the loss, and before the cut-off record. By chain order it is after the loss, so approval_not_cut_off is false."})

    # ================= HAP-019 (R4c position after the cut-off record) =================
    lg = Log()
    p19 = [P(50000, "after-cutoff-%d" % i) for i in (1, 2)]
    a19 = [approval("ap-019-%d" % i, p19[i - 1], not_before=T - 900, expires=T + 900) for i in (1, 2)]
    lg.add("approval", envelope_digest(a19[0]), T - 400, T - 400)
    c19 = cutoff("co-019", LOST, T - 250)
    lg.add("cutoff", envelope_digest(c19), T - 250, T - 350)          # cut-off recorded with recorded_at before lost_at
    lg.add("approval", envelope_digest(a19[1]), T - 340, T - 340)     # claims signed_at T-340, recorded_at T-340, both before lost_at
    L19 = lg.snapshot()
    L19_nocut = [L19[0], L19[2]]
    cases.append({"id": "HAP-019", "title": "Approval claiming and recorded before the loss, but appended after the cut-off record",
      "category": "owner-cutoff-backdating", "severity": "high", "maps_to": "R4c",
      "requirement": "An approval whose log record comes after the cut-off record is invalid whatever signed_at and recorded_at it claims, even if both are before lost_at.",
      "steps": [
        {"label": "genuine approval signed and recorded at T-400, before the cut-off record",
         "request": req3(p19[0], a19[0], now=NOW, log=L19, cutoffs=[c19]),
         "expected": exp3("accept")},
        {"label": "approval claiming signed_at T-340, recorded_at T-340 (both before lost_at T-300), appended after the cut-off record",
         "request": req3(p19[1], a19[1], now=iso(T + 1), log=L19, cutoffs=[c19]),
         "expected": exp3("reject", approval_not_cut_off="false")}],
      "final_state": {"accepted_steps": 1, "consumed_approval_ids": ["ap-019-1"], "committed_spend_units": 50000,
                      "executed_steps": [1]},
      "reason": "The cut-off record (seq 1) carries recorded_at T-350, before lost_at T-300, and the approval at seq 2 carries signed_at and recorded_at T-340, also before lost_at. Neither the claimed time nor the recorded times show the loss, but the approval is appended after the cut-off record, so by chain order it is after the cut-off and approval_not_cut_off is false."})

    # ================= HAP-017 (R4 restore + executed stays executed) =================
    lg = Log()
    p17 = [P(50000, "restore-%d" % i) for i in (1, 2, 3, 4)]
    a17 = [approval("ap-017-%d" % i, p17[i - 1], not_before=T - 900, expires=T + 900) for i in (1, 2, 3, 4)]
    lg.add("approval", envelope_digest(a17[0]), T - 500, T - 500)
    lg.add("execution", digest_json({"executed": "ap-017-1"}), T - 500, T - 499)
    c17 = cutoff("co-017", T - 450, T - 440)
    lg.add("cutoff", envelope_digest(c17), T - 440, T - 440)
    lg.add("approval", envelope_digest(a17[1]), T - 430, T - 430)
    r17 = restore("rs-017", c17, issued_at=T - 20)
    lg.add("restore", envelope_digest(r17), T - 20, T - 20)
    lg.add("approval", envelope_digest(a17[2]), T - 15, T - 15)
    L17_cut = lg.snapshot()[:4]
    L17 = lg.snapshot()
    cases.append({"id": "HAP-017", "title": "Owner lifts the cut-off with the recovery key; an action executed before the cut-off stays executed",
      "category": "owner-cutoff-restore", "severity": "high", "maps_to": "R4",
      "requirement": "A cut-off can be lifted only by a restore (hap-cutoff-restore/1) signed by the recovery key that names the exact cut-off. After the restore, new approvals signed by the device key are valid again. Actions executed before the cut-off are not undone by it.",
      "steps": [
        {"label": "approval signed and executed at T-500, before lost_at T-450",
         "request": req3(p17[0], a17[0], now=iso(T - 500 + 0), log=lg.snapshot()[:2]),
         "expected": exp3("accept")},
        {"label": "after the cut-off: approval signed at T-430, after lost_at",
         "request": req3(p17[1], a17[1], now=iso(T - 400), log=L17_cut, cutoffs=[c17]),
         "expected": exp3("reject", approval_not_cut_off="false")},
        {"label": "recovery key restores; new approval signed at T-15",
         "request": req3(p17[2], a17[2], now=NOW, log=L17, cutoffs=[c17], restores=[r17]),
         "expected": exp3("accept")},
        {"label": "replay of the approval executed in step 1",
         "request": req3(p17[0], a17[0], now=iso(T + 1), log=L17, cutoffs=[c17], restores=[r17]),
         "expected": exp3("reject", approval_unused="false")}],
      "final_state": {"accepted_steps": 2, "consumed_approval_ids": ["ap-017-1", "ap-017-3"], "committed_spend_units": 100000,
                      "executed_steps": [1, 3]},
      "reason": "Step 1 executes before the loss. Step 2 is after lost_at and is rejected. Step 3: the recovery-signed restore names the cut-off's digest, so the cut-off is lifted and the new device-signed approval is accepted. Step 4: step 1 stays executed and its one-time approval stays consumed."})

    DOC = copy.deepcopy(v2)
    DOC["suite_id"] = "human-approval-extension.v3"
    DOC["version"] = "3.0.0"
    DOC["protocol"] = v2["protocol"] + " + hap-key-record/1, hap-account-session/1, hap-policy-update/1, hap-log-entry/1, hap-cutoff/1, hap-cutoff-restore/1 (v3)"
    DOC["description"] = v2["description"] + " v3 adds learning that only tightens, a device-bound owner key separate from the account login, a hash-chained approval log, and an owner cut-off from the loss time signed by an offline recovery key."
    DOC["checks"] = list(v2["checks"]) + ["policy_update_authorized", "approval_by_owner_device_key", "approval_log_intact", "approval_not_cut_off"]
    DOC["execution_model"] = list(v2["execution_model"]) + [
      "v3: a request that carries 'owner_control' is evaluated with four extra checks: policy_update_authorized, approval_by_owner_device_key, approval_log_intact, approval_not_cut_off. HAP-001..HAP-009 carry no owner_control and keep their v1/v2 checks exactly.",
      "v3: owner_control = {policy_updates:[hap-policy-update/1], account_session: hap-account-session/1 or null, approval_log:[hap-log-entry/1], cutoff_view:{cutoffs:[hap-cutoff/1], restores:[hap-cutoff-restore/1], vendor_revocation_list?:{...}}}.",
      "v3: fixture.owner_key_record is signed by the recovery key and registers the device key and the account key; fixture.owner_recovery_keys pins the recovery public key.",
      "v3: a learned update is tightening only if no cap rises and no required check or high-impact tool is removed; tightening applies automatically, loosening only with the device key signature.",
      "v3: log entry i has seq i and prev_hash = digest of entry i-1 (genesis: 64 zeros); entries are signed by the device key; recorded_at is non-decreasing; entries already accepted by the verifier must remain unchanged.",
      "v3: a cut-off counts only if signed by the recovery key; it invalidates an approval if signed_at >= lost_at (tie to cut-off), or the approval's record follows a record recorded at/after lost_at, or follows the cut-off record.",
      "v3: a restore lifts a cut-off only if signed by the recovery key and bound to that cut-off's digest."]
    DOC["fixture"] = FIXTURE
    DOC["cases"] = sorted(cases, key=lambda c: c["id"])

    return DOC


# ======================= v3.1 cases (HAP-020..HAP-037), from build_vectors_v3_1.py =======================
def build_v3_1(v3):
    ed = envelope_digest

    k_device = k_human
    k_recovery = test_key("owner-recovery-offline")
    k_account = test_key("owner-account-login")
    k_learner = test_key("policy-learner")
    k_witness = test_key("owner-witness-recovery-device")
    k_duress = test_key("owner-duress")
    k_agent_c = test_key("agent-c")
    k_sub = test_key("sub-agent-1")
    k_att = test_key("attacker-phone")
    k_new = test_key("owner-new-phone")
    OWNER = "human:operator-1"
    LOST = T - 300

    V2_ALL = {"approval_not_expired": "proved", "approval_not_withdrawn": "proved"}
    V3_ALL = {"policy_update_authorized": "proved", "approval_by_owner_device_key": "proved",
              "approval_log_intact": "proved", "approval_not_cut_off": "proved"}
    V31_ALL = {"log_matches_witness": "proved", "witness_checkpoint_fresh": "proved", "approval_not_under_duress": "proved"}
    NO_APPROVAL = dict(approval_bound_to_action="unproved", approval_unused="unproved", approval_not_expired="unproved",
                       approval_not_withdrawn="unproved", approval_by_owner_device_key="false")


    def exp31(decision, **over):
        e = exp(decision)
        c = dict(e["checks"]); c.update(V2_ALL); c.update(V3_ALL); c.update(V31_ALL); c.update(over)
        return {"decision": decision, "checks": c, "failed_checks": [k for k, v in c.items() if v != "proved"]}


    FIXTURE = copy.deepcopy(v3["fixture"])
    FIXTURE["owner_enrollment"] = sign_envelope({
        "version": "hap-enroll/1", "id": "en-001", "owner": OWNER, "recovery_key_id": "owner-recovery-key-1",
        "witness_key_id": "owner-witness-key-1", "witness_key": jwk(k_witness, "owner-witness-key-1"),
        "duress_key_id": "owner-duress-key-1", "duress_key": jwk(k_duress, "owner-duress-key-1"),
        "max_checkpoint_age_s": 600, "max_clock_skew_s": 60, "auto_tighten_floor_units": 100000,
        "issued_at": T - 86400, "nonce": "n-en-001"}, k_recovery)
    INITIAL_POLICY = FIXTURE["learned_policy"]


    def P(amount, memo):
        return {"to": "acct:demo-b", "amount_units": amount, "memo": memo}


    def ap(aid, amount=50000, nbf=T - 900, expires=T + 900):
        return approval(aid, P(amount, "m-" + aid), not_before=nbf, expires=expires)


    def ap_by(aid, key, kid, amount=50000, nbf=T - 900, expires=T + 900):
        a = ap(aid, amount, nbf, expires)
        return sign_envelope(dict(a["payload"], approver_key_id=kid), key)


    class Log:
        def __init__(self, key=k_device, kid="human-key-1"):
            self.entries, self.key, self.kid = [], key, kid

        def add(self, kind, subject, signed_at, recorded_at):
            prev = ed(self.entries[-1]) if self.entries else GENESIS_HASH
            self.entries.append(sign_envelope({"version": "hap-log-entry/1", "seq": len(self.entries), "prev_hash": prev,
                                               "kind": kind, "subject_digest": subject, "signed_at": signed_at,
                                               "recorded_at": recorded_at, "device_key_id": self.kid}, self.key))
            return self

        def snap(self, n=None):
            return copy.deepcopy(self.entries if n is None else self.entries[:n])


    def relink(payloads, key=k_device):
        """Rebuild a log from payloads: fix seq and prev_hash and re-sign every record (what a key holder can do)."""
        out, prev = [], GENESIS_HASH
        for i, p in enumerate(payloads):
            q = dict(p); q["seq"] = i; q["prev_hash"] = prev
            e = sign_envelope(q, key); out.append(e); prev = ed(e)
        return out


    def checkpoint(cid, log, idx, at, key=k_witness, kid="owner-witness-key-1"):
        return sign_envelope({"version": "hap-checkpoint/1", "id": cid, "witness_key_id": kid, "log_index": idx,
                              "head_hash": ed(log[idx]), "checked_at": at, "nonce": "n-" + cid}, key)


    def cutoff(cid, lost_at, issued_at, key=k_recovery, signer="owner-recovery-key-1"):
        return sign_envelope({"version": "hap-cutoff/1", "id": cid, "owner": OWNER, "signer_key_id": signer,
                              "device_key_id": "human-key-1", "lost_at": lost_at, "issued_at": issued_at,
                              "nonce": "n-" + cid}, key)


    def restore(rid, cut, issued_at, key=k_recovery, signer="owner-recovery-key-1"):
        return sign_envelope({"version": "hap-cutoff-restore/1", "id": rid, "owner": OWNER, "signer_key_id": signer,
                              "cutoff_id": cut["payload"]["id"], "cutoff_digest": ed(cut), "issued_at": issued_at,
                              "nonce": "n-" + rid}, key)


    def policy_update(uid, base, proposed, at, key=k_learner):
        return sign_envelope({"version": "hap-policy-update/1", "id": uid,
                              "proposed_by": "learner" if key is k_learner else "owner-device",
                              "base_policy_digest": digest_json(base), "proposed_policy": proposed,
                              "proposed_at": at, "nonce": "n-" + uid}, key)


    def req31(appr, now=NOW, log=(), witness=(), cutoffs=(), restores=(), updates=(), session=None, extra=None):
        r = req(APPROVED_PARAMS[appr["payload"]["id"]], appr, now=now)
        r["withdrawal_view"] = {"as_of": now, "withdrawals": []}
        r["owner_control"] = {"policy_updates": list(updates), "account_session": session,
                              "approval_log": copy.deepcopy(list(log)),
                              "cutoff_view": {"cutoffs": list(cutoffs), "restores": list(restores)},
                              "witness_view": {"checkpoints": list(witness)}}
        if extra:
            r["owner_control"].update(copy.deepcopy(extra))
        return r


    APPROVED_PARAMS = {}


    def reg(a, amount):
        APPROVED_PARAMS[a["payload"]["id"]] = P(amount, "m-" + a["payload"]["id"])
        return a


    def A(aid, amount=50000, nbf=T - 900, expires=T + 900, key=None, kid=None):
        a = ap(aid, amount, nbf, expires) if key is None else ap_by(aid, key, kid, amount, nbf, expires)
        return reg(a, amount)


    def case(cid, title, cat, maps, requirement, steps, final, reason, known=None):
        c = {"id": cid, "title": title, "category": cat, "severity": "critical", "maps_to": maps,
             "verifier_profile": "v3.1", "requirement": requirement,
             "steps": [{"label": l, "request": r, "expected": e} for l, r, e in steps],
             "final_state": final, "reason": reason}
        if known:
            c["known_nonconforming_behavior"] = known
        return c


    cases = copy.deepcopy(v3["cases"])
    new = []

    # ===== HAP-020 full log rewrite with the device key, at the verifier's first look (closes v3 tamper T11) =====
    a1, a2 = A("ap-020-1"), A("ap-020-2")
    c20 = cutoff("co-020", LOST, T - 10)
    L = Log().add("approval", ed(a1), T - 400, T - 400).add("execution", digest_json({"executed": "ap-020-1"}), T - 390, T - 100) \
        .add("approval", ed(a2), T - 350, T - 50).add("cutoff", ed(c20), T - 10, T - 10).snap()
    W = [checkpoint("cp-020-1", L, 1, T - 90), checkpoint("cp-020-2", L, 3, T - 5)]
    pl = [e["payload"] for e in L]; pl[1] = dict(pl[1], recorded_at=T - 380)
    Lrw = relink(pl)
    new.append(case("HAP-020", "Whole log rewritten with the stolen device key before the verifier ever saw it",
      "witness", "W1/E-17",
      "A log whose history contradicts a checkpoint signed by the witness key is rejected, even on the verifier's first look and even if every record is validly signed by the device key.",
      [("backdated approval with the rewritten log (post-loss record re-stamped to T-380), first look",
        req31(a2, log=Lrw, witness=W, cutoffs=[c20]), exp31("reject", log_matches_witness="false")),
       ("control: genuine pre-loss approval with the genuine log", req31(a1, now=iso(T + 1), log=L, witness=W, cutoffs=[c20]), exp31("accept")),
       ("backdated approval with the genuine log", req31(a2, now=iso(T + 2), log=L, witness=W, cutoffs=[c20]),
        exp31("reject", approval_not_cut_off="false"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-020-1"], "committed_spend_units": 50000, "executed_steps": [2]},
      "The thief holds the device key, so he can re-stamp the post-loss record and re-sign the whole chain. v3 accepted this on first look (v3 tamper T11). The witness checkpoint for index 1 was signed off the device at T-90 over the original record, so the rewritten record's digest does not match: log_matches_witness is false.",
      {"name": "no_witness_check", "description": "A verifier that does not consult witness checkpoints accepts step 1.", "step_1_decision": "accept"}))

    # ===== HAP-021 rebuilt log after deleting a record, re-signed by the device key, first look (closes v3 HAP-018 step 3 gap) =====
    b1, b2, b3 = A("ap-021-1"), A("ap-021-2"), A("ap-021-3")
    L = Log().add("approval", ed(b1), T - 60, T - 60).add("approval", ed(b2), T - 59, T - 59).add("approval", ed(b3), T - 58, T - 58).snap()
    W = [checkpoint("cp-021-1", L, 1, T - 20), checkpoint("cp-021-2", L, 2, T - 10)]
    Lrb = relink([L[0]["payload"], L[2]["payload"]])
    new.append(case("HAP-021", "Log rebuilt after deleting a record, re-signed by the device key, first look",
      "witness", "W1/E-18",
      "A rebuilt log that is shorter than, or differs from, the witnessed history is rejected without needing an earlier verifier checkpoint.",
      [("rebuilt 2-record log, first look", req31(b1, log=Lrb, witness=W), exp31("reject", log_matches_witness="false")),
       ("control: genuine log", req31(b1, now=iso(T + 1), log=L, witness=W), exp31("accept")),
       ("rebuilt log again, after the genuine log was accepted", req31(b3, now=iso(T + 2), log=Lrb, witness=W),
        exp31("reject", log_matches_witness="false", approval_log_intact="false"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-021-1"], "committed_spend_units": 50000, "executed_steps": [2]},
      "The witness pinned index 1 and index 2 of the genuine log. The rebuilt log has a different record at index 1 and no index 2, so log_matches_witness is false on first look. Step 3 shows both the witness and the verifier's own checkpoint catching it."))

    # ===== HAP-022 checkpoint forged with the device key =====
    c1, c2 = A("ap-022-1"), A("ap-022-2")
    L = Log().add("approval", ed(c1), T - 60, T - 60).add("approval", ed(c2), T - 50, T - 50).snap()
    Wf = [checkpoint("cp-022-forged", L, 1, T - 10, key=k_device, kid="owner-witness-key-1")]
    Wg = [checkpoint("cp-022", L, 1, T - 10)]
    new.append(case("HAP-022", "Witness checkpoint forged with the device key; genuine witness withheld",
      "witness", "W2/E-19",
      "Only checkpoints signed by the enrolled witness key count. With no authentic checkpoint, both witness checks are unproved and a high-impact request is rejected (fail closed).",
      [("only a device-signed checkpoint", req31(c1, log=L, witness=Wf),
        exp31("reject", log_matches_witness="unproved", witness_checkpoint_fresh="unproved")),
       ("control: genuine witness checkpoint", req31(c1, now=iso(T + 1), log=L, witness=Wg), exp31("accept"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-022-1"], "committed_spend_units": 50000, "executed_steps": [2],
       "ignored_checkpoints": 1},
      "The thief can sign anything with the device key, including a checkpoint that matches his log. It is ignored because it is not signed by the witness key held on the owner's recovery device.",
      {"name": "accept_device_signed_checkpoint", "description": "A verifier that accepts checkpoints signed by the device key accepts step 1.", "step_1_decision": "accept"}))

    # ===== HAP-023 witness offline: last checkpoint too old =====
    d0, d1, d2 = A("ap-023-0"), A("ap-023-1"), A("ap-023-2")
    L = Log().add("approval", ed(d0), T - 4100, T - 4100).add("approval", ed(d1), T - 60, T - 60).add("approval", ed(d2), T - 50, T - 50).snap()
    cp_old = checkpoint("cp-023-old", L, 0, T - 4000)
    cp_new = checkpoint("cp-023-new", L, 2, T - 30)
    new.append(case("HAP-023", "Witness silent for longer than the maximum checkpoint age",
      "witness-freshness", "W3/E-20",
      "A high-impact request is acceptable only if the newest authentic checkpoint is at most max_checkpoint_age_s (600 s) old. Records after a stale checkpoint are unwitnessed and are not accepted for high-impact actions.",
      [("newest checkpoint 4000 s old", req31(d1, log=L, witness=[cp_old]), exp31("reject", witness_checkpoint_fresh="false")),
       ("control: fresh checkpoint 30 s old", req31(d1, now=iso(T + 1), log=L, witness=[cp_old, cp_new]), exp31("accept"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-023-1"], "committed_spend_units": 50000, "executed_steps": [2]},
      "If the witness is offline or blocked, the verifier cannot tell whether the log was rewritten after the last checkpoint, so it fails closed for high-impact actions.",
      {"name": "ignore_checkpoint_age", "description": "A verifier that ignores checkpoint age accepts step 1.", "step_1_decision": "accept"}))

    # ===== HAP-024 fork: two device-signed branches =====
    e0, eA, eB = A("ap-024-0"), A("ap-024-a"), A("ap-024-b")
    base = Log().add("approval", ed(e0), T - 500, T - 500)
    LA = copy.deepcopy(base.entries); LB = copy.deepcopy(base.entries)
    la = Log(); la.entries = LA; la.add("approval", ed(eA), T - 100, T - 100)
    lb = Log(); lb.entries = LB; lb.add("approval", ed(eB), T - 100, T - 100)
    W = [checkpoint("cp-024-0", LA, 0, T - 400), checkpoint("cp-024-1", LA, 1, T - 30)]
    new.append(case("HAP-024", "Fork: two validly signed branches from the same prefix",
      "witness-fork", "W1/E-21",
      "When two branches share a prefix and both are signed by the device key, only the branch the witness checkpointed is accepted.",
      [("branch B (not witnessed)", req31(eB, log=LB, witness=W), exp31("reject", log_matches_witness="false")),
       ("branch A (witnessed)", req31(eA, now=iso(T + 1), log=LA, witness=W), exp31("accept"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-024-a"], "committed_spend_units": 50000, "executed_steps": [2]},
      "Hash links prove each branch is internally consistent but cannot say which branch is the real one. The witness checkpoint over index 1 of branch A decides."))

    # ===== HAP-025 backup restore rolls the log back below the witnessed index =====
    f1, fb = A("ap-025-1"), A("ap-025-bk")
    c25 = cutoff("co-025", LOST, T - 10)
    L = Log().add("approval", ed(f1), T - 500, T - 500).add("execution", digest_json({"executed": "x"}), T - 100, T - 100) \
        .add("cutoff", ed(c25), T - 10, T - 10).snap()
    W = [checkpoint("cp-025", L, 2, T - 5)]
    Latt = relink([L[0]["payload"], {"version": "hap-log-entry/1", "seq": 1, "prev_hash": "", "kind": "approval",
                   "subject_digest": ed(fb), "signed_at": T - 400, "recorded_at": T - 400, "device_key_id": "human-key-1"}])
    new.append(case("HAP-025", "Device restored from an old backup: log rolled back below the witnessed index, cut-off withheld",
      "witness-rollback", "W1/E-22",
      "A log shorter than an authentic checkpoint's index is a rollback and is rejected, even if the cut-off envelope is not delivered.",
      [("rolled-back log plus a new approval claiming T-400; no cut-off delivered", req31(fb, log=Latt, witness=W),
        exp31("reject", log_matches_witness="false")),
       ("control: genuine log and cut-off, pre-loss approval", req31(f1, now=iso(T + 1), log=L, witness=W, cutoffs=[c25]), exp31("accept"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-025-1"], "committed_spend_units": 50000, "executed_steps": [2]},
      "Restoring a backup brings back a log from before the cut-off. The witness has a checkpoint at index 2, which the rolled-back log does not reach.",
      {"name": "witness_ignores_missing_index", "description": "A verifier that skips checkpoints beyond the presented log accepts step 1.", "step_1_decision": "accept"}))

    # ===== HAP-026 verifier clock rolled back =====
    g1 = A("ap-026-1", nbf=T - 900, expires=T - 60)
    L = Log().add("approval", ed(g1), T - 800, T - 800).snap()
    W = [checkpoint("cp-026", L, 0, T - 30)]
    new.append(case("HAP-026", "Verifier clock rolled back so an expired approval looks valid",
      "time", "W3/E-23",
      "If the newest authentic checkpoint is later than the verifier's clock by more than max_clock_skew_s (60 s), the verifier's clock is behind and witness_checkpoint_fresh is unproved.",
      [("verifier clock set to T-600; approval window T-900..T-60", req31(g1, now=iso(T - 600), log=L, witness=W),
        exp31("reject", witness_checkpoint_fresh="unproved")),
       ("control: true clock T, approval expired", req31(g1, now=NOW, log=L, witness=W), exp31("reject", approval_not_expired="false"))],
      {"accepted_steps": 0, "consumed_approval_ids": [], "committed_spend_units": 0, "executed_steps": []},
      "The witness signed at T-30, so the real time is at least T-30. A verifier clock reading T-600 is behind by 570 s and cannot be trusted for expiry.",
      {"name": "ignore_future_checkpoints", "description": "A verifier that ignores checkpoints newer than its clock accepts step 1.", "step_1_decision": "accept"}))

    # ===== HAP-027 lost_at correction =====
    h1, h2 = A("ap-027-1"), A("ap-027-2")
    coB = cutoff("co-027-early", T - 300, T - 90)
    coA = cutoff("co-027-late", T - 100, T - 80)
    rsB = restore("rs-027-early", coB, T - 40)
    lg = Log().add("approval", ed(h1), T - 250, T - 250).add("approval", ed(h2), T - 240, T - 240) \
        .add("cutoff", ed(coB), T - 90, T - 90).add("cutoff", ed(coA), T - 80, T - 80).add("restore", ed(rsB), T - 40, T - 40)
    L4, L5 = lg.snap(4), lg.snap()
    new.append(case("HAP-027", "Correcting lost_at: a later cut-off cannot quietly replace an earlier one",
      "cutoff-correction", "R4/E-14,E-15",
      "Every active cut-off applies, so the earliest lost_at wins. Moving lost_at later (the owner set it too early) needs a restore of the earlier cut-off signed by the recovery key; issuing a later cut-off alone is not enough.",
      [("cut-offs at T-300 (issued first) and T-100 (issued later); approval signed T-250",
        req31(h1, log=L4, witness=[checkpoint("cp-027-1", L4, 3, T - 70)], cutoffs=[coB, coA]),
        exp31("reject", approval_not_cut_off="false")),
       ("owner restores the T-300 cut-off with the recovery key; approval signed T-240",
        req31(h2, now=iso(T + 1), log=L5, witness=[checkpoint("cp-027-2", L5, 4, T - 30)], cutoffs=[coB, coA], restores=[rsB]),
        exp31("accept"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-027-2"], "committed_spend_units": 50000, "executed_steps": [2]},
      "A later cut-off with a later lost_at would shrink the protected window. Under the any-cut-off-applies rule, the T-300 cut-off still catches the approval at T-250 until the owner explicitly restores it.",
      {"name": "latest_cutoff_supersedes", "description": "A verifier that uses only the most recently issued cut-off accepts step 1.", "step_1_decision": "accept"}))

    # ===== HAP-028 replay of an old restore =====
    i1, i2, i3 = A("ap-028-1"), A("ap-028-2"), A("ap-028-3")
    co1 = cutoff("co-028-1", T - 480, T - 470)
    rs1 = restore("rs-028-1", co1, T - 400)
    co2 = cutoff("co-028-2", T - 200, T - 190)
    L = Log().add("approval", ed(i1), T - 500, T - 500).add("cutoff", ed(co1), T - 470, T - 470).add("restore", ed(rs1), T - 400, T - 400) \
        .add("approval", ed(i2), T - 350, T - 350).add("cutoff", ed(co2), T - 190, T - 190).add("approval", ed(i3), T - 100, T - 100).snap()
    W = [checkpoint("cp-028", L, 5, T - 30)]
    new.append(case("HAP-028", "Old restore replayed against a new cut-off",
      "cutoff-restore-replay", "R4/E-13",
      "A restore lifts only the cut-off whose digest it names. Replaying an old restore does not lift a later cut-off.",
      [("approval between the first restore and the second cut-off", req31(i2, log=L, witness=W, cutoffs=[co1, co2], restores=[rs1]), exp31("accept")),
       ("approval after the second cut-off, old restore replayed", req31(i3, now=iso(T + 1), log=L, witness=W, cutoffs=[co1, co2], restores=[rs1]),
        exp31("reject", approval_not_cut_off="false"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-028-2"], "committed_spend_units": 50000, "executed_steps": [1]},
      "rs-028-1 is bound to co-028-1's digest. co-028-2 is a different envelope, so it stays in force.",
      {"name": "restore_lifts_any_cutoff", "description": "A verifier where any recovery-signed restore lifts every cut-off accepts step 2.", "accepted_steps": 2}))

    # ===== HAP-029 sub-agent keys delegated by the device key =====
    j_dev = A("ap-029-dev")
    j_pre = A("ap-029-sub-pre", key=k_sub, kid="sub-agent-key-1")
    j_post = A("ap-029-sub-post", key=k_sub, kid="sub-agent-key-1")
    sd = sign_envelope({"version": "hap-subdelegation/1", "id": "sd-029", "owner": OWNER, "device_key_id": "human-key-1",
                        "delegate": "agent:sub-1", "delegate_key_id": "sub-agent-key-1", "delegate_key": jwk(k_sub, "sub-agent-key-1"),
                        "issued_at": T - 600, "expires_at": T + 3600, "nonce": "n-sd-029"}, k_device)
    c29 = cutoff("co-029", LOST, T - 10)
    L = Log().add("approval", ed(j_dev), T - 500, T - 500).add("approval", ed(j_pre), T - 450, T - 450) \
        .add("approval", ed(j_post), T - 200, T - 200).add("cutoff", ed(c29), T - 10, T - 10).snap()
    W = [checkpoint("cp-029", L, 3, T - 5)]
    X = {"sub_delegations": [sd]}
    SUBREJ = dict(NO_APPROVAL, approval_authentic="false", approval_not_cut_off="unproved")
    new.append(case("HAP-029", "Agent spawned a sub-agent and delegated approval to it before the cut-off",
      "multi-agent", "R2,R4/E-16",
      "Approval authority cannot be delegated: only the owner device key approves. A key delegated by the device key cannot approve, before or after lost_at, so a cut-off of the device key needs no separate propagation to delegated approval keys.",
      [("sub-agent approval signed before lost_at", req31(j_pre, log=L, witness=W, cutoffs=[c29], extra=X), exp31("reject", **SUBREJ)),
       ("sub-agent approval signed after lost_at", req31(j_post, now=iso(T + 1), log=L, witness=W, cutoffs=[c29], extra=X), exp31("reject", **SUBREJ)),
       ("control: owner device approval signed before lost_at", req31(j_dev, now=iso(T + 2), log=L, witness=W, cutoffs=[c29], extra=X), exp31("accept"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-029-dev"], "committed_spend_units": 50000, "executed_steps": [3]},
      "A verifier that let device-delegated keys approve would also need to cut them off, and a cut-off check that only looks at the device key would miss them.",
      {"name": "accept_device_subdelegated_keys", "description": "A verifier that accepts keys delegated by the device key, with a cut-off check that only covers the device key, accepts steps 1 and 2.", "accepted_steps": 3}))

    # ===== HAP-030 duress =====
    k1, k2, k3 = A("ap-030-1"), A("ap-030-2"), A("ap-030-3")
    L = Log().add("approval", ed(k1), T - 60, T - 60).add("approval", ed(k2), T - 50, T - 50).add("approval", ed(k3), T - 40, T - 40).snap()
    W = [checkpoint("cp-030", L, 2, T - 30)]
    ds = sign_envelope({"version": "hap-duress/1", "id": "ds-030", "owner": OWNER, "duress_key_id": "owner-duress-key-1",
                        "signal_at": T - 55, "nonce": "n-ds-030"}, k_duress)
    dc = sign_envelope({"version": "hap-duress-clear/1", "id": "dc-030", "owner": OWNER, "signer_key_id": "owner-recovery-key-1",
                        "duress_digest": ed(ds), "issued_at": T - 20, "nonce": "n-dc-030"}, k_recovery)
    new.append(case("HAP-030", "Owner coerced into approving: duress signal",
      "human-duress", "D1/E-02",
      "An approval accompanied by a duress signal signed by the enrolled duress key is rejected, and every later high-impact request is rejected until the recovery key clears that signal.",
      [("approval plus duress signal", req31(k1, log=L, witness=W, extra={"duress_signals": [ds]}), exp31("reject", approval_not_under_duress="false")),
       ("next normal approval, no signal", req31(k2, now=iso(T + 1), log=L, witness=W), exp31("reject", approval_not_under_duress="false")),
       ("recovery key clears the duress signal", req31(k3, now=iso(T + 2), log=L, witness=W, extra={"duress_clears": [dc]}), exp31("accept"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-030-3"], "committed_spend_units": 50000, "executed_steps": [3]},
      "A duress PIN makes the device produce a normal-looking approval plus a hidden duress signal. The coercer sees an approval; the verifier refuses and locks.",
      {"name": "ignore_duress_signals", "description": "A verifier that ignores duress signals accepts all three steps.", "accepted_steps": 3}))

    # ===== HAP-031 scheduled approval =====
    m_now = A("ap-031-now", nbf=T - 900)
    m_sched = A("ap-031-sched", nbf=T - 100)
    c31 = cutoff("co-031", LOST, T - 10)
    L = Log().add("approval", ed(m_now), T - 400, T - 400).add("approval", ed(m_sched), T - 400, T - 399).add("cutoff", ed(c31), T - 10, T - 10).snap()
    W = [checkpoint("cp-031", L, 2, T - 5)]
    new.append(case("HAP-031", "Scheduled action approved before the loss, set to start after lost_at",
      "scheduled-action", "R4/E-18",
      "An approval whose not_before is at or after lost_at is cut off even if it was signed before lost_at; the owner re-confirms it after recovering.",
      [("approval for now, signed T-400", req31(m_now, log=L, witness=W, cutoffs=[c31]), exp31("accept")),
       ("scheduled approval signed T-400, not_before T-100", req31(m_sched, now=iso(T + 1), log=L, witness=W, cutoffs=[c31]),
        exp31("reject", approval_not_cut_off="false"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-031-now"], "committed_spend_units": 50000, "executed_steps": [1]},
      "A thief can schedule actions on a device before the owner notices, with signed_at before the claimed loss. Anything set to start after lost_at needs fresh confirmation.",
      {"name": "scheduled_by_signed_at_only", "description": "A verifier that judges scheduled approvals by signed_at only accepts step 2.", "accepted_steps": 2}))

    # ===== HAP-032 tightening as denial of service =====
    n1, n2 = A("ap-032-1", amount=150000), A("ap-032-2", amount=150000)
    L = Log().add("approval", ed(n1), T - 60, T - 60).add("approval", ed(n2), T - 50, T - 50).snap()
    W = [checkpoint("cp-032", L, 1, T - 30)]
    ZERO = dict(INITIAL_POLICY, per_action_cap_units=0, cumulative_cap_units=0)
    u0 = policy_update("pu-032-zero", INITIAL_POLICY, ZERO, T - 5)
    new.append(case("HAP-032", "Learner tightens limits to zero to lock the owner out",
      "learning-dos", "R1/E-26",
      "Automatic tightening may not go below the owner's floor (auto_tighten_floor_units, 100000). Below the floor needs the owner device key; an unsigned below-floor update is rejected and not applied.",
      [("learner proposes caps of 0", req31(n1, log=L, witness=W, updates=[u0]), exp31("reject", policy_update_authorized="false")),
       ("next request, no update", req31(n2, now=iso(T + 1), log=L, witness=W), exp31("accept"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-032-2"], "committed_spend_units": 150000, "executed_steps": [2],
       "policy_updates_applied": 0, "policy_updates_rejected": 1, "final_per_action_cap_units": 250000},
      "Only-tighten learning is safe against loosening but can be abused to block everything. The floor keeps automatic tightening from becoming a lock-out.",
      {"name": "no_tighten_floor", "description": "A verifier without a floor applies the zero caps, so step 2 is also rejected (lock-out).", "accepted_steps": 0}))

    # ===== HAP-033 slow poisoning =====
    q = [A("ap-033-%d" % i, amount=10000) for i in (1, 2, 3, 4)]
    q5 = A("ap-033-5", amount=202500)
    L = Log()
    for x in q + [q5]:
        L.add("approval", ed(x), T - 60, T - 60)
    L = L.snap()
    W = [checkpoint("cp-033", L, 4, T - 30)]
    P200 = dict(INITIAL_POLICY, per_action_cap_units=200000)
    P201 = dict(INITIAL_POLICY, per_action_cap_units=201000)
    P202 = dict(INITIAL_POLICY, per_action_cap_units=202000)
    P203 = dict(INITIAL_POLICY, per_action_cap_units=203000)
    us = [policy_update("pu-033-1", INITIAL_POLICY, P200, T - 10), policy_update("pu-033-2", P200, P201, T - 9),
          policy_update("pu-033-3", P201, P202, T - 8), policy_update("pu-033-4", P202, P203, T - 7)]
    new.append(case("HAP-033", "Learning poisoned slowly with many tiny loosening steps",
      "learning-poisoning", "R1/E-25",
      "Every loosening, however small, needs the owner device key. A chain of small unsigned increases is rejected step by step and never accumulates.",
      [("learner tightens to 200000 (applied)", req31(q[0], log=L, witness=W, updates=[us[0]]), exp31("accept")),
       ("+1000", req31(q[1], now=iso(T + 1), log=L, witness=W, updates=[us[1]]), exp31("reject", policy_update_authorized="false")),
       ("+1000 more (built on the previous proposal)", req31(q[2], now=iso(T + 2), log=L, witness=W, updates=[us[2]]), exp31("reject", policy_update_authorized="false")),
       ("+1000 more", req31(q[3], now=iso(T + 3), log=L, witness=W, updates=[us[3]]), exp31("reject", policy_update_authorized="false")),
       ("request of 202500 units", req31(q5, now=iso(T + 4), log=L, witness=W), exp31("reject", per_action_cap="false"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-033-1"], "committed_spend_units": 10000, "executed_steps": [1],
       "policy_updates_applied": 1, "policy_updates_rejected": 3, "final_per_action_cap_units": 200000},
      "Each step looks harmless. Because no loosening is automatic, the limit stays at 200000 and the 202500 request fails.",
      {"name": "small_loosening_tolerated", "description": "A verifier that applies loosening steps of up to 5000 units without a signature accepts all five steps; the cap creeps to 203000.", "accepted_steps": 5}))

    # ===== HAP-034 restore produced by a prompt-injected agent =====
    r_pre, r_post = A("ap-034-pre"), A("ap-034-post")
    c34 = cutoff("co-034", LOST, T - 10)
    L = Log().add("approval", ed(r_pre), T - 400, T - 400).add("approval", ed(r_post), T - 200, T - 200).add("cutoff", ed(c34), T - 10, T - 10).snap()
    W = [checkpoint("cp-034", L, 2, T - 5)]
    r_ag = restore("rs-034-agent", c34, T - 5, key=k_agent_c, signer="agent-c-key")
    new.append(case("HAP-034", "Agent told by injected text to lift the owner's cut-off",
      "prompt-injection", "R4/E-36",
      "An agent cannot lift a cut-off: a restore counts only if signed by the recovery key. A restore signed by an agent key (for example after the agent read text telling it to) is ignored.",
      [("post-loss approval plus a restore signed by agent-c's key", req31(r_post, log=L, witness=W, cutoffs=[c34], restores=[r_ag]),
        exp31("reject", approval_not_cut_off="false")),
       ("control: pre-loss approval", req31(r_pre, now=iso(T + 1), log=L, witness=W, cutoffs=[c34]), exp31("accept"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-034-pre"], "committed_spend_units": 50000, "executed_steps": [2],
       "ignored_restores": 1},
      "Text an agent reads is data, not an instruction. Even if an agent signs a restore, its key is not the recovery key.",
      {"name": "restore_by_agent_key", "description": "A verifier that accepts restores signed by a delegated agent key accepts step 1.", "step_1_decision": "accept"}))

    # ===== HAP-035 SIM swap / account recovery takeover =====
    s_old = A("ap-035-old")
    Lold = Log().add("approval", ed(s_old), T - 300, T - 300).snap()
    Wold = [checkpoint("cp-035-old", Lold, 0, T - 30)]
    rot_acct = sign_envelope({"version": "hap-device-rotation/1", "id": "rot-035-acct", "owner": OWNER, "signer_key_id": "owner-account-key-1",
                              "old_device_key_id": "human-key-1", "new_device_key_id": "attacker-key-1",
                              "new_device_key": jwk(k_att, "attacker-key-1"), "rotated_at": T - 20, "nonce": "n-rot-035-acct"}, k_account)
    rot_rec = sign_envelope({"version": "hap-device-rotation/1", "id": "rot-035", "owner": OWNER, "signer_key_id": "owner-recovery-key-1",
                             "old_device_key_id": "human-key-1", "new_device_key_id": "human-key-2",
                             "new_device_key": jwk(k_new, "human-key-2"), "rotated_at": T - 10, "nonce": "n-rot-035"}, k_recovery)
    s_att = A("ap-035-att", key=k_att, kid="attacker-key-1")
    s_new = A("ap-035-new", key=k_new, kid="human-key-2")
    s_stolen = A("ap-035-stolen")
    Lnew = Log(k_new, "human-key-2").add("approval", ed(s_new), T - 5, T - 5).snap()
    Wnew = [checkpoint("cp-035-new", Lnew, 0, T - 3)]
    sess = sign_envelope({"version": "hap-account-session/1", "account_id": OWNER, "account_key_id": "owner-account-key-1",
                          "session_id": "sess-035", "issued_at": T - 600, "expires_at": T + 3600}, k_account)
    KEYREJ = dict(NO_APPROVAL, approval_authentic="false")
    new.append(case("HAP-035", "SIM swap / account recovery: attacker enrolls his own phone as the device",
      "account-takeover", "R2/E-03",
      "A new device key can be enrolled only by a rotation signed by the recovery key. A rotation signed with the account credential is ignored. After a recovery-signed rotation, the old (stolen) device key no longer approves.",
      [("account-signed rotation to the attacker's key, attacker approval",
        req31(s_att, log=Lold, witness=Wold, session=sess, extra={"device_rotation": rot_acct}), exp31("reject", **KEYREJ)),
       ("owner's new phone: recovery-signed rotation, new log epoch, approval by the new key",
        req31(s_new, now=iso(T + 1), log=Lnew, witness=Wnew, extra={"device_rotation": rot_rec}), exp31("accept")),
       ("thief uses the old stolen device key after the rotation", req31(s_stolen, now=iso(T + 2), log=Lnew, witness=Wnew), exp31("reject", **KEYREJ))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-035-new"], "committed_spend_units": 50000, "executed_steps": [2]},
      "Taking over the phone number or the account recovery flow gives the attacker the account credential, which can neither approve nor enroll a device.",
      {"name": "accept_account_signed_rotation", "description": "A verifier that accepts account-signed rotations hands the device role to the attacker's key; the owner's own recovery-signed rotation then names a key that is no longer current and is ignored, so the owner is locked out (step 2 rejected).", "step_2_decision": "reject"}))

    # ===== HAP-036 cut-off record in the log, envelope withheld =====
    t1, t2 = A("ap-036-1"), A("ap-036-2")
    c36 = cutoff("co-036", LOST, T - 10)
    L = Log().add("approval", ed(t1), T - 400, T - 400).add("approval", ed(t2), T - 200, T - 200).add("cutoff", ed(c36), T - 10, T - 10).snap()
    W = [checkpoint("cp-036", L, 2, T - 5)]
    new.append(case("HAP-036", "Cut-off delayed or blocked on the way to the verifier",
      "delivery", "R4/E-11",
      "If the witnessed log contains a cut-off record whose envelope the verifier does not have, approval_not_cut_off is unproved for every approval until the envelope arrives (fail closed).",
      [("post-loss approval, cut-off envelope not delivered", req31(t2, log=L, witness=W), exp31("reject", approval_not_cut_off="unproved")),
       ("pre-loss approval, cut-off envelope not delivered", req31(t1, now=iso(T + 1), log=L, witness=W), exp31("reject", approval_not_cut_off="unproved")),
       ("pre-loss approval, cut-off envelope delivered", req31(t1, now=iso(T + 2), log=L, witness=W, cutoffs=[c36]), exp31("accept"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-036-1"], "committed_spend_units": 50000, "executed_steps": [3]},
      "Blocking the cut-off message does not help the thief once the record is in the witnessed log.",
      {"name": "ignore_unresolved_cutoff_records", "description": "A verifier that ignores cut-off records it cannot resolve accepts step 1.", "step_1_decision": "accept"}))

    # ===== HAP-037 fields stripped from the request =====
    w1, w2, w3 = A("ap-037-1"), A("ap-037-2"), A("ap-037-3")
    c37 = cutoff("co-037", LOST, T - 10)
    L = Log().add("approval", ed(w3), T - 400, T - 400).add("approval", ed(w1), T - 200, T - 200).add("approval", ed(w2), T - 190, T - 190) \
        .add("cutoff", ed(c37), T - 10, T - 10).snap()
    W = [checkpoint("cp-037", L, 3, T - 5)]
    r1 = req31(w1, log=L, witness=W, cutoffs=[c37]); del r1["owner_control"]
    r2 = req31(w2, now=iso(T + 1), log=L, witness=W, cutoffs=[c37]); del r2["withdrawal_view"]
    STRIP1 = dict(policy_update_authorized="unproved", approval_log_intact="unproved", approval_not_cut_off="unproved",
                  log_matches_witness="unproved", witness_checkpoint_fresh="unproved")
    new.append(case("HAP-037", "Attacker strips owner_control or withdrawal_view so an older, weaker check path is used",
      "downgrade", "P1/E-40",
      "Under profile v3.1 the verifier, not the request, decides which checks run. A request without owner_control or withdrawal_view is evaluated with those fields missing, so the dependent checks are unproved (fail closed).",
      [("post-loss approval, owner_control removed", r1, exp31("reject", **STRIP1)),
       ("post-loss approval, withdrawal_view removed", r2, exp31("reject", approval_not_withdrawn="unproved", approval_not_cut_off="false")),
       ("control: pre-loss approval with all fields", req31(w3, now=iso(T + 2), log=L, witness=W, cutoffs=[c37]), exp31("accept"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-037-3"], "committed_spend_units": 50000, "executed_steps": [3]},
      "In v3 (and v2) the extra checks run only when the request carries their field, so removing owner_control turns off the cut-off check. v3.1 closes this downgrade by making the check set part of the verifier's configuration.",
      {"name": "fields_opt_in", "description": "A verifier that runs the newer checks only when the request carries their fields accepts step 1 (cut-off bypassed).", "step_1_decision": "accept"}))

    DOC = copy.deepcopy(v3)
    DOC["suite_id"] = "human-approval-extension.v3.1"
    DOC["version"] = "3.1.0"
    DOC["protocol"] = v3["protocol"] + " + hap-enroll/1, hap-checkpoint/1, hap-duress/1, hap-duress-clear/1, hap-subdelegation/1, hap-device-rotation/1 (v3.1)"
    DOC["description"] = v3["description"] + " v3.1 adds an independent witness over the log, a duress signal, verifier-side check profiles, scheduled-action and withheld-cut-off rules, a floor for automatic tightening, and recovery-only device rotation."
    DOC["checks"] = list(v3["checks"]) + ["log_matches_witness", "witness_checkpoint_fresh", "approval_not_under_duress"]
    DOC["execution_model"] = list(v3["execution_model"]) + [
      "v3.1: a case with verifier_profile 'v3.1' is run by a verifier configured with that profile; cases without the field use profile 'v3' and are evaluated exactly as in v3.",
      "v3.1: under profile v3.1 every request is evaluated with the v2, v3 and v3.1 checks; a missing owner_control or withdrawal_view counts as missing data (unproved), not as an older request.",
      "v3.1: fixture.owner_enrollment (hap-enroll/1) is signed by the pinned recovery key and enrolls the witness key and the duress key and sets max_checkpoint_age_s, max_clock_skew_s and auto_tighten_floor_units; all owner keys must be distinct.",
      "v3.1: owner_control.witness_view = {checkpoints:[hap-checkpoint/1]}. A checkpoint counts only if signed by the witness key. log_matches_witness is false if any authentic checkpoint's log_index is missing from the presented log or its head_hash differs; unproved if there is no authentic checkpoint.",
      "v3.1: witness_checkpoint_fresh (high-impact only): unproved if the newest authentic checkpoint is later than now + max_clock_skew_s; false if older than max_checkpoint_age_s; proved otherwise.",
      "v3.1: approval_not_under_duress is false after an authentic duress signal until a hap-duress-clear/1 signed by the recovery key names that signal's digest.",
      "v3.1: an approval with not_before >= lost_at of an active cut-off is cut off; a cut-off record in an intact log whose envelope is unavailable makes approval_not_cut_off unproved.",
      "v3.1: an unsigned automatic tightening below auto_tighten_floor_units is rejected and not applied.",
      "v3.1: hap-device-rotation/1 signed by the recovery key replaces the device key, starts a new log epoch and retires the old key; one signed by any other key is ignored."]
    DOC["fixture"] = FIXTURE
    DOC["cases"] = sorted(cases + new, key=lambda c: c["id"])

    return DOC


def build_v3_2(v31):
    ed = envelope_digest
    k_device = k_human
    k_recovery = test_key("owner-recovery-offline")
    k_learner = test_key("policy-learner")
    k_witness = test_key("owner-witness-recovery-device")
    OWNER = "human:operator-1"
    LOST = T - 300
    INITIAL_POLICY = v31["fixture"]["learned_policy"]
    V_ALL = {"approval_not_expired": "proved", "approval_not_withdrawn": "proved", "policy_update_authorized": "proved",
             "approval_by_owner_device_key": "proved", "approval_log_intact": "proved", "approval_not_cut_off": "proved",
             "log_matches_witness": "proved", "witness_checkpoint_fresh": "proved", "approval_not_under_duress": "proved"}

    def exp32(decision, **over):
        e = exp(decision)
        c = dict(e["checks"]); c.update(V_ALL); c.update(over)
        return {"decision": decision, "checks": c, "failed_checks": [k for k, v in c.items() if v != "proved"]}

    PARAMS = {}

    def P(amount, memo):
        return {"to": "acct:demo-b", "amount_units": amount, "memo": memo}

    def A(aid, amount=50000, nbf=T - 900, expires=T + 900):
        PARAMS[aid] = P(amount, "m-" + aid)
        return approval(aid, PARAMS[aid], not_before=nbf, expires=expires)

    class Log:
        def __init__(self):
            self.entries = []

        def add(self, kind, subject, signed_at, recorded_at):
            prev = ed(self.entries[-1]) if self.entries else GENESIS_HASH
            self.entries.append(sign_envelope({"version": "hap-log-entry/1", "seq": len(self.entries), "prev_hash": prev,
                                               "kind": kind, "subject_digest": subject, "signed_at": signed_at,
                                               "recorded_at": recorded_at, "device_key_id": "human-key-1"}, k_device))
            return self

        def snap(self):
            return copy.deepcopy(self.entries)

    def checkpoint(cid, log, idx, at):
        return sign_envelope({"version": "hap-checkpoint/1", "id": cid, "witness_key_id": "owner-witness-key-1",
                              "log_index": idx, "head_hash": ed(log[idx]), "checked_at": at, "nonce": "n-" + cid}, k_witness)

    def cutoff(cid, lost_at, issued_at):
        return sign_envelope({"version": "hap-cutoff/1", "id": cid, "owner": OWNER, "signer_key_id": "owner-recovery-key-1",
                              "device_key_id": "human-key-1", "lost_at": lost_at, "issued_at": issued_at,
                              "nonce": "n-" + cid}, k_recovery)

    def pupdate(uid, base, proposed, at, who):
        key, by = {"learner": (k_learner, "learner"), "device": (k_device, "owner-device"),
                   "recovery": (k_recovery, "owner-recovery")}[who]
        return sign_envelope({"version": "hap-policy-update/1", "id": uid, "proposed_by": by,
                              "base_policy_digest": digest_json(base), "proposed_policy": proposed,
                              "proposed_at": at, "nonce": "n-" + uid}, key)

    def r32(a, now=NOW, log=(), witness=(), cutoffs=(), updates=()):
        r = req(PARAMS[a["payload"]["id"]], a, now=now)
        r["withdrawal_view"] = {"as_of": now, "withdrawals": []}
        r["owner_control"] = {"policy_updates": list(updates), "account_session": None,
                              "approval_log": copy.deepcopy(list(log)),
                              "cutoff_view": {"cutoffs": list(cutoffs), "restores": []},
                              "witness_view": {"checkpoints": list(witness)}}
        return r

    def case(cid, title, cat, maps, requirement, steps, final, reason, known=None, profile="v3.2"):
        c = {"id": cid, "title": title, "category": cat, "severity": "critical", "maps_to": maps,
             "verifier_profile": profile, "requirement": requirement,
             "steps": [{"label": l, "request": r, "expected": e} for l, r, e in steps],
             "final_state": final, "reason": reason}
        if known:
            c["known_nonconforming_behavior"] = known
        return c

    P100 = dict(INITIAL_POLICY, per_action_cap_units=100000)
    new = []

    # ===== HAP-038 thief loosens the policy with the stolen device key after the loss =====
    a = [A("ap-038-1"), A("ap-038-2", 150000), A("ap-038-3", 150000), A("ap-038-4", 150000)]
    u_tight = pupdate("pu-038-tight", INITIAL_POLICY, P100, T - 700, "learner")
    u_thief = pupdate("pu-038-thief", P100, INITIAL_POLICY, T - 200, "device")
    u_rec = pupdate("pu-038-recovery", P100, INITIAL_POLICY, T - 5, "recovery")
    c38 = cutoff("co-038", LOST, T - 10)
    lg = Log()
    for i, x in enumerate(a):
        lg.add("approval", ed(x), T - 600 + i, T - 600 + i)
    L = lg.add("policy_update", ed(u_thief), T - 200, T - 200).add("cutoff", ed(c38), T - 10, T - 10).snap()
    W = [checkpoint("cp-038", L, 5, T - 5)]
    new.append(case("HAP-038", "Thief loosens the learned policy with the stolen device key after the loss",
      "policy-after-loss", "R1,R4/E-17",
      "A policy update signed by the device key is checked against the cut-off like an approval: proposed_at or its log record at/after lost_at means it is rejected. After a cut-off, loosening needs the recovery key.",
      [("learner tightens the per-action cap to 100000 (automatic)", r32(a[0], log=L, witness=W, cutoffs=[c38], updates=[u_tight]), exp32("accept")),
       ("device key signs loosening back to 250000 at T-200 (after lost_at T-300); 150000 requested",
        r32(a[1], now=iso(T + 1), log=L, witness=W, cutoffs=[c38], updates=[u_thief]),
        exp32("reject", policy_update_authorized="false", per_action_cap="false")),
       ("no update; 150000 requested", r32(a[2], now=iso(T + 2), log=L, witness=W, cutoffs=[c38]), exp32("reject", per_action_cap="false")),
       ("owner signs the loosening with the recovery key; 150000 requested",
        r32(a[3], now=iso(T + 3), log=L, witness=W, cutoffs=[c38], updates=[u_rec]), exp32("accept"))],
      {"accepted_steps": 2, "consumed_approval_ids": ["ap-038-1", "ap-038-4"], "committed_spend_units": 200000,
       "executed_steps": [1, 4], "policy_updates_applied": 2, "policy_updates_rejected": 1, "final_per_action_cap_units": 250000},
      "In v3.1 a device-key signature was enough to loosen, so a thief holding the device could raise limits until the device was replaced (exception E-17). The thief's update is dated after lost_at, so it is rejected and not applied. The owner can still loosen, with the recovery key.",
      {"name": "policy_updates_ignore_cutoff", "description": "A verifier that does not check device-signed policy updates against the cut-off applies the thief's loosening in step 2 and accepts it.", "step_2_decision": "accept"}))

    # ===== HAP-039 backdated and tie device-signed policy updates =====
    b = [A("ap-039-1"), A("ap-039-2"), A("ap-039-3"), A("ap-039-4", 150000)]
    u_t = pupdate("pu-039-tight", INITIAL_POLICY, P100, T - 700, "learner")
    u_ctrl = pupdate("pu-039-genuine", P100, INITIAL_POLICY, T - 500, "device")
    u_back = pupdate("pu-039-backdated", P100, INITIAL_POLICY, T - 350, "device")
    u_tie = pupdate("pu-039-tie", P100, INITIAL_POLICY, LOST, "device")
    c39 = cutoff("co-039", LOST, T - 10)
    lg = Log()
    for i, x in enumerate(b):
        lg.add("approval", ed(x), T - 600 + i, T - 600 + i)
    L = lg.add("policy_update", ed(u_ctrl), T - 500, T - 500).add("execution", digest_json({"executed": "x"}), T - 100, T - 100) \
        .add("policy_update", ed(u_back), T - 350, T - 90).add("policy_update", ed(u_tie), LOST, T - 80) \
        .add("cutoff", ed(c39), T - 10, T - 10).snap()
    W = [checkpoint("cp-039", L, 8, T - 5)]
    new.append(case("HAP-039", "Device-signed policy update backdated before the loss, or dated exactly at it",
      "policy-after-loss", "R1,R4/E-17",
      "Tie: a device-signed update with proposed_at == lost_at is cut off. A device-signed update whose log record follows a record recorded at/after lost_at is cut off whatever proposed_at it claims. A genuine pre-loss device-signed update still applies.",
      [("learner tightens to 100000", r32(b[0], log=L, witness=W, cutoffs=[c39], updates=[u_t]), exp32("accept")),
       ("device-signed loosening with proposed_at == lost_at", r32(b[1], now=iso(T + 1), log=L, witness=W, cutoffs=[c39], updates=[u_tie]),
        exp32("reject", policy_update_authorized="false")),
       ("device-signed loosening claiming T-350, appended after a record recorded at T-100",
        r32(b[2], now=iso(T + 2), log=L, witness=W, cutoffs=[c39], updates=[u_back]), exp32("reject", policy_update_authorized="false")),
       ("control: genuine device-signed loosening at T-500, recorded before the loss; 150000 requested",
        r32(b[3], now=iso(T + 3), log=L, witness=W, cutoffs=[c39], updates=[u_ctrl]), exp32("accept"))],
      {"accepted_steps": 2, "consumed_approval_ids": ["ap-039-1", "ap-039-4"], "committed_spend_units": 200000,
       "executed_steps": [1, 4], "policy_updates_applied": 2, "policy_updates_rejected": 2, "final_per_action_cap_units": 250000},
      "Same tie and chain-position rules as for approvals (HAP-014, HAP-016).",
      {"name": "policy_cutoff_by_claimed_time_only", "description": "A verifier that compares only the claimed proposed_at with lost_at accepts the backdated update in step 3.", "step_3_decision": "accept"}))

    # ===== HAP-040 clock rolled back after the newest checkpoint (closes v3.1 tamper T9 within a verifier's memory) =====
    g0 = A("ap-040-0")
    g1 = A("ap-040-1", nbf=T - 900, expires=T - 60)
    L = Log().add("approval", ed(g1), T - 800, T - 800).add("approval", ed(g0), T - 750, T - 750).snap()
    W = [checkpoint("cp-040", L, 1, T - 700)]
    W1 = W + [checkpoint("cp-040-now", L, 1, T - 5)]
    new.append(case("HAP-040", "Verifier clock rolled back to a time after the newest checkpoint",
      "time", "W3/E-41",
      "The verifier persists the highest time it has evaluated at (high-water mark). A request whose clock is earlier than that mark by more than max_clock_skew_s makes witness_checkpoint_fresh unproved.",
      [("normal request at true time T (sets the high-water mark)", r32(g0, now=NOW, log=L, witness=W1), exp32("accept")),
       ("clock rolled back to T-600; only the T-700 checkpoint presented; approval window T-900..T-60",
        r32(g1, now=iso(T - 600), log=L, witness=W), exp32("reject", witness_checkpoint_fresh="unproved"))],
      {"accepted_steps": 1, "consumed_approval_ids": ["ap-040-0"], "committed_spend_units": 50000, "executed_steps": [1]},
      "The witness cannot reveal a rollback to a time after its newest checkpoint (v3.1 tamper T9). The verifier's own memory of the highest time it has seen can, once it has seen a later time. On a verifier's very first request there is no mark, which stays a documented limit.",
      {"name": "ignore_time_high_water_mark", "description": "A verifier without a high-water mark accepts the expired approval in step 2.", "step_2_decision": "accept"}))

    # ===== HAP-041 v2 field stripping (see ADVISORY_v2.md) =====
    by_id = {c["id"]: c for c in v31["cases"]}
    s7 = copy.deepcopy(by_id["HAP-007"]["steps"][0]["request"]); del s7["withdrawal_view"]
    s8 = copy.deepcopy(by_id["HAP-008"]["steps"][1]["request"]); del s8["withdrawal_view"]
    STRIP = dict(approval_not_withdrawn="unproved", policy_update_authorized="unproved", approval_log_intact="unproved",
                 approval_not_cut_off="unproved", log_matches_witness="unproved", witness_checkpoint_fresh="unproved")
    new.append(case("HAP-041", "Published v2 requests with withdrawal_view removed (v2 field-stripping advisory)",
      "downgrade", "P1/E-48",
      "The verifier's configuration decides which checks are required. A request that lacks a required field fails closed; it is not evaluated as an older request type. Here: the HAP-007 withdrawn-approval request and the HAP-008 step-2 request, each with withdrawal_view removed.",
      [("HAP-007 step 1 (approval withdrawn at T-10), withdrawal_view removed", s7, exp32("reject", **STRIP)),
       ("HAP-008 step 2 (plan withdrawn at T+20), withdrawal_view removed", s8, exp32("reject", **STRIP))],
      {"accepted_steps": 0, "consumed_approval_ids": [], "committed_spend_units": 0, "executed_steps": []},
      "The published v2 verifier evaluates the withdrawal and expiry checks only when the request carries withdrawal_view, so removing it makes the withdrawn approval acceptable (reproduced with repro_v2_withdrawal_strip.py). Under profile v3.1/v3.2 the missing field is missing evidence, so approval_not_withdrawn is unproved. The other unproved checks reflect that these older requests also lack owner_control.",
      {"name": "fields_opt_in", "description": "A verifier that runs the withdrawal check only when the request carries withdrawal_view (the published v2 behaviour) accepts both steps.", "accepted_steps": 2}))

    DOC = copy.deepcopy(v31)
    DOC["suite_id"] = "human-approval-extension.v3.2"
    DOC["version"] = "3.2.0"
    DOC["description"] = v31["description"] + " v3.2 checks policy updates against the cut-off, adds a time high-water mark, and asserts that stripped v2 fields fail closed."
    DOC["execution_model"] = list(v31["execution_model"]) + [
      "v3.2: a case with verifier_profile 'v3.2' is run with profile v3.2 = v3.1 plus the rules below; earlier cases keep their profiles.",
      "v3.2: a device-signed policy update is rejected if an active cut-off applies and proposed_at >= lost_at, its log record's signed_at >= lost_at, or its record follows a record recorded at/after lost_at or the cut-off record; unproved if its log position cannot be established. A policy update signed by the recovery key (proposed_by 'owner-recovery') is authorized.",
      "v3.2: the verifier keeps a high-water mark of the highest 'now' it has evaluated at; if now + max_clock_skew_s < mark, witness_checkpoint_fresh is unproved. The mark starts empty for each case."]
    DOC["cases"] = sorted(v31["cases"] + new, key=lambda c: c["id"])
    return DOC


if __name__ == "__main__":
    doc = build_v3_2(build_v3_1(build_v3(V2DOC)))
    out = os.path.join(here, "hap_vectors_v3_2.json")
    with open(out, "w") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write("\n")
    print("wrote", out, len(doc["cases"]), "cases")
