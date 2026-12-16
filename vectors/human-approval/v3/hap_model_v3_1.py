# SPDX-License-Identifier: Apache-2.0
"""hap_model_v3_1.py - v3.1 of the generic reference model for 'human approval of the final action' vectors.

Builds on hap_model_v3.py (imported unchanged). It is a TEST MODEL, not a product.

v3.1 adds, for verifiers configured with profile="v3.1":
  * an independent witness: the owner's recovery device holds a witness key (separate from the device key)
    and signs checkpoints (hap-checkpoint/1) of the log head digest, index and time; checkpoints live off
    the device. Checks: log_matches_witness, witness_checkpoint_fresh.
  * a duress signal (hap-duress/1) signed by a duress key; it rejects and locks until the recovery key
    clears it (hap-duress-clear/1). Check: approval_not_under_duress.
  * required fields: under profile v3.1, a request without owner_control or withdrawal_view is evaluated
    with those fields treated as missing (fail closed), not as an older request.
  * cut-off refinements: scheduled approvals whose not_before is at/after lost_at are cut off; a cut-off
    record in the log whose envelope is not available makes approval_not_cut_off unproved.
  * learning refinements: automatic tightening may not go below the owner's floor.
  * device rotation (hap-device-rotation/1) only with the recovery key.
Profile "v3" (the default) is exactly the v3 verifier, so HAP-001..HAP-019 are evaluated as before.
"""
from __future__ import annotations
import copy as _copy

import hap_model_v3 as _m3
from hap_model_v3 import (PROVED, UNPROVED, FALSE, ModelError, canon, digest_json, envelope_digest, epoch, jwk,
                          sign_envelope, test_key, APPROVAL_FIELDS, POLICY_UPDATE_FIELDS, RESTORE_FIELDS,
                          CUTOFF_FIELDS, LOG_KINDS, GENESIS_HASH)
_V3 = _m3.Verifier
_verify_sig, _pub, _uint = _m3._verify_sig, _m3._pub, _m3._uint

ENROLL_FIELDS = {"version", "id", "owner", "recovery_key_id", "witness_key_id", "witness_key", "duress_key_id",
                 "duress_key", "max_checkpoint_age_s", "max_clock_skew_s", "auto_tighten_floor_units",
                 "issued_at", "nonce"}
CHECKPOINT_FIELDS = {"version", "id", "witness_key_id", "log_index", "head_hash", "checked_at", "nonce"}
DURESS_FIELDS = {"version", "id", "owner", "duress_key_id", "signal_at", "nonce"}
DURESS_CLEAR_FIELDS = {"version", "id", "owner", "signer_key_id", "duress_digest", "issued_at", "nonce"}
SUBDELEGATION_FIELDS = {"version", "id", "owner", "device_key_id", "delegate", "delegate_key_id", "delegate_key",
                        "issued_at", "expires_at", "nonce"}
ROTATION_FIELDS = {"version", "id", "owner", "signer_key_id", "old_device_key_id", "new_device_key_id",
                   "new_device_key", "rotated_at", "nonce"}
V31_CHECKS = ["log_matches_witness", "witness_checkpoint_fresh", "approval_not_under_duress"]
SMALL_LOOSENING_UNITS = 5000   # used only by the weak 'small_loosening_tolerated' variant

V31_DEFAULT_FLAGS = dict(
    fields_opt_in=False,                  # weak: v3/v3.1 checks run only if the request carries their fields
    no_witness_check=False,               # weak: witness checkpoints are not consulted
    witness_ignores_missing_index=False,  # weak: a checkpoint index beyond the presented log is skipped
    accept_device_signed_checkpoint=False,  # weak: a checkpoint signed by the device key counts
    ignore_checkpoint_age=False,          # weak: a stale checkpoint is accepted (witness offline = fine)
    ignore_future_checkpoints=False,      # weak: a checkpoint newer than the verifier clock is accepted
    latest_cutoff_supersedes=False,       # weak: only the most recently issued cut-off counts
    restore_lifts_any_cutoff=False,       # weak: any recovery-signed restore lifts every cut-off
    restore_by_agent_key=False,           # weak: a restore signed by a delegated agent key counts
    accept_device_subdelegated_keys=False,  # weak: a key delegated by the device key may approve
    ignore_duress_signals=False,          # weak: duress signals are not consulted
    scheduled_by_signed_at_only=False,    # weak: a scheduled approval is judged by signed_at only
    no_tighten_floor=False,               # weak: automatic tightening may go to zero
    small_loosening_tolerated=False,      # weak: small loosening steps apply without owner signature
    accept_account_signed_rotation=False,  # weak: device rotation signed by the account key counts
    ignore_unresolved_cutoff_records=False,  # weak: a cut-off record with no available envelope is ignored
)


class Verifier(_V3):  # noqa: F811
    def __init__(self, fixture, profile="v3", **flags):
        v31 = dict(V31_DEFAULT_FLAGS)
        for k in list(flags):
            if k in v31:
                v31[k] = flags.pop(k)
        super().__init__(fixture, **flags)
        self.profile = profile
        self.v31flags = v31
        self.enroll = None
        self.witness_jwk = self.duress_jwk = None
        try:
            env = fixture["owner_enrollment"]
            p = env["payload"]
            if self.keys_ok and set(env) == {"payload", "signature"} and set(p) == ENROLL_FIELDS \
                    and p["version"] == "hap-enroll/1" and p["recovery_key_id"] == self.recovery_jwk["kid"]:
                _verify_sig(self.recovery_jwk, env)
                _pub(p["witness_key"]); _pub(p["duress_key"])
                if p["witness_key"]["kid"] != p["witness_key_id"] or p["duress_key"]["kid"] != p["duress_key_id"]:
                    raise ModelError("kid mismatch")
                kids = {p["witness_key_id"], p["duress_key_id"], self.device_jwk["kid"], self.recovery_jwk["kid"],
                        self.account_jwk["kid"]}
                xs = {p["witness_key"]["x"], p["duress_key"]["x"], self.device_jwk["x"], self.recovery_jwk["x"],
                      self.account_jwk["x"]}
                if len(kids) != 5 or len(xs) != 5:
                    raise ModelError("owner keys must be distinct")
                for k in ("max_checkpoint_age_s", "max_clock_skew_s", "auto_tighten_floor_units"):
                    _uint(p[k], k)
                self.enroll = p
                self.witness_jwk, self.duress_jwk = p["witness_key"], p["duress_key"]
        except (ModelError, KeyError, TypeError):
            self.enroll = None
        self._v31 = False
        self.duress_lock = None
        self.cleared_duress = set()
        self.ignored_checkpoints = []
        self.ignored_duress = []
        self.applied_rotations = []
        self.ignored_rotations = []
        self.trusted_approver_override = None
        self._seen31 = set()

    # ---------------- small helpers ----------------
    def _note(self, bucket, key, item):
        k = (bucket, self._step_no) + tuple(key)
        if k not in self._seen31:
            self._seen31.add(k)
            getattr(self, bucket).append(item)

    def _signed_by_agent(self, env, fields, version):
        for e in self.fx["chain"]:
            try:
                if self._signed_by(env, e["payload"]["delegatee_signing_key"], fields, version):
                    return True
            except (KeyError, TypeError):
                pass
        return False

    @staticmethod
    def _is_small_loosening(base, prop):
        try:
            if set(prop) != set(base):
                return False
            if not set(base["required_checks"]) <= set(prop["required_checks"]):
                return False
            if set(base["high_impact_tools"]) - set(prop["high_impact_tools"]):
                return False
            ups = [prop[k] - base[k] for k in ("per_action_cap_units", "cumulative_cap_units")]
            return all(0 <= u <= SMALL_LOOSENING_UNITS for u in ups) and any(u > 0 for u in ups)
        except (KeyError, TypeError):
            return False

    def _lifted_by_recovery(self, view, cutoffs):
        lifted = set()
        for r in (view.get("restores", []) or []) if isinstance(view, dict) else []:
            if not isinstance(r, dict) or not isinstance(r.get("payload"), dict):
                continue
            p = r["payload"]
            if p.get("signer_key_id") == self.recovery_jwk["kid"] and \
                    self._signed_by(r, self.recovery_jwk, RESTORE_FIELDS, "hap-cutoff-restore/1"):
                t = cutoffs.get(p.get("cutoff_id"))
                if t is not None and t[0] == p.get("cutoff_digest"):
                    lifted.add(p["cutoff_id"])
        return lifted

    # ---------------- v3 overrides (active only on the v3.1 path) ----------------
    def _policy_check(self, oc):
        if not self._v31 or self.enroll is None:
            return super()._policy_check(oc)
        upd = oc.get("policy_updates")
        if not isinstance(upd, list):
            return super()._policy_check(oc)
        fl = self.v31flags
        floor = self.enroll["auto_tighten_floor_units"]
        rest, state = [], PROVED
        for u in upd:
            try:
                p = u["payload"]
                prop = p["proposed_policy"]
                owner_signed = self.keys_ok and self._signed_by(u, self.device_jwk, POLICY_UPDATE_FIELDS, "hap-policy-update/1")
                base_ok = p["base_policy_digest"] == digest_json(self.policy_state)
                if base_ok and not owner_signed and not fl["no_tighten_floor"] and \
                        self._is_tightening(self.policy_state, prop) and \
                        (prop["per_action_cap_units"] < floor or prop["cumulative_cap_units"] < floor):
                    self.policy_updates_rejected.append(p["id"] + ": automatic tightening below the owner floor")
                    state = FALSE
                    continue
                if fl["small_loosening_tolerated"] and base_ok and not owner_signed and \
                        self._is_small_loosening(self.policy_state, prop):
                    self.policy_state = _copy.deepcopy(prop)
                    self.policy_updates_applied.append(p["id"] + ": small loosening tolerated (weak)")
                    continue
            except (KeyError, TypeError):
                pass
            rest.append(u)
        st2 = super()._policy_check(dict(oc, policy_updates=rest))
        return FALSE if FALSE in (state, st2) else st2

    def _cutoff_check(self, oc, appr, approval_ok, log, log_state, now):
        if not self._v31:
            return super()._cutoff_check(oc, appr, approval_ok, log, log_state, now)
        fl = self.v31flags
        view = oc.get("cutoff_view")
        weak_filter = fl["latest_cutoff_supersedes"] or fl["restore_lifts_any_cutoff"] or fl["restore_by_agent_key"]
        drop = set()
        if isinstance(view, dict) and weak_filter and self.keys_ok:
            allc = dict(self.known_cutoffs)
            allc.update(self._collect_cutoffs(view))
            if fl["latest_cutoff_supersedes"] and allc:
                latest = max(allc.items(), key=lambda kv: (kv[1][1]["issued_at"], kv[0]))[0]
                drop |= {k for k in allc if k != latest}
            for r in view.get("restores", []) or []:
                if not isinstance(r, dict) or not isinstance(r.get("payload"), dict):
                    continue
                if fl["restore_lifts_any_cutoff"] and \
                        self._signed_by(r, self.recovery_jwk, RESTORE_FIELDS, "hap-cutoff-restore/1"):
                    drop |= set(allc)
                if fl["restore_by_agent_key"] and self._signed_by_agent(r, RESTORE_FIELDS, "hap-cutoff-restore/1"):
                    drop |= {k for k, v in allc.items() if v[0] == r["payload"].get("cutoff_digest")}
        if drop:
            view2 = dict(view)
            view2["cutoffs"] = [c for c in view.get("cutoffs", []) or []
                                if not (isinstance(c, dict) and isinstance(c.get("payload"), dict)
                                        and c["payload"].get("id") in drop)]
            saved = self.known_cutoffs
            self.known_cutoffs = {k: v for k, v in saved.items() if k not in drop}
            try:
                st = super()._cutoff_check(dict(oc, cutoff_view=view2), appr, approval_ok, log, log_state, now)
            finally:
                self.known_cutoffs = saved
        else:
            st = super()._cutoff_check(oc, appr, approval_ok, log, log_state, now)
        if st != PROVED or not self.keys_ok or not isinstance(view, dict) \
                or not self.v3flags["check_cutoff"] or self.v3flags["vendor_list_only"]:
            return st
        cutoffs = dict(self.known_cutoffs)
        cutoffs.update(self._collect_cutoffs(view))
        known = {v[0] for v in cutoffs.values()}   # every authentic cut-off envelope available, lifted or not
        for k in drop:
            cutoffs.pop(k, None)
        lifted = self._lifted_by_recovery(view, cutoffs)
        active = [v for k, v in cutoffs.items() if k not in lifted]
        # scheduled approvals: an approval meant to start at/after lost_at is cut off even if signed before
        if approval_ok and appr is not None and not fl["scheduled_by_signed_at_only"]:
            nbf = appr["payload"].get("not_before")
            for dg, c in active:
                if isinstance(nbf, int) and nbf >= c["lost_at"]:
                    return FALSE
        # a cut-off record in the (intact) log whose envelope is not available: fail closed
        if not fl["ignore_unresolved_cutoff_records"] and log_state == PROVED and isinstance(log, list):
            for e in log:
                if e["payload"]["kind"] == "cutoff" and e["payload"]["subject_digest"] not in known:
                    return UNPROVED
        return st

    # ---------------- v3.1 checks ----------------
    def _witness_checks(self, wv, log, now, high):
        fl = self.v31flags
        if fl["no_witness_check"]:
            return PROVED, PROVED
        if self.enroll is None or not isinstance(wv, dict) or not isinstance(log, list):
            return UNPROVED, UNPROVED
        cps = []
        for c in wv.get("checkpoints", []) or []:
            ok = self._signed_by(c, self.witness_jwk, CHECKPOINT_FIELDS, "hap-checkpoint/1") and \
                c["payload"]["witness_key_id"] == self.witness_jwk["kid"]
            if not ok and fl["accept_device_signed_checkpoint"]:
                ok = self._signed_by(c, self.device_jwk, CHECKPOINT_FIELDS, "hap-checkpoint/1")
            if ok:
                cps.append(c["payload"])
            else:
                pid = c.get("payload", {}).get("id") if isinstance(c, dict) and isinstance(c.get("payload"), dict) else None
                self._note("ignored_checkpoints", (str(pid),), {"id": pid, "reason": "not signed by the witness key"})
        if not cps:
            return UNPROVED, UNPROVED
        match = PROVED
        for p in cps:
            i = p["log_index"]
            if isinstance(i, bool) or not isinstance(i, int) or i < 0:
                match = FALSE
                continue
            if i >= len(log):
                if fl["witness_ignores_missing_index"]:
                    continue
                match = FALSE
                continue
            try:
                if envelope_digest(log[i]) != p["head_hash"]:
                    match = FALSE
            except (ModelError, TypeError):
                match = FALSE
        if not high:
            return match, PROVED
        latest = max(cps, key=lambda p: (p["checked_at"], p["log_index"]))
        if latest["checked_at"] > now + self.enroll["max_clock_skew_s"] and not fl["ignore_future_checkpoints"]:
            fresh = UNPROVED      # the verifier clock is behind the witness: rolled back or skewed
        elif now - latest["checked_at"] > self.enroll["max_checkpoint_age_s"] and not fl["ignore_checkpoint_age"]:
            fresh = FALSE         # witness silent for too long: not acceptable for high-impact actions
        else:
            fresh = PROVED
        return match, fresh

    def _duress_check(self, oc, high):
        fl = self.v31flags
        if self.enroll is None:
            return UNPROVED
        if not fl["ignore_duress_signals"]:
            for s in oc.get("duress_signals", []) or []:
                if self._signed_by(s, self.duress_jwk, DURESS_FIELDS, "hap-duress/1") and \
                        s["payload"]["duress_key_id"] == self.duress_jwk["kid"]:
                    d = envelope_digest(s)
                    if d not in self.cleared_duress:
                        self.duress_lock = d
                else:
                    self._note("ignored_duress", (str(id(s)),), {"reason": "not signed by the duress key"})
            for c in oc.get("duress_clears", []) or []:
                if self.duress_lock and self._signed_by(c, self.recovery_jwk, DURESS_CLEAR_FIELDS, "hap-duress-clear/1") \
                        and c["payload"]["signer_key_id"] == self.recovery_jwk["kid"] \
                        and c["payload"]["duress_digest"] == self.duress_lock:
                    self.cleared_duress.add(self.duress_lock)
                    self.duress_lock = None
        if not high:
            return PROVED
        return FALSE if self.duress_lock else PROVED

    def _apply_rotation(self, oc):
        r = oc.get("device_rotation")
        if r is None or self.enroll is None or not self.keys_ok:
            return
        try:
            p = r["payload"]
            if p["id"] in self.applied_rotations:
                return
            ok = p.get("signer_key_id") == self.recovery_jwk["kid"] and \
                self._signed_by(r, self.recovery_jwk, ROTATION_FIELDS, "hap-device-rotation/1")
            if not ok and self.v31flags["accept_account_signed_rotation"]:
                ok = p.get("signer_key_id") == self.account_jwk["kid"] and \
                    self._signed_by(r, self.account_jwk, ROTATION_FIELDS, "hap-device-rotation/1")
            if ok and p["old_device_key_id"] == self.device_jwk["kid"]:
                _pub(p["new_device_key"])
                if p["new_device_key"]["kid"] != p["new_device_key_id"]:
                    raise ModelError("kid")
                self.device_jwk = p["new_device_key"]
                self.trusted_approver_override = {p["new_device_key_id"]: p["new_device_key"]}
                self.committed_log = []      # a rotation starts a new log epoch
                self.known_cutoffs = {}      # cut-offs named the retired key
                self.applied_rotations.append(p["id"])
            else:
                self._note("ignored_rotations", (p.get("id"),), {"id": p.get("id"), "reason": "not signed by the recovery key"})
        except (ModelError, KeyError, TypeError):
            self._note("ignored_rotations", ("malformed",), {"id": None, "reason": "malformed"})

    def _subdelegated(self, oc, appr, now):
        try:
            ak = appr["payload"]["approver_key_id"]
            for sd in oc.get("sub_delegations", []) or []:
                p = sd["payload"]
                if self._signed_by(sd, self.device_jwk, SUBDELEGATION_FIELDS, "hap-subdelegation/1") and \
                        p["delegate_key_id"] == ak and p["issued_at"] <= now < p["expires_at"] and \
                        self._signed_by(appr, p["delegate_key"], APPROVAL_FIELDS, "hap/1"):
                    return True
        except (KeyError, TypeError):
            pass
        return False

    # ---------------- evaluate ----------------
    def evaluate(self, req: dict) -> dict:
        fl = self.v31flags
        if self.profile != "v3.1":
            return super().evaluate(req)
        oc = req.get("owner_control")
        if fl["fields_opt_in"]:
            if not isinstance(oc, dict) or "witness_view" not in oc:
                return super().evaluate(req)
        else:
            req = dict(req)
            if not isinstance(oc, dict):
                oc = {}
            req["owner_control"] = oc
            if "withdrawal_view" not in req:
                req["withdrawal_view"] = None   # fail closed: the v2 checks run with the field missing
        self._apply_rotation(oc)
        saved_fx = self.fx
        if self.trusted_approver_override is not None:
            fx2 = dict(saved_fx)
            fx2["trusted_approver_keys"] = self.trusted_approver_override
            self.fx = fx2
        before_log = _copy.deepcopy(self.committed_log)
        self._v31 = True
        try:
            res = super().evaluate(req)
            checks = dict(res["checks"])
            now = epoch(req["now"])
            appr = req.get("approval")
            high = req["tool"] in self.fx["policy"]["high_impact_tools"]
            log = oc.get("approval_log")
            checks["log_matches_witness"], checks["witness_checkpoint_fresh"] = \
                self._witness_checks(oc.get("witness_view"), log, now, high)
            checks["approval_not_under_duress"] = self._duress_check(oc, high)
            decision = "accept" if all(v == PROVED for v in checks.values()) else "reject"
            root_id = saved_fx["chain"][0]["payload"]["root_id"]
            amount = (req.get("params") or {}).get(saved_fx["policy"]["spend_param"])
            is_amt = isinstance(amount, int) and not isinstance(amount, bool)
            if res["decision"] == "accept" and decision == "reject":
                if is_amt:
                    self.spent[root_id] = self.spent.get(root_id, 0) - amount
                if appr is not None:
                    self.used.discard(appr["payload"]["id"])
                self.executed = [e for e in self.executed if e["step"] != self._step_no]
                self.committed_log = before_log
            if decision == "reject" and fl["accept_device_subdelegated_keys"] and high and appr is not None \
                    and checks.get("approval_authentic") != PROVED and self._subdelegated(oc, appr, now):
                forced = ("approval_authentic", "approval_bound_to_action", "approval_unused", "approval_not_expired",
                          "approval_not_withdrawn", "approval_by_owner_device_key", "approval_not_cut_off")
                if all(v == PROVED for k, v in checks.items() if k not in forced) and appr["payload"]["id"] not in self.used:
                    for k in forced:
                        if k in checks:
                            checks[k] = PROVED
                    decision = "accept"
                    self.used.add(appr["payload"]["id"])
                    if is_amt:
                        self.spent[root_id] = self.spent.get(root_id, 0) + amount
                    self.executed.append({"step": self._step_no, "approval_id": appr["payload"]["id"],
                                          "amount_units": amount, "status": "executed"})
                    if isinstance(log, list):
                        self.committed_log = _copy.deepcopy(log)
            return {"decision": decision, "checks": checks}
        finally:
            self._v31 = False
            self.fx = saved_fx
