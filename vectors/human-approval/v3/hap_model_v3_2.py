# SPDX-License-Identifier: Apache-2.0
"""hap_model_v3_2.py - v3.2 of the generic reference model for 'human approval of the final action' vectors.

Builds on hap_model_v3_1.py (imported unchanged). It is a TEST MODEL, not a product.

Profile "v3.2" = profile "v3.1" plus:
  * policy updates are checked against the cut-off like approvals. A policy update signed by the device key
    is rejected when an active cut-off applies and its proposed_at or its log record's signed_at is at or
    after lost_at (tie to the cut-off), or its log record follows a record recorded at/after lost_at or the
    cut-off record; if its log position cannot be established while a cut-off is active, it is unproved.
    A policy update signed by the recovery key is authorized (tightening or loosening) and is the way to
    loosen after a cut-off.
  * time high-water mark: the verifier persists the highest clock value it has evaluated at; a request whose
    'now' is earlier than that mark by more than max_clock_skew_s makes witness_checkpoint_fresh unproved.
Profiles "v3" and "v3.1" are unchanged.
"""
from __future__ import annotations
import copy as _copy

import hap_model_v3_1 as _m31
from hap_model_v3_1 import (PROVED, UNPROVED, FALSE, ModelError, canon, digest_json, envelope_digest, epoch, jwk,
                            sign_envelope, test_key, APPROVAL_FIELDS, POLICY_UPDATE_FIELDS, GENESIS_HASH)
_V31 = _m31.Verifier

V32_DEFAULT_FLAGS = dict(
    policy_updates_ignore_cutoff=False,      # weak: device-signed policy updates are not checked against the cut-off
    policy_cutoff_by_claimed_time_only=False,  # weak: only the update's claimed proposed_at is compared with lost_at
    ignore_time_high_water_mark=False,       # weak: the verifier does not remember the highest time it has seen
)


class Verifier(_V31):  # noqa: F811
    def __init__(self, fixture, profile="v3", high_water_mark=None, **flags):
        v32 = dict(V32_DEFAULT_FLAGS)
        for k in list(flags):
            if k in v32:
                v32[k] = flags.pop(k)
        super().__init__(fixture, profile="v3.1" if profile == "v3.2" else profile, **flags)
        self.v32 = profile == "v3.2"
        self.profile_name = profile
        self.v32flags = v32
        self.high_water_mark = high_water_mark   # persisted by the deployment between runs
        self.policy_cutoff_rejections = []

    def _active_cutoffs(self, view):
        if not self.keys_ok or not isinstance(view, dict):
            return []
        cutoffs = dict(self.known_cutoffs)
        cutoffs.update(self._collect_cutoffs(view))
        lifted = self._lifted_by_recovery(view, cutoffs)
        return [v for k, v in cutoffs.items() if k not in lifted]

    def _policy_check(self, oc):
        if not (self.v32 and self._v31) or self.enroll is None:
            return super()._policy_check(oc)
        upd = oc.get("policy_updates")
        if not isinstance(upd, list):
            return super()._policy_check(oc)
        fl = self.v32flags
        rest, state = [], PROVED
        log = oc.get("approval_log")
        active = None
        for u in upd:
            try:
                p = u["payload"]
                prop = p["proposed_policy"]
                base_ok = p["base_policy_digest"] == digest_json(self.policy_state)
                rec_signed = p.get("proposed_by") == "owner-recovery" and \
                    self._signed_by(u, self.recovery_jwk, POLICY_UPDATE_FIELDS, "hap-policy-update/1")
                dev_signed = self._signed_by(u, self.device_jwk, POLICY_UPDATE_FIELDS, "hap-policy-update/1")
            except (KeyError, TypeError, AttributeError):
                rest.append(u)
                continue
            if rec_signed:
                if base_ok:
                    self.policy_state = _copy.deepcopy(prop)
                    self.policy_updates_applied.append(p["id"] + ": recovery-signed")
                else:
                    self.policy_updates_rejected.append(p["id"] + ": base policy mismatch")
                    state = FALSE
                continue
            if dev_signed and not fl["policy_updates_ignore_cutoff"]:
                if active is None:
                    active = self._active_cutoffs(oc.get("cutoff_view"))
                verdict = self._policy_vs_cutoff(u, p, active, log)
                if verdict != PROVED:
                    self.policy_updates_rejected.append(p["id"] + ": device-signed update at/after the loss")
                    self.policy_cutoff_rejections.append(p["id"])
                    state = FALSE if FALSE in (state, verdict) else UNPROVED
                    continue
            rest.append(u)
        st2 = super()._policy_check(dict(oc, policy_updates=rest))
        for s in (FALSE, UNPROVED):
            if s in (state, st2):
                return s
        return PROVED

    def _policy_vs_cutoff(self, u, p, active, log):
        if not active:
            return PROVED
        claimed_only = self.v32flags["policy_cutoff_by_claimed_time_only"]
        for dg, c in active:
            if p["proposed_at"] >= c["lost_at"]:
                return FALSE
        if claimed_only:
            return PROVED
        if self._log_check(log) != PROVED:
            return UNPROVED
        ud = envelope_digest(u)
        pos = [i for i, e in enumerate(log) if e["payload"]["kind"] == "policy_update" and e["payload"]["subject_digest"] == ud]
        if len(pos) != 1:
            return UNPROVED
        i = pos[0]
        for dg, c in active:
            lost = c["lost_at"]
            if log[i]["payload"]["signed_at"] >= lost:
                return FALSE
            if any(log[j]["payload"]["recorded_at"] >= lost for j in range(i)):
                return FALSE
            if any(log[j]["payload"]["kind"] == "cutoff" and log[j]["payload"]["subject_digest"] == dg for j in range(i)):
                return FALSE
        return PROVED

    def _witness_checks(self, wv, log, now, high):
        match, fresh = super()._witness_checks(wv, log, now, high)
        if self.v32 and high and fresh == PROVED and not self.v32flags["ignore_time_high_water_mark"] \
                and self.high_water_mark is not None and self.enroll is not None \
                and now + self.enroll["max_clock_skew_s"] < self.high_water_mark:
            fresh = UNPROVED      # the clock went backwards relative to a time this verifier already saw
        return match, fresh

    def evaluate(self, req: dict) -> dict:
        res = super().evaluate(req)
        if self.v32:
            try:
                now = epoch(req["now"])
                if self.high_water_mark is None or now > self.high_water_mark:
                    self.high_water_mark = now
            except (KeyError, TypeError, ValueError):
                pass
        return res
