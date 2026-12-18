# SPDX-License-Identifier: Apache-2.0
"""hap_model_v4_1.py — reference verifier for profile "v4.1".

Profile "v4.1" subclasses the v4 verifier (imported from ../v4/, not modified). It keeps the #99
three-state verdict (proved / unproved / false), canonical JSON digests, and every v4 rule.
A request is accepted only when every evaluated check is proved. Missing evidence is unproved.
Evidence that fails a check is false.

The ten additions are the Section 6 hardening rules and the Section 7 field playbooks:
risk-tiered role-view TTL and emergency revocation, compensation with a new request id,
batch approval bound to an ordered list and a Merkle root, fail-closed deadlines, break-glass,
session freeze, duress cascade, external co-signature, recurring re-verification, and an
offline evidence bundle.

This code cannot remove the gaps it names. A role view and an emergency revocation only exist
once a person has recorded them, so HR lag before that record still leaves the old view in
force. A signature still counts when the approver did not read the batch. A verifier host that
was compromised can emit a consistent bundle for that period. A compensation audit chain is
not the external payment; the rail can still fail.

Status: draft for discussion, written as an individual contributor. Not an official artifact
of any body. Test-only deterministic keys. Reference model only, not a product.
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_V4_DIR = os.path.abspath(os.path.join(_HERE, "..", "v4"))
if _V4_DIR not in sys.path:
    sys.path.insert(0, _V4_DIR)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import hap_model_v4 as _v4
import verify_evidence_bundle_v4_1 as _bundle

PROVED, UNPROVED, FALSE = _v4.PROVED, _v4.UNPROVED, _v4.FALSE
ModelError = _v4.ModelError
canon, digest_json, envelope_digest, epoch = _v4.canon, _v4.digest_json, _v4.envelope_digest, _v4.epoch
jwk, sign_envelope, test_key = _v4.jwk, _v4.sign_envelope, _v4.test_key
_verify_sig, _uint = _v4._verify_sig, _v4._uint
GENESIS_HASH = _v4.GENESIS_HASH
ROLE_VIEW_FIELDS = _v4.ROLE_VIEW_FIELDS
ROLE_RECORD_KEYS = _v4.ROLE_RECORD_KEYS
ROLE_STATUSES = _v4.ROLE_STATUSES
DURESS_FIELDS_V4 = _v4.DURESS_FIELDS_V4
DURESS_CLEAR_FIELDS_V4 = _v4.DURESS_CLEAR_FIELDS_V4
ORG_LOG_FIELDS = _v4.ORG_LOG_FIELDS
_V4 = _v4.Verifier

TIER_ORDER = ("low", "medium", "high")
TIER_RANK = {name: i for i, name in enumerate(TIER_ORDER)}
FREEZE_THRESHOLD = 2

RISK_SCHEDULE_FIELDS = {"version", "id", "org", "signer_key_id", "tool", "tiers", "issued_at", "nonce"}
TIER_BAND_KEYS = {"role_ttl_s", "max_amount_units", "stages_required"}
RISK_CLASS_FIELDS = {
    "version", "id", "org", "signer_key_id", "request_id", "params_digest",
    "tier", "relaxation", "floor_tier", "issued_at", "nonce",
}
EMERGENCY_FIELDS = {
    "version", "id", "org", "signer_key_id", "approver", "approver_key_id",
    "revoked_at", "reason", "nonce",
}
EXECUTION_FIELDS = {
    "version", "id", "request_id", "step", "params_digest", "amount_units",
    "executed_at", "approval_ids", "nonce",
}
AUDIT_FIELDS = {
    "version", "id", "org", "signer_key_id", "original_request_id", "original_execution_digest",
    "terminal_digest", "terminal_kind", "compensation_request_id", "nonce",
}
BATCH_FIELDS = {
    "version", "id", "approver", "approver_key_id", "delegation_ref", "tool", "entries",
    "entries_digest", "merkle_root", "step", "not_before", "expires_at", "nonce", "max_total_units",
}
BATCH_ENTRY_KEYS = {"request_id", "params_digest"}
TIMEOUT_FIELDS = {
    "version", "id", "org", "signer_key_id", "fallback_acting_digests", "max_fallback_units", "nonce",
}
ONCALL_FIELDS = {
    "version", "id", "org", "signer_key_id", "oncall", "oncall_key_id",
    "ceiling_units", "max_window_s", "issued_at", "nonce",
}
BREAK_FIELDS = {
    "version", "id", "oncall", "oncall_key_id", "request_id", "params_digest", "delegation_ref",
    "tool", "not_before", "expires_at", "max_units", "reason", "nonce",
}
UNLOCK_FIELDS = {"version", "id", "org", "signer_key_id", "session_id", "issued_at", "nonce"}
EXTERNAL_FIELDS = {
    "version", "id", "approver", "approver_key_id", "partner", "request_id", "params_digest",
    "delegation_ref", "tool", "not_before", "expires_at", "nonce", "step",
}
REAUTH_FIELDS = {
    "version", "id", "org", "signer_key_id", "job_id", "policy_digest", "issued_at", "nonce",
}
V41_LOG_KINDS = {
    "approval", "rejection", "withdrawal", "execution", "acting", "duress",
    "emergency_revocation", "break_glass", "compensation", "session_freeze",
}
V41_CHECKS = (
    "role_view_fresh_for_risk",
    "emergency_revocation_clear",
    "partial_execution_preserved",
    "compensation_audit_chain",
    "batch_item_bound",
    "risk_tier_authorized",
    "approval_deadline_open",
    "break_glass_authorized",
    "session_not_frozen",
    "duress_cascade_clear",
    "external_cosigned",
    "recurrence_still_authorized",
    "evidence_bundle_intact",
)

V41_DEFAULT_FLAGS = dict(
    ignore_role_ttl=False,                         # weak: a role view older than the tier TTL still counts
    ignore_emergency_revocation=False,             # weak: a security-key revocation loses to the cached role view
    drop_executed_history=False,                   # weak: a later rejection erases executed stages
    allow_compensation_same_request=False,         # weak: a compensating action may reuse request_id
    skip_compensation_audit_chain=False,           # weak: compensation need not link execution and the terminal event
    batch_allows_unlisted=False,                   # weak: a request that is not in the signed batch still runs
    batch_ignores_params=False,                    # weak: batch membership ignores params_digest
    ignore_batch_merkle=False,                     # weak: a wrong Merkle root is ignored
    allow_tier_downgrade_without_policy_key=False, # weak: the role key may sign a lower tier
    fail_open_on_timeout=False,                    # weak: a missed deadline approves itself
    timeout_skips_acting_rules=False,              # weak: a timeout fallback ignores acting caps and windows
    break_glass_ignores_ceiling=False,             # weak: on-call spend may pass the emergency ceiling
    break_glass_ignores_window=False,              # weak: on-call may use a longer or expired window
    break_glass_accepts_unregistered=False,        # weak: a key that is not on the on-call registry counts
    break_glass_skips_reason=False,                # weak: an empty or unlogged emergency reason is enough
    ignore_session_freeze=False,                   # weak: a frozen session keeps accepting requests
    accept_unsigned_session_unlock=False,          # weak: an unlock record need not be signed
    duress_cascade_single_request_only=False,      # weak: duress blocks only the request id the signal names
    external_approval_sufficient=False,            # weak: an external signature can authorize execution alone
    recurrence_ignores_policy_change=False,        # weak: a job keeps running after the org policy changes
    recurrence_ignores_offboarding=False,          # weak: a job keeps running after an approver leaves
    ignore_evidence_stripping=False,               # weak: a bundle with a missing record still verifies
    ignore_evidence_digest=False,                  # weak: a bundle whose digest was rewritten still verifies
)


def merkle_root(entries) -> str:
    """Binary Merkle root over the canonical digest of each entry, in the signed order.

    An odd trailing leaf is duplicated. One leaf is its own root. The empty list hashes as
    the canonical digest of an empty list.
    """
    if not isinstance(entries, list) or not entries:
        return digest_json([])
    level = [digest_json(e) for e in entries]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level = level + [level[-1]]
        nxt = []
        for i in range(0, len(level), 2):
            nxt.append(digest_json([level[i], level[i + 1]]))
        level = nxt
    return level[0]


class Verifier(_V4):
    """Profile v4.1. Any other profile is the v4 verifier (and through it, v3.2) unchanged."""

    def __init__(self, fixture, profile="v4.1", **flags):
        v41 = dict(V41_DEFAULT_FLAGS)
        for key in list(flags):
            if key in v41:
                v41[key] = flags.pop(key)
        parent = "v4" if profile == "v4.1" else profile
        super().__init__(fixture, profile=parent, **flags)
        self.v41 = profile == "v4.1"
        self.profile_name = profile
        self.v41flags = v41
        self.filed_executions = {}
        self.frozen_sessions = set()
        self.session_strikes = {}
        self.duress_approvers = {}
        self.inflight_signers = {}
        self.jobs = {}
        self._role_ttl_s = 0
        self._dropped_history = False

    def evaluate(self, req: dict) -> dict:
        if not self.v41:
            return super().evaluate(req)
        self._step_no += 1
        return self._evaluate_v4(req)

    def _parse_role(self, env, now):
        """v4.1 replaces "any age is stale" with the tier TTL. as_of still cannot sit past the skew."""
        if not self.v41:
            return super()._parse_role(env, now)
        org = self._org()
        if env is None:
            return None, UNPROVED
        if org is None or not self._signed(env, org.get("role_key"), ROLE_VIEW_FIELDS, "hap-role-view/1"):
            return None, FALSE
        payload = env["payload"]
        try:
            if payload["org"] != org["org"]:
                return None, FALSE
            as_of = _uint(payload["as_of"], "as_of")
            skew = _uint(org.get("max_clock_skew_s", 60), "skew")
            if as_of > now + skew:
                return None, UNPROVED
            ttl = self._role_ttl_s
            stale = as_of < now and (now - as_of) > ttl
            if stale and not self.v4flags["ignore_role_view_age"] and not self.v41flags["ignore_role_ttl"]:
                return None, UNPROVED
            roles = payload["roles"]
            if not isinstance(roles, list):
                return None, FALSE
            out = {}
            for rec in roles:
                if not isinstance(rec, dict) or set(rec) != ROLE_RECORD_KEYS:
                    return None, FALSE
                if rec["status"] not in ROLE_STATUSES:
                    return None, FALSE
                _uint(rec["effective_at"], "eff")
                if not isinstance(rec["approver"], str) or not isinstance(rec["key_id"], str):
                    return None, FALSE
                out[rec["approver"]] = rec
            return out, PROVED
        except (ModelError, KeyError, TypeError):
            return None, FALSE

    def _snapshot(self):
        return {
            "used": set(self.used),
            "spent": dict(self.spent),
            "spend_events": list(self.spend_events),
            "executed": list(self.executed),
            "acting_spent": dict(self.acting_spent),
            "terminated": set(self.terminated),
            "duress_lock": self.duress_lock,
            "cleared_duress": set(self.cleared_duress),
        }

    def _restore(self, snap):
        self.used = set(snap["used"])
        self.spent = dict(snap["spent"])
        self.spend_events = list(snap["spend_events"])
        self.executed = list(snap["executed"])
        self.acting_spent = dict(snap["acting_spent"])
        self.terminated = set(snap["terminated"])
        self.duress_lock = snap["duress_lock"]
        self.cleared_duress = set(snap["cleared_duress"])

    def _root_id(self):
        try:
            return self.fx["chain"][0]["payload"]["root_id"]
        except (KeyError, TypeError, IndexError):
            return None

    def _amount(self, req):
        try:
            amount = (req.get("params") or {}).get(self.fx["policy"]["spend_param"])
        except (KeyError, TypeError):
            return None
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            return None
        return amount

    def _ov(self, req):
        ov = req.get("org_view")
        return ov if isinstance(ov, dict) else None

    def _missing_key(self, req, key):
        ov = self._ov(req)
        return ov is None or key not in ov

    def _evaluate_v4(self, req):
        if not self.v41:
            return super()._evaluate_v4(req)
        self._dropped_history = False
        try:
            now = epoch(req["now"])
        except (KeyError, TypeError, ValueError):
            result = super()._evaluate_v4(req)
            return self._finish(req, result, now=None, commit=None)
        self._prepare_ttl(req, now)
        self._apply_history_drop(req)
        snap = self._snapshot()
        result = super()._evaluate_v4(req)
        parent_accepted = result["decision"] == "accept"
        self._apply_v41(req, result, now)
        all_proved = all(v == PROVED for v in result["checks"].values())
        commit = None
        if all_proved and parent_accepted:
            result["decision"] = "accept"
        elif all_proved:
            commit = self._override_commit
            result["decision"] = "accept"
        elif parent_accepted:
            self._restore(snap)
            result["decision"] = "reject"
        else:
            result["decision"] = "reject"
        return self._finish(req, result, now=now, commit=commit)

    def _finish(self, req, result, now, commit):
        if now is None:
            for name in V41_CHECKS:
                result["checks"].setdefault(name, UNPROVED)
            result["decision"] = "reject"
        elif result["decision"] == "accept" and commit is not None:
            ids, acting_id, amount = commit
            self._commit_amount(ids, acting_id, amount, now)
        if result["decision"] == "accept" and now is not None:
            self._file_execution(req, now)
            self._remember_job(req)
        self._maybe_strike(req, result)
        sid = req.get("session_id") if isinstance(req, dict) else None
        result["session_frozen"] = isinstance(sid, str) and sid in self.frozen_sessions
        result["silent_alert"] = self._silent
        result["caller_response"] = {
            "decision": result["decision"],
            "reason": "ok" if result["decision"] == "accept" else "request_refused",
        }
        return result

    def _commit_amount(self, approval_ids, acting_id, amount, now):
        for aid in approval_ids:
            if isinstance(aid, str) and aid:
                self.used.add(aid)
        if acting_id and isinstance(amount, int):
            self.acting_spent[acting_id] = self.acting_spent.get(acting_id, 0) + amount
        root_id = self._root_id()
        if root_id is not None and isinstance(amount, int):
            self.spent[root_id] = self.spent.get(root_id, 0) + amount
            self.spend_events.append((root_id, now, amount))
        self.executed.append({
            "step": self._step_no, "approval_id": list(approval_ids),
            "amount_units": amount if isinstance(amount, int) else 0, "status": "executed",
        })

    def _prepare_ttl(self, req, now):
        self._role_ttl_s = 0
        self._override_commit = None
        self._silent = {"raised": False}
        schedule = self._parse_schedule(None if self._ov(req) is None else self._ov(req).get("risk_schedule"))
        clas = self._classification(req)
        tier = clas["tier"] if clas is not None else "high"
        if schedule is not None and tier in TIER_RANK:
            self._role_ttl_s = schedule["tiers"][tier]["role_ttl_s"]
        if self.v41flags["ignore_role_ttl"]:
            self._role_ttl_s = 10 ** 12

    def _apply_v41(self, req, result, now):
        for name in V41_CHECKS:
            result["checks"][name] = UNPROVED
        ov = self._ov(req)
        amount = self._amount(req)
        schedule = self._parse_schedule(None if ov is None else ov.get("risk_schedule"))
        clas = self._classification(req)
        result["checks"]["role_view_fresh_for_risk"] = self._fresh_state(req, now)
        revoked, emergency_state = self._emergency_state(req, now)
        result["checks"]["emergency_revocation_clear"] = emergency_state
        if emergency_state == FALSE:
            result["checks"]["approver_role_current"] = FALSE
        if self._dropped_history:
            result["checks"]["partial_execution_preserved"] = FALSE
        elif ov is not None and "execution_record" not in ov:
            result["checks"]["partial_execution_preserved"] = UNPROVED
        else:
            result["checks"]["partial_execution_preserved"] = PROVED
        result["checks"]["compensation_audit_chain"] = self._compensation_state(req, now)
        result["checks"]["batch_item_bound"] = self._batch_state(req, now)
        result["checks"]["risk_tier_authorized"] = self._risk_state(req, schedule, clas, amount)
        result["checks"]["approval_deadline_open"] = self._deadline_state(req, now, amount, result)
        result["checks"]["break_glass_authorized"] = self._break_glass_state(req, now, amount, result)
        result["checks"]["session_not_frozen"] = self._session_state(req, now)
        result["checks"]["duress_cascade_clear"] = self._cascade_state(req, now, result)
        result["checks"]["external_cosigned"] = self._external_state(req, now, result)
        result["checks"]["recurrence_still_authorized"] = self._recurrence_state(req, result)
        result["checks"]["evidence_bundle_intact"] = self._evidence_state(req)
        self._apply_tier_stages(req, schedule, clas, amount, now, result)
        self._apply_low_auto(req, schedule, clas, amount, result)
        self._apply_weak_overrides(req, now, amount, schedule, clas, result)

    # ---------- risk, TTL, emergency revocation ----------
    def _parse_schedule(self, env):
        org = self._org()
        if org is None or not self._signed(env, org.get("policy_key"), RISK_SCHEDULE_FIELDS, "hap-risk-schedule/1"):
            return None
        payload = env["payload"]
        try:
            if payload["org"] != org["org"] or payload["signer_key_id"] != org["policy_key"]["kid"]:
                return None
            if not isinstance(payload["tool"], str) or not payload["tool"]:
                return None
            _uint(payload["issued_at"], "issued")
            tiers = payload["tiers"]
            if not isinstance(tiers, dict) or set(tiers) != set(TIER_ORDER):
                return None
            previous = -1
            for name in TIER_ORDER:
                band = tiers[name]
                if not isinstance(band, dict) or set(band) != TIER_BAND_KEYS:
                    return None
                ttl = _uint(band["role_ttl_s"], "ttl")
                ceiling = _uint(band["max_amount_units"], "max")
                stages = band["stages_required"]
                if isinstance(stages, bool) or not isinstance(stages, int) or stages < 0 or ttl < 1:
                    return None
                if ceiling <= previous:
                    return None
                previous = ceiling
            return payload
        except (ModelError, KeyError, TypeError):
            return None

    def _classification(self, req):
        ov = self._ov(req)
        if ov is None or "risk_classification" not in ov:
            return None
        env = ov.get("risk_classification")
        org = self._org()
        if org is None or not isinstance(env, dict):
            return None
        signers = [("policy", org.get("policy_key"))]
        if self.v41flags["allow_tier_downgrade_without_policy_key"]:
            signers.append(("role", org.get("role_key")))
        kind = None
        for name, key in signers:
            if key is not None and self._signed(env, key, RISK_CLASS_FIELDS, "hap-risk-classification/1") \
                    and env["payload"].get("signer_key_id") == key.get("kid"):
                kind = name
                break
        if kind is None:
            return None
        payload = dict(env["payload"])
        payload["_signer_kind"] = kind
        return payload

    def _floor_tier(self, schedule, amount):
        if schedule is None or amount is None:
            return None
        for name in TIER_ORDER:
            if amount <= schedule["tiers"][name]["max_amount_units"]:
                return name
        return None

    def _risk_state(self, req, schedule, clas, amount):
        if self._missing_key(req, "risk_schedule") or self._missing_key(req, "risk_classification"):
            return UNPROVED
        if "risk_tier" not in req:
            return UNPROVED
        if schedule is None or clas is None or amount is None:
            return FALSE
        if schedule["tool"] != req.get("tool"):
            return FALSE
        floor = self._floor_tier(schedule, amount)
        if floor is None or clas.get("floor_tier") != floor or clas.get("tier") not in TIER_RANK:
            return FALSE
        try:
            if clas["request_id"] != req.get("request_id") or clas["params_digest"] != digest_json(req.get("params")):
                return FALSE
        except (ModelError, TypeError):
            return FALSE
        if req.get("risk_tier") != clas["tier"]:
            return FALSE
        _uint_ok = True
        try:
            _uint(clas["issued_at"], "issued")
        except (ModelError, KeyError, TypeError):
            _uint_ok = False
        if not _uint_ok:
            return FALSE
        lowering = TIER_RANK[clas["tier"]] < TIER_RANK[floor]
        if lowering:
            if clas.get("relaxation") is not True:
                return FALSE
            if clas["_signer_kind"] != "policy" and not self.v41flags["allow_tier_downgrade_without_policy_key"]:
                return FALSE
        else:
            if clas.get("relaxation") is not False or clas["_signer_kind"] != "policy":
                return FALSE
        return PROVED

    def _fresh_state(self, req, now):
        ov = self._ov(req)
        if ov is None or "role_view" not in ov:
            return UNPROVED
        _entries, status = self._parse_role(ov.get("role_view"), now)
        return status

    def _parse_emergency(self, env):
        org = self._org()
        if org is None or not isinstance(env, dict):
            return None
        payload = env.get("payload") if isinstance(env.get("payload"), dict) else {}
        kid = payload.get("signer_key_id")
        key = None
        if kid == (org.get("policy_key") or {}).get("kid"):
            key = org.get("policy_key")
        elif kid == (org.get("security_key") or {}).get("kid"):
            key = org.get("security_key")
        if key is None or not self._signed(env, key, EMERGENCY_FIELDS, "hap-emergency-revocation/1"):
            return None
        try:
            if payload["org"] != org["org"]:
                return None
            if not isinstance(payload["approver"], str) or not isinstance(payload["approver_key_id"], str):
                return None
            if not isinstance(payload["reason"], str) or not payload["reason"]:
                return None
            when = _uint(payload["revoked_at"], "revoked_at")
            return {"approver": payload["approver"], "key_id": payload["approver_key_id"],
                    "revoked_at": when, "digest": envelope_digest(env)}
        except (ModelError, KeyError, TypeError):
            return None

    def _presented_signers(self, req):
        found = []
        ov = self._ov(req) or {}
        for env in ov.get("approvals") or []:
            info = self._parse_approval(env)
            if info is not None:
                found.append((info["approver"], info["key_id"]))
        return found

    def _witness_log_ok(self, log):
        org = self._org()
        if org is None or not isinstance(log, list):
            return False
        witness = org.get("witness_key")
        prev, prev_time = GENESIS_HASH, None
        for i, env in enumerate(log):
            try:
                payload = env["payload"]
                if set(payload) != ORG_LOG_FIELDS or payload.get("version") != "hap-org-log-entry/1":
                    return False
                if payload["signer_key_id"] != witness["kid"] or not self._signed(env, witness, ORG_LOG_FIELDS, "hap-org-log-entry/1"):
                    return False
                if payload["seq"] != i or payload["prev_hash"] != prev or payload["kind"] not in V41_LOG_KINDS:
                    return False
                if not isinstance(payload["subject_digest"], str) or len(payload["subject_digest"]) != 64:
                    return False
                _uint(payload["signed_at"], "s")
                recorded = _uint(payload["recorded_at"], "r")
                if prev_time is not None and recorded < prev_time:
                    return False
            except (ModelError, KeyError, TypeError):
                return False
            prev, prev_time = envelope_digest(env), payload["recorded_at"]
        return True

    def _witness_missing(self, ov, kind, envelopes):
        if not isinstance(ov, dict) or "witness_log" not in ov:
            return False
        log = ov.get("witness_log")
        if not self._witness_log_ok(log):
            return True
        digests = set()
        for env in envelopes:
            try:
                digests.add(envelope_digest(env))
            except (KeyError, TypeError):
                pass
        for env in log:
            payload = env["payload"]
            if payload["kind"] == kind and payload["subject_digest"] not in digests:
                return True
        return False

    def _emergency_state(self, req, now):
        if self._missing_key(req, "emergency_revocations"):
            return [], UNPROVED
        raw = self._ov(req).get("emergency_revocations")
        if not isinstance(raw, list):
            return [], UNPROVED
        if self._witness_missing(self._ov(req), "emergency_revocation", raw):
            if not self.v41flags["ignore_emergency_revocation"]:
                return [], UNPROVED
        active = []
        for env in raw:
            info = self._parse_emergency(env)
            if info is not None and self._tie_reached(info["revoked_at"], now):
                active.append(info)
        if self.v41flags["ignore_emergency_revocation"]:
            return [], PROVED
        signers = set(self._presented_signers(req))
        for info in active:
            if (info["approver"], info["key_id"]) in signers:
                return active, FALSE
        return active, PROVED

    # ---------- compensation ----------
    def _apply_history_drop(self, req):
        if not self.v41flags["drop_executed_history"]:
            return
        if not self._view_rejects(req):
            return
        if self.filed_executions or self.executed:
            self._dropped_history = True
        self.filed_executions.clear()
        self.executed.clear()
        self.spent.clear()
        self.spend_events.clear()
        self.used.clear()

    def _view_rejects(self, req):
        ov = self._ov(req)
        if ov is None:
            return False
        return bool(ov.get("rejections")) or bool((req.get("withdrawal_view") or {}).get("withdrawals"))

    def _file_execution(self, req, now):
        ov = self._ov(req)
        if ov is None or ov.get("execution_record") is None:
            return
        env = ov.get("execution_record")
        org = self._org()
        if org is None or not self._signed(env, org.get("witness_key"), EXECUTION_FIELDS, "hap-execution-record/1"):
            return
        payload = env["payload"]
        try:
            if payload.get("request_id") != req.get("request_id"):
                return
            if payload["params_digest"] != digest_json(req.get("params")):
                return
            if payload["amount_units"] != self._amount(req) or payload["executed_at"] != now:
                return
            if not self.executed or self.executed[-1]["step"] != self._step_no:
                return
            committed = self.executed[-1]["approval_id"]
            if list(payload["approval_ids"]) != list(committed):
                return
        except (ModelError, KeyError, TypeError):
            return
        self.filed_executions[envelope_digest(env)] = payload["id"]

    def _compensation_state(self, req, now):
        if "compensation" not in req:
            return UNPROVED
        ov = self._ov(req)
        if ov is None or "audit_chain" not in ov:
            return UNPROVED
        comp = req.get("compensation")
        if comp is None:
            return PROVED
        if not isinstance(comp, dict) or set(comp) != {"audit_chain_ref", "original_request_id"}:
            return FALSE
        if self.v41flags["skip_compensation_audit_chain"]:
            return PROVED
        if ov.get("audit_chain") is None:
            return UNPROVED
        env = ov.get("audit_chain")
        org = self._org()
        if org is None or not self._signed(env, org.get("witness_key"), AUDIT_FIELDS, "hap-audit-chain/1"):
            return FALSE
        payload = env["payload"]
        try:
            if payload["org"] != org["org"] or payload["signer_key_id"] != org["witness_key"]["kid"]:
                return FALSE
            if payload["terminal_kind"] not in {"rejection", "withdrawal"}:
                return FALSE
            if envelope_digest(env) != comp["audit_chain_ref"]:
                return FALSE
            if payload["original_request_id"] != comp["original_request_id"]:
                return FALSE
            same = req.get("request_id") == payload["original_request_id"]
            if same and not self.v41flags["allow_compensation_same_request"]:
                return FALSE
            if payload["compensation_request_id"] != req.get("request_id"):
                return FALSE
            if payload["original_execution_digest"] not in self.filed_executions:
                return FALSE
            if not self._terminal_digest_present(req, payload["terminal_digest"], payload["terminal_kind"]):
                return FALSE
        except (ModelError, KeyError, TypeError):
            return FALSE
        return PROVED

    def _terminal_digest_present(self, req, digest, kind):
        ov = self._ov(req) or {}
        if kind == "rejection":
            items = ov.get("rejections") if isinstance(ov.get("rejections"), list) else []
        else:
            view = req.get("withdrawal_view") if isinstance(req.get("withdrawal_view"), dict) else {}
            items = view.get("withdrawals") if isinstance(view.get("withdrawals"), list) else []
        for env in items:
            try:
                if envelope_digest(env) == digest:
                    return True
            except (KeyError, TypeError):
                continue
        return False

    # ---------- batch and tier strength ----------
    def _batch_state(self, req, now):
        if "batch_ref" not in req:
            return UNPROVED
        ref = req.get("batch_ref")
        if ref is None:
            return PROVED
        if self._missing_key(req, "batch_approvals"):
            return UNPROVED
        raw = self._ov(req).get("batch_approvals")
        if not isinstance(raw, list):
            return UNPROVED
        match = None
        for env in raw:
            try:
                if envelope_digest(env) == ref:
                    match = env
            except (KeyError, TypeError):
                continue
        if match is None:
            return FALSE
        payload = match.get("payload") if isinstance(match.get("payload"), dict) else None
        key = None if payload is None else self._key(payload.get("approver_key_id"))
        if key is None or not self._signed(match, key, BATCH_FIELDS, "hap-batch-approval/1"):
            return FALSE
        try:
            entries = payload["entries"]
            if not isinstance(entries, list) or not entries:
                return FALSE
            for entry in entries:
                if not isinstance(entry, dict) or set(entry) != BATCH_ENTRY_KEYS:
                    return FALSE
                if not isinstance(entry["request_id"], str) or not isinstance(entry["params_digest"], str):
                    return FALSE
                if len(entry["params_digest"]) != 64:
                    return FALSE
            if payload["entries_digest"] != digest_json(entries):
                return FALSE
            if payload["merkle_root"] != merkle_root(entries) and not self.v41flags["ignore_batch_merkle"]:
                return FALSE
            if payload["tool"] != req.get("tool") or payload["delegation_ref"] != self._leaf():
                return FALSE
            params_digest = digest_json(req.get("params"))
            listed = any(e["request_id"] == req.get("request_id") and e["params_digest"] == params_digest for e in entries)
            if self.v41flags["batch_ignores_params"]:
                listed = any(e["request_id"] == req.get("request_id") for e in entries)
            if not listed and not self.v41flags["batch_allows_unlisted"]:
                return FALSE
            if not self._in_window(payload, now):
                return FALSE
        except (ModelError, KeyError, TypeError):
            return FALSE
        return PROVED

    def _apply_tier_stages(self, req, schedule, clas, amount, now, result):
        if result["checks"].get("risk_tier_authorized") != PROVED or schedule is None or clas is None:
            return
        need = schedule["tiers"][clas["tier"]]["stages_required"]
        if need <= 1:
            return
        ov = self._ov(req) or {}
        higher = []
        for env in ov.get("approvals") or []:
            info = self._parse_approval(env)
            if info is None or info["step"] < need:
                continue
            if self._bound(info["payload"], req):
                higher.append(info)
        if not higher:
            result["checks"]["approval_quorum_met"] = FALSE
            return
        entries, status = self._parse_role(ov.get("role_view"), now)
        if status != PROVED:
            return
        for info in higher:
            rec = None if not entries else entries.get(info["approver"])
            if rec is None or rec.get("key_id") != info["key_id"]:
                result["checks"]["approver_role_current"] = UNPROVED
            elif rec["status"] != "active" or rec["effective_at"] > now:
                result["checks"]["approver_role_current"] = FALSE

    def _apply_low_auto(self, req, schedule, clas, amount, result):
        """A low tier inside the signed band is the policy's pre-authorization, not a missing quorum."""
        if result["checks"].get("risk_tier_authorized") != PROVED or schedule is None or clas is None:
            return
        if clas["tier"] != "low" or clas.get("relaxation") is not False:
            return
        if amount is None or amount > schedule["tiers"]["low"]["max_amount_units"]:
            return
        ov = self._ov(req) or {}
        if ov.get("approvals") or ov.get("break_glass") is not None or ov.get("external_approvals"):
            return
        self._prove_absence(result)
        self._override_commit = (["auto:" + str(req.get("request_id"))], None, amount)

    def _apply_weak_overrides(self, req, now, amount, schedule, clas, result):
        fl = self.v41flags
        if fl["fail_open_on_timeout"] and self._deadline_passed(req, now):
            result["checks"]["approval_deadline_open"] = PROVED
            result["checks"]["approval_quorum_met"] = PROVED
            self._arm_override(req, amount, kind="approvals")
        if fl["timeout_skips_acting_rules"] and self._deadline_passed(req, now) and self._fallback_presented(req):
            result["checks"]["approval_deadline_open"] = PROVED
            result["checks"]["acting_delegation_valid"] = PROVED
            result["checks"]["approval_quorum_met"] = PROVED
            self._arm_override(req, amount, kind="approvals")
        if fl["external_approval_sufficient"] and self._external_signatures_ok(req, now):
            result["checks"]["external_cosigned"] = PROVED
            if not (self._ov(req) or {}).get("approvals"):
                self._prove_absence(result)
                self._arm_override(req, amount, kind="external")
        # Offboarding only. An emergency revocation has already set emergency_revocation_clear
        # false, and this flag must not paint that role check back to proved.
        if fl["recurrence_ignores_offboarding"] and result["checks"].get("emergency_revocation_clear") != FALSE \
                and result["checks"].get("approver_role_current") == FALSE:
            result["checks"]["approver_role_current"] = PROVED
            if result["checks"].get("recurrence_still_authorized") == FALSE:
                result["checks"]["recurrence_still_authorized"] = PROVED
            self._arm_override(req, amount, kind="approvals")

    def _prove_absence(self, result):
        for name in ("approval_authentic", "approval_bound_to_action", "approval_not_expired",
                     "approval_unused", "approval_quorum_met"):
            if result["checks"].get(name) != PROVED:
                result["checks"][name] = PROVED

    def _arm_override(self, req, amount, kind):
        if kind == "external":
            ids = ["external:" + str(req.get("request_id"))]
        else:
            ids = []
            for env in (self._ov(req) or {}).get("approvals") or []:
                info = self._parse_approval(env)
                if info is not None:
                    ids.append(info["id"])
            if not ids:
                ids = ["override:" + str(req.get("request_id"))]
        acting_id = None
        self._override_commit = (ids, acting_id, amount)

    # ---------- deadline ----------
    def _deadline_passed(self, req, now):
        deadline = req.get("approval_deadline")
        if isinstance(deadline, bool) or not isinstance(deadline, int):
            return False
        return now >= deadline

    def _deadline_state(self, req, now, amount, result):
        if "approval_deadline" not in req or self._missing_key(req, "timeout_policy"):
            return UNPROVED
        deadline = req.get("approval_deadline")
        if isinstance(deadline, bool) or not isinstance(deadline, int):
            return FALSE
        if self._parse_timeout(req) is None:
            return FALSE
        if now < deadline:
            return PROVED
        if self._fallback_authorizes(req, now, amount, result):
            return PROVED
        return FALSE

    def _parse_timeout(self, req):
        if self._missing_key(req, "timeout_policy"):
            return None
        env = self._ov(req).get("timeout_policy")
        org = self._org()
        if org is None or not self._signed(env, org.get("policy_key"), TIMEOUT_FIELDS, "hap-timeout-policy/1"):
            return None
        payload = env["payload"]
        try:
            if payload["org"] != org["org"] or payload["signer_key_id"] != org["policy_key"]["kid"]:
                return None
            digests = payload["fallback_acting_digests"]
            if not isinstance(digests, list) or not all(isinstance(d, str) and len(d) == 64 for d in digests):
                return None
            if len(set(digests)) != len(digests):
                return None
            _uint(payload["max_fallback_units"], "cap")
            return payload
        except (ModelError, KeyError, TypeError):
            return None

    def _fallback_presented(self, req):
        policy = self._parse_timeout(req)
        if policy is None:
            return False
        allowed = set(policy["fallback_acting_digests"])
        for env in (self._ov(req) or {}).get("approvals") or []:
            info = self._parse_approval(env)
            if info is not None and info["acting_ref"] in allowed:
                return True
        return False

    def _fallback_authorizes(self, req, now, amount, result):
        policy = self._parse_timeout(req)
        if policy is None or amount is None or not self._fallback_presented(req):
            return False
        if result["checks"].get("acting_delegation_valid") != PROVED:
            return False
        if result["checks"].get("approval_quorum_met") != PROVED:
            return False
        if amount > policy["max_fallback_units"] and not self.v41flags["timeout_skips_acting_rules"]:
            return False
        return True

    # ---------- break-glass ----------
    def _parse_registry(self, req):
        if self._missing_key(req, "oncall_registry"):
            return None
        env = self._ov(req).get("oncall_registry")
        org = self._org()
        if org is None or not self._signed(env, org.get("policy_key"), ONCALL_FIELDS, "hap-oncall-registry/1"):
            return None
        payload = env["payload"]
        try:
            if payload["org"] != org["org"] or payload["signer_key_id"] != org["policy_key"]["kid"]:
                return None
            if not isinstance(payload["oncall"], str) or not isinstance(payload["oncall_key_id"], str):
                return None
            _uint(payload["ceiling_units"], "ceiling")
            _uint(payload["max_window_s"], "window")
            _uint(payload["issued_at"], "issued")
            if self._key(payload["oncall_key_id"]) is None:
                return None
            return payload
        except (ModelError, KeyError, TypeError):
            return None

    def _break_glass_state(self, req, now, amount, result):
        if self._missing_key(req, "break_glass") or self._missing_key(req, "oncall_registry"):
            return UNPROVED
        env = self._ov(req).get("break_glass")
        if env is None:
            return PROVED if self._parse_registry(req) is not None else FALSE
        key = None
        payload = env.get("payload") if isinstance(env, dict) else None
        if isinstance(payload, dict):
            key = self._key(payload.get("oncall_key_id"))
        if key is None or not self._signed(env, key, BREAK_FIELDS, "hap-break-glass/1"):
            return FALSE
        fl = self.v41flags
        registry = self._parse_registry(req)
        try:
            if payload["request_id"] != req.get("request_id") or payload["tool"] != req.get("tool"):
                return FALSE
            if payload["params_digest"] != digest_json(req.get("params")) or payload["delegation_ref"] != self._leaf():
                return FALSE
            if not isinstance(payload["reason"], str):
                return FALSE
            reason_ok = bool(payload["reason"]) or fl["break_glass_skips_reason"]
            if not reason_ok:
                return FALSE
            logged = self._break_glass_logged(req, env)
            if not logged and not fl["break_glass_skips_reason"]:
                return UNPROVED
            registered = registry is not None and registry["oncall_key_id"] == payload["oncall_key_id"] \
                and registry["oncall"] == payload["oncall"]
            if not registered and not fl["break_glass_accepts_unregistered"]:
                return FALSE
            nbf, exp = _uint(payload["not_before"], "nbf"), _uint(payload["expires_at"], "exp")
            length_ok = exp > nbf and (registry is None or exp - nbf <= registry["max_window_s"])
            inside = nbf <= now < exp
            if (not length_ok or not inside) and not fl["break_glass_ignores_window"]:
                return FALSE
            ceiling = payload["max_units"]
            if registry is not None:
                ceiling = min(ceiling, registry["ceiling_units"])
            if (amount is None or amount > ceiling) and not fl["break_glass_ignores_ceiling"]:
                return FALSE
        except (ModelError, KeyError, TypeError):
            return FALSE
        self._prove_absence(result)
        self._override_commit = ([payload["id"]], None, amount)
        return PROVED

    def _break_glass_logged(self, req, env):
        ov = self._ov(req) or {}
        if "witness_log" not in ov:
            return False
        if not self._witness_log_ok(ov.get("witness_log")):
            return False
        digest = envelope_digest(env)
        return any(e["payload"]["kind"] == "break_glass" and e["payload"]["subject_digest"] == digest
                   for e in ov["witness_log"])

    # ---------- session freeze ----------
    def _session_state(self, req, now):
        if "session_id" not in req or self._missing_key(req, "session_unlocks"):
            return UNPROVED
        sid = req.get("session_id")
        if not isinstance(sid, str) or not sid:
            return FALSE
        if sid not in self.frozen_sessions:
            return PROVED
        if self.v41flags["ignore_session_freeze"]:
            return PROVED
        if self._unlock_ok(req, sid):
            self.frozen_sessions.discard(sid)
            return PROVED
        return FALSE

    def _unlock_shape(self, env, sid):
        try:
            payload = env["payload"]
            return isinstance(payload, dict) and set(payload) == UNLOCK_FIELDS \
                and payload.get("version") == "hap-session-unlock/1" and payload.get("session_id") == sid
        except (KeyError, TypeError):
            return False

    def _unlock_ok(self, req, sid):
        ov = self._ov(req) or {}
        unlocks = ov.get("session_unlocks") if isinstance(ov.get("session_unlocks"), list) else []
        org = self._org()
        policy, _state = self._parse_policy(None if ov is None else ov.get("org_policy"))
        allowed = set()
        if policy is not None:
            for step in policy["steps"]:
                for approver in step["approvers"]:
                    allowed.add(approver["key_id"])
        for env in unlocks:
            if org is not None and self._signed(env, org.get("recovery_key"), UNLOCK_FIELDS, "hap-session-unlock/1"):
                payload = env["payload"]
                if payload.get("session_id") == sid and payload.get("signer_key_id") == org["recovery_key"]["kid"] \
                        and payload.get("org") == org["org"]:
                    return True
            if self._unlock_shape(env, sid):
                kid = env["payload"].get("signer_key_id")
                key = self._key(kid)
                if key is not None and kid in allowed and self._signed(env, key, UNLOCK_FIELDS, "hap-session-unlock/1"):
                    if env["payload"].get("org") == (org or {}).get("org"):
                        return True
            if self.v41flags["accept_unsigned_session_unlock"] and self._unlock_shape(env, sid):
                return True
        return False

    def _maybe_strike(self, req, result):
        if self.v41flags["ignore_session_freeze"]:
            return
        sid = req.get("session_id") if isinstance(req, dict) else None
        if not isinstance(sid, str) or not sid:
            return
        strike = result["checks"].get("approval_not_rejected") == UNPROVED or self._split_attempt(req, result)
        if not strike:
            return
        count = self.session_strikes.get(sid, 0) + 1
        self.session_strikes[sid] = count
        if count >= FREEZE_THRESHOLD:
            self.frozen_sessions.add(sid)

    def _split_attempt(self, req, result):
        if result["checks"].get("approval_quorum_met") != FALSE:
            return False
        ov = self._ov(req)
        if ov is None:
            return False
        policy, state = self._parse_policy(ov.get("org_policy"))
        amount = self._amount(req)
        if state != PROVED or amount is None or amount > policy["staff_limit_units"]:
            return False
        now = epoch(req["now"])
        running = self._window_spent(self._root_id(), now, policy["split_window_s"])
        if result["decision"] == "accept":
            running -= amount
        return running + amount > policy["staff_limit_units"]

    # ---------- duress cascade ----------
    def _cascade_state(self, req, now, result):
        ov = self._ov(req)
        if ov is None or "duress_signals" not in ov or "duress_clears" not in ov:
            return UNPROVED
        policy, pol_state = self._parse_policy(ov.get("org_policy"))
        if pol_state != PROVED:
            return UNPROVED
        signals = ov.get("duress_signals") if isinstance(ov.get("duress_signals"), list) else None
        clears = ov.get("duress_clears") if isinstance(ov.get("duress_clears"), list) else None
        if signals is None or clears is None:
            return UNPROVED
        org = self._org()
        for env in signals:
            info = self._parse_duress(env, policy, now)
            if info is None:
                continue
            self.duress_approvers[info["approver"]] = info
        if org is not None:
            for env in clears:
                try:
                    if not self._signed(env, org.get("recovery_key"), DURESS_CLEAR_FIELDS_V4, "hap-duress-clear/1"):
                        continue
                    payload = env["payload"]
                    if payload["signer_key_id"] != org["recovery_key"]["kid"] or payload["org"] != org["org"]:
                        continue
                    for approver, info in list(self.duress_approvers.items()):
                        if info["digest"] == payload["duress_digest"]:
                            self.cleared_duress.add(info["digest"])
                            del self.duress_approvers[approver]
                except (KeyError, TypeError):
                    continue
        rid = req.get("request_id")
        signers = {name for name, _kid in self._presented_signers(req)}
        if isinstance(rid, str):
            self.inflight_signers.setdefault(rid, set()).update(signers)
            signers = signers | self.inflight_signers[rid]
        own_signal = any(self._parse_duress(env, policy, now) is not None for env in signals)
        if self.v41flags["duress_cascade_single_request_only"]:
            if not own_signal and result["checks"].get("approval_not_under_duress") == FALSE:
                result["checks"]["approval_not_under_duress"] = PROVED
                self._arm_override(req, self._amount(req), kind="approvals")
            return PROVED
        hit = None
        for name in signers:
            if name in self.duress_approvers:
                hit = name
                break
        if hit is None:
            # v4 keeps a sticky lock that blocks every later request. v4.1 blocks the bundles
            # that contain the approver. A bundle that does not, and that does not carry its
            # own signal, is not held by that lock.
            if not own_signal and result["checks"].get("approval_not_under_duress") == FALSE:
                result["checks"]["approval_not_under_duress"] = PROVED
                self._arm_override(req, self._amount(req), kind="approvals")
            return PROVED
        result["checks"]["approval_not_under_duress"] = FALSE
        self._silent = {"raised": True, "approver": hit}
        return FALSE

    def _parse_duress(self, env, policy, now):
        try:
            payload = env["payload"]
            holder = None
            for step in policy["steps"]:
                for approver in step["approvers"]:
                    if approver["approver"] == payload.get("approver") and approver["duress_key_id"] == payload.get("duress_key_id"):
                        holder = approver
            if holder is None or not self._signed(env, holder["duress_key"], DURESS_FIELDS_V4, "hap-duress/1"):
                return None
            when = _uint(payload["signal_at"], "signal_at")
            if not self._tie_reached(when, now):
                return None
            return {"approver": payload["approver"], "digest": envelope_digest(env), "request_id": payload.get("request_id")}
        except (ModelError, KeyError, TypeError):
            return None

    # ---------- external approvers ----------
    def _external_anchors(self):
        trust = self.fx.get("external_trust")
        if not isinstance(trust, dict) or not isinstance(trust.get("anchors"), dict):
            return {}
        return trust["anchors"]

    def _external_signatures_ok(self, req, now):
        ov = self._ov(req) or {}
        raw = ov.get("external_approvals")
        if not isinstance(raw, list) or not raw:
            return False
        return all(self._parse_external(env, req, now) is not None for env in raw)

    def _parse_external(self, env, req, now):
        try:
            payload = env["payload"]
            anchor = self._external_anchors().get(payload.get("approver_key_id"))
            if anchor is None or not self._signed(env, anchor, EXTERNAL_FIELDS, "hap-external-approval/1"):
                return None
            trust = self.fx.get("external_trust") or {}
            if payload.get("partner") != trust.get("partner"):
                return None
            if payload["request_id"] != req.get("request_id") or payload["tool"] != req.get("tool"):
                return None
            if payload["params_digest"] != digest_json(req.get("params")) or payload["delegation_ref"] != self._leaf():
                return None
            if not self._in_window(payload, now):
                return None
            return payload
        except (ModelError, KeyError, TypeError):
            return None

    def _external_state(self, req, now, result):
        if self._missing_key(req, "external_approvals"):
            return UNPROVED
        raw = self._ov(req).get("external_approvals")
        if not isinstance(raw, list):
            return UNPROVED
        anchors = set(self._external_anchors())
        for _name, kid in self._presented_signers(req):
            if kid in anchors:
                result["checks"]["approval_quorum_met"] = FALSE
                return FALSE
        if not raw:
            return PROVED
        parsed = [self._parse_external(env, req, now) for env in raw]
        if any(item is None for item in parsed):
            return FALSE
        if self._has_internal_responsible(req):
            return PROVED
        return FALSE

    def _has_internal_responsible(self, req):
        ov = self._ov(req) or {}
        policy, state = self._parse_policy(ov.get("org_policy"))
        if state != PROVED:
            return False
        last = policy["steps"][-1]["step"]
        responsible_role = policy["steps"][-1]["approvers"][0]["role"]
        anchors = set(self._external_anchors())
        for env in ov.get("approvals") or []:
            info = self._parse_approval(env)
            if info is None or not self._bound(info["payload"], req):
                continue
            if info["key_id"] in anchors:
                continue
            seat = self._seat(policy, info["approver"], info["key_id"])
            if seat is None:
                continue
            if seat[0] == last or seat[1]["role"] == responsible_role:
                return True
        return False

    # ---------- recurrence ----------
    def _recurrence_state(self, req, result):
        if "recurrence" not in req:
            return UNPROVED
        rec = req.get("recurrence")
        if rec is None:
            return PROVED
        if not isinstance(rec, dict) or set(rec) != {"job_id", "iteration"}:
            return FALSE
        job, iteration = rec["job_id"], rec["iteration"]
        if not isinstance(job, str) or not job or isinstance(iteration, bool) or not isinstance(iteration, int) or iteration < 1:
            return FALSE
        ov = self._ov(req)
        if ov is None or "org_policy" not in ov:
            return UNPROVED
        try:
            digest = envelope_digest(ov["org_policy"])
        except (KeyError, TypeError):
            return FALSE
        known = self.jobs.get(job)
        role_blocked = result["checks"].get("approver_role_current") == FALSE
        if known is not None and digest != known["policy_digest"] and not self._reauthorized(req, job, digest):
            if self.v41flags["recurrence_ignores_policy_change"] and not role_blocked:
                return PROVED
            return FALSE
        if role_blocked and not self.v41flags["recurrence_ignores_offboarding"]:
            return FALSE
        return PROVED

    def _reauthorized(self, req, job, digest):
        ov = self._ov(req) or {}
        env = ov.get("job_reauthorization")
        org = self._org()
        if org is None or not self._signed(env, org.get("policy_key"), REAUTH_FIELDS, "hap-job-reauthorization/1"):
            return False
        payload = env["payload"]
        try:
            return payload["org"] == org["org"] and payload["signer_key_id"] == org["policy_key"]["kid"] \
                and payload["job_id"] == job and payload["policy_digest"] == digest
        except (KeyError, TypeError):
            return False

    def _remember_job(self, req):
        rec = req.get("recurrence")
        if not isinstance(rec, dict):
            return
        ov = self._ov(req)
        if ov is None:
            return
        try:
            digest = envelope_digest(ov["org_policy"])
        except (KeyError, TypeError):
            return
        job = rec["job_id"]
        slot = self.jobs.setdefault(job, {"policy_digest": digest, "iterations": []})
        if self._reauthorized(req, job, digest):
            slot["policy_digest"] = digest
        slot["iterations"].append(rec["iteration"])

    # ---------- evidence bundle ----------
    def _evidence_state(self, req):
        if "evidence_bundle" not in req:
            return UNPROVED
        bundle = req.get("evidence_bundle")
        if bundle is None:
            return PROVED
        verified = _bundle.verify_evidence_bundle(bundle)
        checks = verified["checks"]
        fl = self.v41flags
        if fl["ignore_evidence_stripping"] and checks.get("records_present") == UNPROVED \
                and checks.get("digests_match") != FALSE and checks.get("signatures_valid") != FALSE \
                and checks.get("checkpoint_binds_log") != FALSE:
            return PROVED
        if fl["ignore_evidence_digest"] and checks.get("digests_match") == FALSE \
                and checks.get("records_present") == PROVED and checks.get("signatures_valid") == PROVED \
                and checks.get("checkpoint_binds_log") == PROVED and checks.get("trust_anchor_match") == PROVED:
            return PROVED
        if any(v == FALSE for v in checks.values()):
            return FALSE
        if any(v == UNPROVED for v in checks.values()):
            return UNPROVED
        return PROVED
