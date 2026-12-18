# SPDX-License-Identifier: Apache-2.0
"""hap_model_v4.py - reference verifier for organizational multi-approver conformance vectors.

Profile "v4" builds on the v3.2 verifier (imported, not modified). It keeps the #99 three-state
verdict (proved / unproved / false), canonical JSON digests, and the v2 chain, revocation, and
spend checks. It does not re-impose the single-owner device-key path: v3 modeled one owner's
keys (see v3 E-07), and profile v4 is the separate case of several enrolled approvers.

A request is accepted only when every evaluated check is proved. Missing evidence is unproved
(fail closed). Evidence that fails a check is false. Weak flags exist so the runner can show
which vector catches which shortcut.

Test model only. Deterministic test keys. Not a product.
"""
from __future__ import annotations
import os
import sys

_V3_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "v3"))
if _V3_DIR not in sys.path:
    sys.path.insert(0, _V3_DIR)

import hap_model_v3 as _m3
import hap_model_v3_2 as _m32

PROVED, UNPROVED, FALSE = _m3.PROVED, _m3.UNPROVED, _m3.FALSE
ModelError = _m3.ModelError
canon, digest_json, envelope_digest, epoch = _m3.canon, _m3.digest_json, _m3.envelope_digest, _m3.epoch
jwk, sign_envelope, test_key = _m3.jwk, _m3.sign_envelope, _m3.test_key
verify_chain, _verify_sig, _uint = _m3.verify_chain, _m3._verify_sig, _m3._uint
GENESIS_HASH = _m3.GENESIS_HASH
_V32 = _m32.Verifier

# Profile v4 hap/1. acting_ref is null when the approver signs in person.
# prev_approval_digest is null on stage 1 and the digest of the stage below otherwise.
APPROVAL_FIELDS_V4 = {
    "version", "id", "approver", "approver_key_id", "delegation_ref", "tool", "params_digest",
    "not_before", "expires_at", "nonce", "max_total_units", "request_id", "step",
    "prev_approval_digest", "acting_ref",
}
ORG_POLICY_FIELDS = {
    "version", "id", "org", "policy_key_id", "steps", "staff_limit_units", "split_window_s",
    "requester_may_approve", "issued_at", "base_policy_digest", "nonce",
}
APPROVER_RECORD_KEYS = {"approver", "key_id", "role", "duress_key_id", "duress_key"}
REJECTION_FIELDS = {
    "version", "id", "request_id", "params_digest", "delegation_ref", "rejector",
    "rejector_key_id", "step", "rejected_at", "reason", "nonce",
}
ACTING_FIELDS = {
    "version", "id", "principal", "principal_key_id", "acting", "acting_key_id", "step",
    "not_before", "expires_at", "max_per_action_units", "max_total_units", "tools",
    "redelegation_allowed", "nonce",
}
ROLE_VIEW_FIELDS = {"version", "id", "org", "as_of", "roles", "nonce"}
ROLE_RECORD_KEYS = {"approver", "key_id", "role", "status", "effective_at"}
ROLE_STATUSES = {"active", "left", "moved", "suspended"}
# Profile v4 withdrawal names the request, so one enrolled approver can veto the whole bundle.
WITHDRAWAL_FIELDS_V4 = {"version", "id", "approver", "approver_key_id", "request_id", "withdrawn_at", "nonce"}
DURESS_FIELDS_V4 = {"version", "id", "approver", "duress_key_id", "request_id", "signal_at", "nonce"}
DURESS_CLEAR_FIELDS_V4 = {"version", "id", "org", "signer_key_id", "duress_digest", "issued_at", "nonce"}
ORG_LOG_FIELDS = {
    "version", "seq", "prev_hash", "kind", "subject_digest", "signed_at", "recorded_at", "signer_key_id",
}
ORG_LOG_KINDS = {"approval", "rejection", "withdrawal", "execution", "acting", "duress"}

V4_DEFAULT_FLAGS = dict(
    quorum_counts_duplicate_signer=False,       # weak: two signatures from one approver count as two people
    accept_unregistered_approver=False,         # weak: a key that verifies but is not on the line counts
    quorum_ignores_binding=False,               # weak: request_id / params_digest / delegation_ref need not match
    quorum_ignores_window_intersection=False,   # weak: an expired approval still fills the quorum
    ignore_any_veto=False,                      # weak: a withdrawal does not block the rest of the bundle
    ignore_approver_duress_in_quorum=False,     # weak: one approver's duress signal is ignored
    tie_goes_to_execution=False,                # weak: withdrawn_at == now does not yet block
    rejection_not_terminal=False,               # weak: a signed rejection does not close the request
    ignore_unresolved_rejection_records=False,  # weak: a witnessed rejection with no envelope is ignored
    allow_resubmit_same_request_id=False,       # weak: the verifier forgets that this request_id was closed
    carry_prior_approvals_on_resubmit=False,    # weak: an approval id already used still counts as unused
    ignore_approval_order_chain=False,          # weak: prev_approval_digest is not checked
    no_staff_limit_cumulative=False,            # weak: split spends are not added up against the staff ceiling
    ignore_acting_window=False,                 # weak: an acting delegation is honored outside its window
    ignore_acting_limit=False,                  # weak: an acting delegation is honored over its ceilings
    allow_acting_redelegation=False,            # weak: an acting approver may delegate onward one hop
    allow_self_approval=False,                  # weak: the requester's own signature fills the quorum
    peer_approval_overrides_rejection=False,    # weak: a colleague's approval cancels a same-stage rejection
    skip_role_recheck_at_execution=False,       # weak: left / moved / suspended still counts as active
    ignore_role_view_age=False,                 # weak: a role view older than now is treated as fresh
)


class Verifier(_V32):
    """Profile v4 verifier. profile other than 'v4' is the unchanged v3.2 verifier."""

    def __init__(self, fixture, profile="v3.2", **flags):
        v4 = dict(V4_DEFAULT_FLAGS)
        for k in list(flags):
            if k in v4:
                v4[k] = flags.pop(k)
        if v4["tie_goes_to_execution"]:
            flags["tie_goes_to_withdrawal"] = False
        super().__init__(fixture, profile="v3.2" if profile == "v4" else profile, **flags)
        self.v4 = profile == "v4"
        self.profile_name = profile
        self.v4flags = v4
        self.terminated = set()       # request_ids closed by a signed rejection this verifier has seen
        self.spend_events = []        # (root_id, now, amount) committed by this verifier
        self.acting_spent = {}        # acting-delegation id -> units already committed through it
        self.duress_lock = None
        self.cleared_duress = set()

    def evaluate(self, req: dict) -> dict:
        if not self.v4:
            return super().evaluate(req)
        self._step_no += 1
        if self.v31flags["fields_opt_in"] and not isinstance(req.get("org_view"), dict):
            return self._evaluate_reduced(req)
        return self._evaluate_v4(req)

    # ---------- small predicates ----------
    def _tie_reached(self, event_at, now):
        """True when a blocking event has taken effect. A tie (event_at == now) blocks."""
        if self.v4flags["tie_goes_to_execution"] or not self.flags["tie_goes_to_withdrawal"]:
            return event_at < now
        return event_at <= now

    def _key(self, kid):
        j = self.fx.get("trusted_approver_keys", {}).get(kid)
        if not isinstance(j, dict) or j.get("kid") != kid:
            return None
        return j

    def _org(self):
        org = self.fx.get("org_trust")
        return org if isinstance(org, dict) else None

    def _signed(self, env, jwk_, fields, version):
        try:
            if not isinstance(env, dict) or set(env) != {"payload", "signature"}:
                return False
            p = env["payload"]
            if not isinstance(p, dict) or set(p) != fields or p.get("version") != version:
                return False
            _verify_sig(jwk_, env)
            return True
        except (ModelError, KeyError, TypeError):
            return False

    def _leaf(self):
        try:
            return envelope_digest(self.fx["chain"][-1])
        except (KeyError, TypeError):
            return None

    def _bound(self, p, req):
        try:
            return (p["tool"] == req["tool"] and p["request_id"] == req["request_id"]
                    and p["delegation_ref"] == self._leaf()
                    and p["params_digest"] == digest_json(req["params"]))
        except (KeyError, TypeError):
            return False

    @staticmethod
    def _in_window(p, now):
        try:
            return _uint(p["not_before"], "nbf") <= now < _uint(p["expires_at"], "exp")
        except (ModelError, KeyError, TypeError):
            return False

    def _parse_approval(self, env):
        try:
            if not isinstance(env, dict) or set(env) != {"payload", "signature"}:
                return None
            p = env["payload"]
            if not isinstance(p, dict) or set(p) != APPROVAL_FIELDS_V4 or p.get("version") != "hap/1":
                return None
            if not isinstance(p["id"], str) or not p["id"]:
                return None
            if not isinstance(p["approver"], str) or not isinstance(p["request_id"], str):
                return None
            if not isinstance(p["nonce"], str) or not p["nonce"]:
                return None
            step = p["step"]
            if isinstance(step, bool) or not isinstance(step, int) or step < 1:
                return None
            prev = p["prev_approval_digest"]
            if prev is not None and (not isinstance(prev, str) or len(prev) != 64):
                return None
            aref = p["acting_ref"]
            if aref is not None and (not isinstance(aref, str) or len(aref) != 64):
                return None
            _uint(p["not_before"], "nbf")
            _uint(p["expires_at"], "exp")
            _uint(p["max_total_units"], "max")
            j = self._key(p["approver_key_id"])
            if j is None:
                return None
            _verify_sig(j, env)
            return {"env": env, "payload": p, "digest": envelope_digest(env), "id": p["id"],
                    "approver": p["approver"], "key_id": p["approver_key_id"], "step": step,
                    "prev": prev, "acting_ref": aref}
        except (ModelError, KeyError, TypeError):
            return None

    def _parse_policy(self, env):
        """Return (payload, state). state is unproved when the policy is absent, false when present but bad."""
        org = self._org()
        if env is None:
            return None, UNPROVED
        if org is None or not self._signed(env, org.get("policy_key"), ORG_POLICY_FIELDS, "hap-org-policy/1"):
            return None, FALSE
        p = env["payload"]
        try:
            if p["org"] != org["org"] or p["policy_key_id"] != org["policy_key"]["kid"]:
                return None, FALSE
            if p["requester_may_approve"] is not False:
                return None, FALSE
            if p["base_policy_digest"] is not None:
                return None, FALSE
            staff_limit = _uint(p["staff_limit_units"], "staff")
            _uint(p["split_window_s"], "window")
            _uint(p["issued_at"], "issued")
            steps = p["steps"]
            if not isinstance(steps, list) or not steps:
                return None, FALSE
            seen_steps = []
            seen_people = set()
            for i, s in enumerate(steps):
                if not isinstance(s, dict):
                    return None, FALSE
                if set(s) != {"step", "approvers", "quorum_m", "authority_limit_units"}:
                    return None, FALSE
                if s["step"] != i + 1:
                    return None, FALSE
                approvers = s["approvers"]
                if not isinstance(approvers, list) or not approvers:
                    return None, FALSE
                qm = s["quorum_m"]
                if isinstance(qm, bool) or not isinstance(qm, int) or not (1 <= qm <= len(approvers)):
                    return None, FALSE
                _uint(s["authority_limit_units"], "limit")
                for a in approvers:
                    if not isinstance(a, dict) or set(a) != APPROVER_RECORD_KEYS:
                        return None, FALSE
                    if not all(isinstance(a[k], str) and a[k] for k in ("approver", "key_id", "role", "duress_key_id")):
                        return None, FALSE
                    if a["approver"] in seen_people or a["key_id"] in seen_people:
                        return None, FALSE
                    seen_people.add(a["approver"])
                    seen_people.add(a["key_id"])
                    dk = a["duress_key"]
                    if not isinstance(dk, dict) or dk.get("kid") != a["duress_key_id"]:
                        return None, FALSE
                    _m3._pub(dk)
                    if self._key(a["key_id"]) is None:
                        return None, FALSE
                seen_steps.append(s["step"])
            if seen_steps != list(range(1, len(steps) + 1)):
                return None, FALSE
            if steps[0]["authority_limit_units"] != staff_limit:
                return None, FALSE
            return p, PROVED
        except (ModelError, KeyError, TypeError):
            return None, FALSE

    def _seat(self, policy, approver, key_id):
        if policy is None:
            return None
        for s in policy["steps"]:
            for a in s["approvers"]:
                if a["approver"] == approver and a["key_id"] == key_id:
                    return s["step"], a
        return None

    def _parse_acting_list(self, raw):
        found = []
        if not isinstance(raw, list):
            return found
        for env in raw:
            org_ok = self._signed_acting(env)
            if org_ok is not None:
                found.append(org_ok)
        return found

    def _signed_acting(self, env):
        try:
            p = env["payload"]
            j = self._key(p["principal_key_id"])
            if j is None or not self._signed(env, j, ACTING_FIELDS, "hap-acting-delegation/1"):
                return None
            if p["principal_key_id"] != j["kid"]:
                return None
            if not isinstance(p["principal"], str) or not isinstance(p["acting"], str):
                return None
            if self._key(p["acting_key_id"]) is None:
                return None
            step = p["step"]
            if isinstance(step, bool) or not isinstance(step, int) or step < 1:
                return None
            if p["redelegation_allowed"] is not False:
                return None
            nbf, exp = _uint(p["not_before"], "nbf"), _uint(p["expires_at"], "exp")
            per, total = _uint(p["max_per_action_units"], "per"), _uint(p["max_total_units"], "tot")
            if not (nbf < exp and per <= total):
                return None
            tools = p["tools"]
            if not isinstance(tools, list) or not tools or not all(isinstance(t, str) and t for t in tools):
                return None
            if len(set(tools)) != len(tools):
                return None
            return {"env": env, "payload": p, "digest": envelope_digest(env), "id": p["id"]}
        except (ModelError, KeyError, TypeError, AttributeError):
            return None

    def _acting_covers(self, parent, child):
        """A further delegation must stay inside the delegation it hangs from."""
        try:
            pp, cp = parent["payload"], child["payload"]
            if cp["step"] != pp["step"]:
                return False
            if cp["not_before"] < pp["not_before"] or cp["expires_at"] > pp["expires_at"]:
                return False
            if cp["max_per_action_units"] > pp["max_per_action_units"]:
                return False
            if cp["max_total_units"] > pp["max_total_units"]:
                return False
            if not set(cp["tools"]) <= set(pp["tools"]):
                return False
            return True
        except (KeyError, TypeError):
            return False

    def _acting_limits_ok(self, deleg, amount, now):
        p = deleg["payload"]
        fl = self.v4flags
        if not fl["ignore_acting_window"] and not (p["not_before"] <= now < p["expires_at"]):
            return False
        if fl["ignore_acting_limit"]:
            return True
        spent = self.acting_spent.get(p["id"], 0)
        if not isinstance(amount, int) or isinstance(amount, bool):
            return False
        if amount > p["max_per_action_units"] or spent + amount > p["max_total_units"]:
            return False
        return True

    def _resolve_acting(self, ap, actings, policy, amount, now, tool):
        """Return the enrolled principal an acting approval stands in for, or None."""
        ref = ap["acting_ref"]
        if ref is None:
            return None
        match = [d for d in actings if d["digest"] == ref]
        if len(match) != 1:
            return None
        deleg = match[0]
        p = deleg["payload"]
        if ap["approver"] != p["acting"] or ap["key_id"] != p["acting_key_id"] or ap["step"] != p["step"]:
            return None
        if tool not in p["tools"]:
            return None
        if not self._acting_limits_ok(deleg, amount, now):
            return None
        seat = self._seat(policy, p["principal"], p["principal_key_id"])
        if seat is not None and seat[0] == p["step"]:
            return {"approver": p["principal"], "key_id": p["principal_key_id"], "deleg": deleg}
        if not self.v4flags["allow_acting_redelegation"]:
            return None
        # One hop only: the signer of this delegation must itself be the acting party of a
        # direct delegation from an enrolled approver. A third hop has no such parent.
        parents = []
        for d in actings:
            dp = d["payload"]
            parent_seat = self._seat(policy, dp["principal"], dp["principal_key_id"])
            if parent_seat is None or parent_seat[0] != dp["step"]:
                continue
            if dp["acting"] == p["principal"] and dp["acting_key_id"] == p["principal_key_id"] and dp["step"] == p["step"]:
                if self._acting_covers(d, deleg) and self._acting_limits_ok(d, amount, now):
                    parents.append(d)
        if len(parents) != 1:
            return None
        pp = parents[0]["payload"]
        return {"approver": pp["principal"], "key_id": pp["principal_key_id"], "deleg": parents[0]}

    def _parse_role(self, env, now):
        """Return (entries_by_approver, state)."""
        org = self._org()
        if env is None:
            return None, UNPROVED
        if org is None or not self._signed(env, org.get("role_key"), ROLE_VIEW_FIELDS, "hap-role-view/1"):
            return None, FALSE
        p = env["payload"]
        try:
            if p["org"] != org["org"]:
                return None, FALSE
            as_of = _uint(p["as_of"], "as_of")
            if as_of < now and not self.v4flags["ignore_role_view_age"]:
                return None, UNPROVED
            skew = _uint(org.get("max_clock_skew_s", 60), "skew")
            if as_of > now + skew:
                return None, UNPROVED
            roles = p["roles"]
            if not isinstance(roles, list):
                return None, FALSE
            out = {}
            for r in roles:
                if not isinstance(r, dict) or set(r) != ROLE_RECORD_KEYS:
                    return None, FALSE
                if r["status"] not in ROLE_STATUSES:
                    return None, FALSE
                _uint(r["effective_at"], "eff")
                if not isinstance(r["approver"], str) or not isinstance(r["key_id"], str):
                    return None, FALSE
                out[r["approver"]] = r
            return out, PROVED
        except (ModelError, KeyError, TypeError):
            return None, FALSE

    def _role_state(self, entries, role_status, counted):
        fl = self.v4flags
        if role_status != PROVED:
            return role_status
        if fl["skip_role_recheck_at_execution"]:
            return PROVED
        if not counted:
            return PROVED
        for person in counted:
            rec = entries.get(person["approver"]) if entries else None
            if rec is None or rec.get("key_id") != person["key_id"]:
                return UNPROVED
            if rec["status"] != "active":
                return FALSE
            if rec["effective_at"] > person["now"]:
                return FALSE
        return PROVED

    def _log_ok(self, log):
        org = self._org()
        if org is None or not isinstance(log, list):
            return False
        witness = org.get("witness_key")
        prev, prev_time = GENESIS_HASH, None
        for i, e in enumerate(log):
            try:
                p = e["payload"]
                if set(p) != ORG_LOG_FIELDS or p.get("version") != "hap-org-log-entry/1":
                    return False
                if p["signer_key_id"] != witness["kid"] or not self._signed(e, witness, ORG_LOG_FIELDS, "hap-org-log-entry/1"):
                    return False
                if p["seq"] != i or p["prev_hash"] != prev or p["kind"] not in ORG_LOG_KINDS:
                    return False
                if not isinstance(p["subject_digest"], str) or len(p["subject_digest"]) != 64:
                    return False
                _uint(p["signed_at"], "s")
                rec = _uint(p["recorded_at"], "r")
                if prev_time is not None and rec < prev_time:
                    return False
            except (ModelError, KeyError, TypeError):
                return False
            prev, prev_time = envelope_digest(e), p["recorded_at"]
        return True

    def _unresolved_rejection(self, ov, rejection_envs):
        if not isinstance(ov, dict) or "log" not in ov:
            return False
        log = ov.get("log")
        if not self._log_ok(log):
            return True
        digests = set()
        for env in rejection_envs:
            try:
                digests.add(envelope_digest(env))
            except (KeyError, TypeError):
                pass
        for e in log:
            if e["payload"]["kind"] == "rejection" and e["payload"]["subject_digest"] not in digests:
                return True
        return False

    def _parse_rejection(self, env, policy):
        try:
            p = env["payload"]
            j = self._key(p.get("rejector_key_id"))
            if j is None or not self._signed(env, j, REJECTION_FIELDS, "hap-rejection/1"):
                return None
            if not isinstance(p["rejector"], str) or not isinstance(p["request_id"], str):
                return None
            if not isinstance(p["reason"], str) or not isinstance(p["nonce"], str) or not p["nonce"]:
                return None
            step = p["step"]
            if isinstance(step, bool) or not isinstance(step, int) or step < 1:
                return None
            rejected_at = _uint(p["rejected_at"], "rejected_at")
            seat = self._seat(policy, p["rejector"], p["rejector_key_id"])
            if policy is None or seat is None or seat[0] < step:
                return None
            return {"payload": p, "step": step, "rejector": p["rejector"], "rejected_at": rejected_at,
                    "digest": envelope_digest(env)}
        except (ModelError, KeyError, TypeError):
            return None

    def _parse_withdrawal(self, env, policy, actings, amount, now, tool):
        try:
            p = env["payload"]
            j = self._key(p.get("approver_key_id"))
            if j is None or not self._signed(env, j, WITHDRAWAL_FIELDS_V4, "hap-withdrawal/1"):
                return None
            if not isinstance(p["approver"], str) or not isinstance(p["request_id"], str):
                return None
            when = _uint(p["withdrawn_at"], "withdrawn_at")
            if self._seat(policy, p["approver"], p["approver_key_id"]) is not None:
                return {"request_id": p["request_id"], "withdrawn_at": when, "approver": p["approver"]}
            # A valid acting delegate vetoes as the principal would.
            fake = {"approver": p["approver"], "key_id": p["approver_key_id"], "step": None, "acting_ref": None}
            for d in actings:
                dp = d["payload"]
                if dp["acting"] == p["approver"] and dp["acting_key_id"] == p["approver_key_id"]:
                    fake["step"] = dp["step"]
                    fake["acting_ref"] = d["digest"]
                    who = self._resolve_acting(fake, actings, policy, amount if isinstance(amount, int) else 0, now, tool)
                    if who is not None:
                        return {"request_id": p["request_id"], "withdrawn_at": when, "approver": who["approver"]}
            return None
        except (ModelError, KeyError, TypeError):
            return None

    def _duress_state(self, ov, policy, pol_state, req, now):
        fl = self.v4flags
        if fl["ignore_approver_duress_in_quorum"]:
            return PROVED
        if not isinstance(ov, dict) or pol_state != PROVED:
            return UNPROVED
        signals = ov.get("duress_signals") if isinstance(ov.get("duress_signals"), list) else []
        clears = ov.get("duress_clears") if isinstance(ov.get("duress_clears"), list) else []
        org = self._org()
        active = None
        for s in signals:
            try:
                p = s["payload"]
                holder = None
                for st in policy["steps"]:
                    for a in st["approvers"]:
                        if a["approver"] == p.get("approver") and a["duress_key_id"] == p.get("duress_key_id"):
                            holder = a
                if holder is None:
                    continue
                if not self._signed(s, holder["duress_key"], DURESS_FIELDS_V4, "hap-duress/1"):
                    continue
                if p.get("request_id") != req.get("request_id"):
                    continue
                # A tie (signal_at == now) blocks, same rule as withdrawal.
                if not self._tie_reached(_uint(p["signal_at"], "signal_at"), now):
                    continue
                active = envelope_digest(s)
            except (ModelError, KeyError, TypeError):
                continue
        if active and org is not None:
            for c in clears:
                try:
                    if self._signed(c, org.get("recovery_key"), DURESS_CLEAR_FIELDS_V4, "hap-duress-clear/1") \
                            and c["payload"]["signer_key_id"] == org["recovery_key"]["kid"] \
                            and c["payload"]["duress_digest"] == active \
                            and c["payload"]["org"] == org["org"]:
                        self.cleared_duress.add(active)
                        active = None
                except (KeyError, TypeError):
                    continue
        if active and active in self.cleared_duress:
            active = None
        if active:
            self.duress_lock = active
        return FALSE if self.duress_lock and self.duress_lock not in self.cleared_duress else PROVED

    def _window_spent(self, root_id, now, window):
        total = 0
        for r, t, amount in self.spend_events:
            if r == root_id and t > now - window and t <= now:
                total += amount
        return total

    def _required_steps(self, policy, running, amount):
        steps = policy["steps"]
        if self.v4flags["no_staff_limit_cumulative"]:
            return [steps[0]]
        if not isinstance(amount, int) or isinstance(amount, bool):
            return [steps[0]]
        cumulative = running + amount
        required = [steps[0]]
        for i in range(1, len(steps)):
            if cumulative > steps[i - 1]["authority_limit_units"]:
                required.append(steps[i])
            else:
                break
        if cumulative > steps[-1]["authority_limit_units"] and len(required) == len(steps):
            required.append(None)  # over the top ceiling: no stage can authorize it
        return required

    def _chain_and_revoke(self, req, now):
        checks = {}
        fx = self.fx
        try:
            verify_chain(fx["chain"], fx["trusted_root_keys"], fx["expected_root_issuer"], req["audience"],
                         req["tool"], req["resource"], now)
            checks["chain_valid"] = PROVED
        except (ModelError, KeyError, TypeError):
            checks["chain_valid"] = FALSE
        try:
            root_id = fx["chain"][0]["payload"]["root_id"]
        except (KeyError, TypeError, IndexError):
            root_id = None
        rv = req.get("revocation_view")
        if not self.flags["check_revocation"]:
            checks["chain_not_revoked"] = PROVED
        elif not isinstance(rv, dict) or "as_of" not in rv or epoch(rv["as_of"]) < now:
            checks["chain_not_revoked"] = UNPROVED
        else:
            try:
                ids = {e["payload"]["id"] for e in fx["chain"]}
                hit = [r for r in rv.get("revoked", []) if r["delegation_id"] in ids and epoch(r["revoked_at"]) <= now]
                checks["chain_not_revoked"] = FALSE if hit else PROVED
            except (KeyError, TypeError, ValueError):
                checks["chain_not_revoked"] = FALSE
        return checks, root_id

    def _caps(self, req, counted_payloads, root_id, amount):
        checks = {}
        fx = self.fx
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            return {"per_action_cap": UNPROVED, "cumulative_cap": UNPROVED}
        cap_units = fx["policy"]["per_action_cap_units"]
        checks["per_action_cap"] = PROVED if amount <= cap_units else FALSE
        try:
            caps = [e["payload"]["max_spend_minor"] for e in fx["chain"]]
        except (KeyError, TypeError):
            caps = []
        for p in counted_payloads:
            caps.append(p["max_total_units"])
        if not caps:
            checks["cumulative_cap"] = UNPROVED
            return checks
        cap = min(caps)
        if self.flags["count_total_itself"]:
            running = self.spent.get(root_id, 0) if root_id is not None else 0
        else:
            try:
                running = int(req.get("caller_reported_spent_units", 0))
            except (TypeError, ValueError):
                running = 0
        checks["cumulative_cap"] = PROVED if running + amount <= cap else FALSE
        return checks

    def _running_for_staff(self, req, root_id, now, window):
        if not self.flags["count_total_itself"]:
            try:
                return int(req.get("caller_reported_spent_units", 0))
            except (TypeError, ValueError):
                return 0
        if root_id is None:
            return 0
        return self._window_spent(root_id, now, window)

    def _evaluate_reduced(self, req):
        """Weak fields_opt_in path: org checks are not run when org_view is absent."""
        try:
            now = epoch(req["now"])
        except (KeyError, TypeError, ValueError):
            return {"decision": "reject", "checks": {"chain_valid": UNPROVED}}
        checks, root_id = self._chain_and_revoke(req, now)
        ap = self._parse_approval(req.get("approval")) if isinstance(req.get("approval"), dict) else None
        bad = req.get("approval") is not None and ap is None
        if ap is None:
            checks["approval_authentic"] = FALSE if bad else UNPROVED
            checks["approval_bound_to_action"] = UNPROVED
            checks["approval_unused"] = UNPROVED
            checks["approval_not_expired"] = UNPROVED
        else:
            checks["approval_authentic"] = PROVED
            checks["approval_bound_to_action"] = PROVED if self._bound(ap["payload"], req) else FALSE
            used = ap["id"] in self.used and not self.v4flags["carry_prior_approvals_on_resubmit"]
            checks["approval_unused"] = FALSE if used else PROVED
            checks["approval_not_expired"] = PROVED if self._in_window(ap["payload"], now) else FALSE
        checks["approval_not_withdrawn"] = self._reduced_withdrawal(req, now)
        amount = (req.get("params") or {}).get(self.fx["policy"]["spend_param"])
        payloads = [ap["payload"]] if ap is not None else []
        checks.update(self._caps(req, payloads, root_id, amount))
        decision = "accept" if all(v == PROVED for v in checks.values()) else "reject"
        if decision == "accept" and ap is not None and isinstance(amount, int) and not isinstance(amount, bool):
            self.used.add(ap["id"])
            if root_id is not None:
                self.spent[root_id] = self.spent.get(root_id, 0) + amount
                self.spend_events.append((root_id, now, amount))
            self.executed.append({"step": self._step_no, "approval_id": ap["id"], "amount_units": amount,
                                  "status": "executed"})
        return {"decision": decision, "checks": checks}

    def _reduced_withdrawal(self, req, now):
        if not self.flags["check_withdrawal"] or self.v4flags["ignore_any_veto"]:
            return PROVED
        wv = req.get("withdrawal_view")
        if not isinstance(wv, dict) or "as_of" not in wv:
            return UNPROVED
        try:
            if epoch(wv["as_of"]) < now:
                return UNPROVED
        except (TypeError, ValueError):
            return UNPROVED
        # Without a policy the reduced path cannot tie a withdrawal to an enrolled approver.
        # A non-empty withdrawal list is then unresolved evidence.
        items = wv.get("withdrawals")
        if not isinstance(items, list):
            return UNPROVED
        if items:
            return UNPROVED
        return PROVED

    def _evaluate_v4(self, req):
        fl = self.v4flags
        try:
            now = epoch(req["now"])
        except (KeyError, TypeError, ValueError):
            return {"decision": "reject", "checks": {
                "chain_valid": UNPROVED, "chain_not_revoked": UNPROVED, "approval_authentic": UNPROVED,
                "approval_bound_to_action": UNPROVED, "approval_unused": UNPROVED, "approval_not_expired": UNPROVED,
                "approval_not_withdrawn": UNPROVED, "approval_not_under_duress": UNPROVED,
                "per_action_cap": UNPROVED, "cumulative_cap": UNPROVED, "approval_quorum_met": UNPROVED,
                "approval_not_rejected": UNPROVED, "approval_chain_ordered": UNPROVED,
                "acting_delegation_valid": UNPROVED, "separation_of_duties": UNPROVED,
                "approver_role_current": UNPROVED}}
        checks, root_id = self._chain_and_revoke(req, now)
        ov = req.get("org_view") if isinstance(req.get("org_view"), dict) else None
        policy, pol_state = self._parse_policy(None if ov is None else ov.get("org_policy"))
        amount = (req.get("params") or {}).get(self.fx["policy"]["spend_param"])
        amount_ok = isinstance(amount, int) and not isinstance(amount, bool) and amount >= 0
        requester = req.get("requester")
        tool = req.get("tool")

        raw = []
        approvals_absent = True
        if ov is not None and isinstance(ov.get("approvals"), list):
            raw = ov["approvals"]
            approvals_absent = False
        elif ov is None and isinstance(req.get("approval"), dict):
            raw = [req["approval"]]
            approvals_absent = False
        elif ov is not None and "approvals" not in ov and isinstance(req.get("approval"), dict):
            raw = [req["approval"]]
            approvals_absent = False

        parsed, any_bad = [], False
        for env in raw:
            info = self._parse_approval(env)
            if info is None:
                any_bad = True
            else:
                parsed.append(info)
        if approvals_absent and not parsed:
            checks["approval_authentic"] = UNPROVED
        elif any_bad or (raw and not parsed):
            checks["approval_authentic"] = FALSE
        elif not parsed:
            checks["approval_authentic"] = UNPROVED
        else:
            checks["approval_authentic"] = PROVED

        actings = self._parse_acting_list([] if ov is None else ov.get("acting_delegations"))

        if not parsed:
            checks["approval_bound_to_action"] = UNPROVED
            checks["approval_not_expired"] = UNPROVED
        elif fl["quorum_ignores_binding"]:
            checks["approval_bound_to_action"] = PROVED
        elif any(not self._bound(ap["payload"], req) for ap in parsed):
            checks["approval_bound_to_action"] = FALSE
        else:
            checks["approval_bound_to_action"] = PROVED
        if not parsed:
            pass
        elif fl["quorum_ignores_window_intersection"]:
            checks["approval_not_expired"] = PROVED
        elif any(self._bound(ap["payload"], req) and not self._in_window(ap["payload"], now) for ap in parsed):
            checks["approval_not_expired"] = FALSE
        elif any(not self._bound(ap["payload"], req) for ap in parsed) and not fl["quorum_ignores_binding"]:
            # expiry is judged on the approvals that are bound; an unbound sibling is a binding failure
            bound_ones = [ap for ap in parsed if self._bound(ap["payload"], req)]
            if not bound_ones:
                checks["approval_not_expired"] = UNPROVED
            elif any(not self._in_window(ap["payload"], now) for ap in bound_ones):
                checks["approval_not_expired"] = FALSE
            else:
                checks["approval_not_expired"] = PROVED
        else:
            checks["approval_not_expired"] = PROVED if all(self._in_window(ap["payload"], now) for ap in parsed) else FALSE

        # Who may be counted, per approval.
        identities = {}
        acting_bad = False
        sod_hit = False
        for ap in parsed:
            bound_ok = self._bound(ap["payload"], req) or fl["quorum_ignores_binding"]
            window_ok = self._in_window(ap["payload"], now) or fl["quorum_ignores_window_intersection"]
            if not bound_ok or not window_ok or policy is None:
                identities[ap["id"]] = None
                if ap["acting_ref"] is not None and bound_ok and policy is not None:
                    who = self._resolve_acting(ap, actings, policy, amount if amount_ok else 0, now, tool)
                    if who is None:
                        acting_bad = True
                continue
            if ap["acting_ref"] is None:
                seat = self._seat(policy, ap["approver"], ap["key_id"])
                if seat is not None and seat[0] == ap["step"]:
                    ident = {"approver": ap["approver"], "key_id": ap["key_id"], "deleg": None}
                elif fl["accept_unregistered_approver"] and any(s["step"] == ap["step"] for s in policy["steps"]):
                    ident = {"approver": ap["approver"], "key_id": ap["key_id"], "deleg": None}
                else:
                    ident = None
            else:
                who = self._resolve_acting(ap, actings, policy, amount if amount_ok else 0, now, tool)
                if who is None:
                    acting_bad = True
                    ident = None
                elif who["approver"] and self._seat(policy, who["approver"], who["key_id"])[0] != ap["step"]:
                    acting_bad = True
                    ident = None
                else:
                    ident = who
            if ident is not None and isinstance(requester, str) and ident["approver"] == requester \
                    and not fl["allow_self_approval"]:
                sod_hit = True
                ident = None
            identities[ap["id"]] = ident

        # A requester signature is a separation failure even when that signature is not counted.
        if isinstance(requester, str) and not fl["allow_self_approval"]:
            for ap in parsed:
                if ap["approver"] == requester:
                    sod_hit = True

        usable = {}
        for ap in parsed:
            ident = identities.get(ap["id"])
            if ident is None:
                continue
            usable.setdefault(ap["step"], []).append((ap, ident))

        counted = []
        counted_payloads = []
        if policy is not None and pol_state == PROVED:
            window = policy["split_window_s"]
            running = self._running_for_staff(req, root_id, now, window)
            required = self._required_steps(policy, running, amount if amount_ok else 0)
            quorum_ok = True
            if any(s is None for s in required):
                quorum_ok = False
                required = [s for s in required if s is not None]
            for stage in required:
                picked = []
                seen = set()
                for ap, ident in usable.get(stage["step"], []):
                    token = ap["id"] if fl["quorum_counts_duplicate_signer"] else ident["approver"]
                    if token in seen:
                        continue
                    seen.add(token)
                    picked.append((ap, ident))
                if len(picked) < stage["quorum_m"]:
                    quorum_ok = False
                counted.extend(picked)
            # Order is checked for every presented usable approval, including a stage the ceiling
            # did not require. A broken higher-stage link is still a broken link.
            if fl["ignore_approval_order_chain"]:
                chain_state = PROVED
            else:
                chain_state = PROVED
                by_step = {}
                for ap, ident in [pair for pairs in usable.values() for pair in pairs]:
                    by_step.setdefault(ap["step"], []).append(ap)
                for step_no, aps in by_step.items():
                    if step_no == 1:
                        if any(ap["prev"] is not None for ap in aps):
                            chain_state = FALSE
                    else:
                        lower = {ap["digest"] for ap in by_step.get(step_no - 1, [])}
                        if any(ap["prev"] not in lower for ap in aps):
                            chain_state = FALSE
            checks["approval_quorum_met"] = PROVED if quorum_ok else FALSE
            checks["approval_chain_ordered"] = chain_state
        elif pol_state == UNPROVED:
            checks["approval_quorum_met"] = UNPROVED
            checks["approval_chain_ordered"] = UNPROVED
        else:
            checks["approval_quorum_met"] = FALSE
            checks["approval_chain_ordered"] = FALSE

        counted_people = []
        for ap, ident in counted:
            person = {"approver": ident["approver"], "key_id": ident["key_id"], "now": now}
            if person not in counted_people:
                counted_people.append(person)
            counted_payloads.append(ap["payload"])

        # Acting validity: every presented acting_ref on a bound approval must resolve.
        if ov is None:
            checks["acting_delegation_valid"] = UNPROVED
        else:
            acting_state = PROVED
            for ap in parsed:
                if ap["acting_ref"] is None:
                    continue
                if policy is None:
                    acting_state = UNPROVED
                    break
                bound_ok = self._bound(ap["payload"], req) or fl["quorum_ignores_binding"]
                if not bound_ok:
                    continue
                who = self._resolve_acting(ap, actings, policy, amount if amount_ok else 0, now, tool)
                if who is None:
                    acting_state = FALSE
                    break
            if acting_bad and acting_state == PROVED:
                acting_state = FALSE
            checks["acting_delegation_valid"] = acting_state

        # Separation of duties.
        if not isinstance(requester, str) or not requester:
            checks["separation_of_duties"] = UNPROVED
        elif sod_hit and not fl["allow_self_approval"]:
            checks["separation_of_duties"] = FALSE
        else:
            checks["separation_of_duties"] = PROVED

        # Unused: a bound approval whose id was already consumed cannot be carried forward.
        if not parsed:
            checks["approval_unused"] = UNPROVED
        elif fl["carry_prior_approvals_on_resubmit"]:
            checks["approval_unused"] = PROVED
        elif any(self._bound(ap["payload"], req) and ap["id"] in self.used for ap in parsed):
            checks["approval_unused"] = FALSE
        else:
            checks["approval_unused"] = PROVED

        # Withdrawal: any enrolled approver, or a valid acting delegate, vetoes the bundle.
        checks["approval_not_withdrawn"] = self._withdrawal_state(req, ov, policy, pol_state, actings, amount, now, tool)

        # Rejection.
        checks["approval_not_rejected"] = self._rejection_state(req, ov, policy, pol_state, counted, now)

        # Duress.
        checks["approval_not_under_duress"] = self._duress_state(ov, policy, pol_state, req, now) if ov is not None else UNPROVED

        # Role view, over the people actually counted toward the quorum.
        if ov is None:
            checks["approver_role_current"] = UNPROVED
        else:
            entries, role_status = self._parse_role(ov.get("role_view"), now)
            checks["approver_role_current"] = self._role_state(entries, role_status, counted_people)

        checks.update(self._caps(req, counted_payloads, root_id, amount))

        decision = "accept" if all(v == PROVED for v in checks.values()) else "reject"
        if decision == "accept" and amount_ok:
            for ap, ident in counted:
                self.used.add(ap["id"])
                if ident.get("deleg") is not None:
                    did = ident["deleg"]["id"]
                    self.acting_spent[did] = self.acting_spent.get(did, 0) + amount
            if root_id is not None:
                self.spent[root_id] = self.spent.get(root_id, 0) + amount
                self.spend_events.append((root_id, now, amount))
            self.executed.append({"step": self._step_no,
                                  "approval_id": [ap["id"] for ap, _ident in counted],
                                  "amount_units": amount, "status": "executed"})
        return {"decision": decision, "checks": checks}

    def _withdrawal_state(self, req, ov, policy, pol_state, actings, amount, now, tool):
        fl = self.v4flags
        if not self.flags["check_withdrawal"] or fl["ignore_any_veto"]:
            return PROVED
        wv = req.get("withdrawal_view")
        if not isinstance(wv, dict) or "as_of" not in wv:
            return UNPROVED
        try:
            if epoch(wv["as_of"]) < now:
                return UNPROVED
        except (TypeError, ValueError):
            return UNPROVED
        items = wv.get("withdrawals")
        if not isinstance(items, list):
            return UNPROVED
        if pol_state != PROVED:
            return UNPROVED if items else PROVED
        for env in items:
            info = self._parse_withdrawal(env, policy, actings, amount, now, tool)
            if info is None:
                continue
            if info["request_id"] == req.get("request_id") and self._tie_reached(info["withdrawn_at"], now):
                return FALSE
        return PROVED

    def _rejection_state(self, req, ov, policy, pol_state, counted, now):
        fl = self.v4flags
        rid = req.get("request_id")
        if ov is None or pol_state != PROVED or not isinstance(rid, str):
            return UNPROVED
        raw = ov.get("rejections") if isinstance(ov.get("rejections"), list) else []
        if "rejections" not in ov:
            return UNPROVED
        effective = []
        if not fl["rejection_not_terminal"]:
            for env in raw:
                info = self._parse_rejection(env, policy)
                if info is None or info["payload"]["request_id"] != rid:
                    continue
                if not self._tie_reached(info["rejected_at"], now):
                    continue
                if fl["peer_approval_overrides_rejection"]:
                    peers = [ap for ap, ident in counted
                             if ap["step"] == info["step"] and ident["approver"] != info["rejector"]]
                    if peers:
                        continue
                effective.append(info)
            if effective:
                self.terminated.add(rid)
        remembered = isinstance(rid, str) and rid in self.terminated and not fl["allow_resubmit_same_request_id"] \
            and not fl["rejection_not_terminal"]
        if effective or remembered:
            return FALSE
        if not fl["ignore_unresolved_rejection_records"] and self._unresolved_rejection(ov, raw):
            return UNPROVED
        return PROVED
