# SPDX-License-Identifier: Apache-2.0
"""hap_model_v5.py — reference verifier for profile "v5".

Profile "v5" subclasses the v4.1 verifier (imported from ../v4_1/, not modified). It keeps the
#99 three-state verdict (proved / unproved / false), canonical JSON digests, and deterministic
test-only Ed25519 keys. A request is accepted only when every evaluated check is proved.
Missing evidence is unproved. Evidence that fails a check is false.

Profile "v5" is the solo-founder fleet case: one human principal, a manager agent, and many
worker agents. It does not replace the v4 multi-approver rules. Those still apply when the
profile is "v4.1" or earlier. v5 rules run only for verifier_profile "v5".

The checks cover fan-out budget and non-renewable shell windows, attenuation-only
sub-delegation, the human-only high-risk barrier (including permanent-delete disclosure),
cascading revocation, swarm caps and sibling freeze, the low-risk fleet envelope, relayed
instructions, time-bounded acting with founder return, the single-writer lock, the six
delivery stages, joint consent, and an offline fleet evidence bundle.

This code cannot remove the gaps it names. A founder who signs a wide policy has approved
that width. A call that never reaches the verifier is invisible. A compromised verifier host
can skip every check. A same-UID process can rewrite a local lock file. A manual paste
channel is only as honest as the text a person types back.

Status: draft for discussion, written as an individual contributor. Not an official artifact
of any body. Test-only deterministic keys. Reference model only, not a product.
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_V41_DIR = os.path.abspath(os.path.join(_HERE, "..", "v4_1"))
if _V41_DIR not in sys.path:
    sys.path.insert(0, _V41_DIR)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import hap_model_v4_1 as _v41

PROVED, UNPROVED, FALSE = _v41.PROVED, _v41.UNPROVED, _v41.FALSE
ModelError = _v41.ModelError
canon, digest_json, envelope_digest = _v41.canon, _v41.digest_json, _v41.envelope_digest
jwk, sign_envelope, test_key = _v41.jwk, _v41.sign_envelope, _v41.test_key
_verify_sig, _uint = _v41._verify_sig, _v41._uint
GENESIS_HASH = _v41.GENESIS_HASH
_V41 = _v41.Verifier

STAGES = (
    "posted",
    "delivered",
    "read",
    "substantive_reply",
    "original_recipient_intake",
    "user_received",
)
STAGE_INDEX = {name: i for i, name in enumerate(STAGES)}
SUPPLY_CLAIMS = {"gap", "install_is_grant", "login_is_grant"}
REVOCATION_SCOPES = {"root_approval_id", "campaign_id", "manager_key_id", "sub_delegation_id"}
KINDS = {"execute", "allocate", "write", "completion"}
BOUNDARY_TOLERANCE = 1

POLICY_FIELDS = {
    "version", "id", "root_principal", "root_key_id", "campaign_id", "root_approval_id",
    "allowed_tools", "allowed_domains", "allowed_resources",
    "root_human_cap_units", "root_max_calls", "campaign_cap_units",
    "micro_cap_units", "human_only_actions", "joint_consent_actions",
    "max_depth", "max_concurrent", "max_calls_per_window", "rate_window_s",
    "anomaly_triggers", "envelope_not_before", "envelope_expires_at",
    "escalation_timeout_s", "issued_at", "base_policy_digest", "nonce",
}
SUB_FIELDS = {
    "version", "id", "root_approval_id", "campaign_id", "depth",
    "issuer", "issuer_key_id", "delegatee", "delegatee_key_id",
    "parent_delegation_digest", "root_approval_digest",
    "tools", "domains", "resources", "budget_units", "max_calls",
    "redelegation_depth_left", "not_before", "expires_at", "nonce",
}
USAGE_FIELDS = {
    "version", "id", "root_approval_id", "campaign_id", "as_of",
    "executed_units", "reserved_units", "executed_calls", "reserved_calls",
    "campaign_executed_units", "campaign_reserved_units",
    "per_node", "active_concurrent", "window_calls",
    "accounted_request_ids", "serialization_atomic", "log_head", "nonce",
}
NODE_KEYS = {
    "node_id", "budget_units", "allocated_to_children_units", "executed_units", "reserved_units",
}
REVOCATION_FIELDS = {
    "version", "id", "scope", "target_id", "revoker", "revoker_key_id",
    "revoked_at", "reason", "nonce",
}
FREEZE_FIELDS = {
    "version", "id", "root_approval_id", "campaign_id", "trigger_worker_id",
    "trigger_kind", "trigger_evidence_digest", "frozen_at", "state", "unlock_ref", "nonce",
}
UNLOCK_FIELDS = {
    "version", "id", "principal", "principal_key_id", "root_approval_id",
    "campaign_id", "freeze_id", "unlocked_at", "nonce",
}
WORK_FIELDS = {
    "version", "id", "root_approval_id", "issuer", "issuer_key_id",
    "start_at", "hard_stop_at", "max_shell_calls", "shell_calls_used", "nonce",
}
ONE_TIME_FIELDS = {
    "version", "id", "approver", "approver_key_id", "request_id", "params_digest",
    "tool", "root_approval_id", "not_before", "expires_at", "nonce",
}
DISCLOSURE_FIELDS = {
    "version", "id", "root_approval_id", "request_id", "target", "scope_bytes",
    "irreversible", "disclosure_digest", "issued_at", "nonce",
}
ACTING_FIELDS = {
    "version", "id", "principal", "principal_key_id", "acting", "acting_key_id",
    "not_before", "expires_at", "allowed_tools", "excluded_actions", "nonce",
}
RETURN_FIELDS = {
    "version", "id", "principal", "principal_key_id", "acting_id",
    "founder_returned_at", "nonce",
}
WRITER_FIELDS = {
    "version", "id", "root_approval_id", "target", "writer", "writer_key_id",
    "registered_at", "nonce",
}
RELAY_FIELDS = {
    "version", "id", "relayer", "relayer_key_id", "claimed_principal",
    "request_id", "params_digest", "quoted_text", "nonce",
}
ESCALATION_FIELDS = {
    "version", "id", "request_id", "params_digest", "opened_at", "deadline_at", "nonce",
}
CONSENT_FIELDS = {
    "version", "id", "principal", "principal_key_id", "request_id", "params_digest",
    "tool", "not_before", "expires_at", "nonce",
}
LOG_KEYS = {"kind", "subject_digest", "recorded_at"}
FLEET_KEYS = (
    "fleet_policy", "sub_delegation_chain", "revocation_view", "usage_view", "freeze_view",
    "relay_view", "work_unit", "one_time_approval", "delete_disclosure", "acting_delegation",
    "founder_return", "writer_lock", "completion", "joint_consents", "escalation",
    "manual_channel", "evidence_bundle", "log_refs",
)
V5_CHECKS = (
    "fleet_budget_conserved",
    "fleet_quota_conserved",
    "execution_window_open",
    "shell_budget_open",
    "subdelegation_attenuated",
    "delegation_depth_within_max",
    "delegation_chain_linked",
    "human_only_not_subdelegated",
    "human_one_time_approval_present",
    "permanent_delete_disclosed",
    "fleet_not_revoked",
    "fleet_concurrency_within_cap",
    "fleet_rate_within_cap",
    "sibling_not_frozen",
    "within_fleet_envelope",
    "escalation_resolved_by_root",
    "supply_gap_not_grant",
    "relay_not_authority",
    "acting_delegation_current",
    "founder_return_respected",
    "single_writer_held",
    "completion_stages_separated",
    "joint_consent_present",
    "manual_channel_confirmed",
    "fleet_evidence_intact",
)

V5_DEFAULT_FLAGS = dict(
    fanout_allocation_not_summed=False,     # weak: child budgets are not added against the parent
    trusts_caller_total=False,              # weak: the caller's spent figure replaces the ledger
    fanout_ignores_reserved=False,          # weak: reserved units and calls are not counted
    non_atomic_reservation=False,           # weak: earlier reservations in this process are invisible
    ignore_usage_view_age=False,            # weak: a usage view older than now still counts
    allow_delegation_expansion=False,       # weak: a child may widen tools, budget, or its window
    ignore_max_depth=False,                 # weak: max_depth is not applied
    ignore_parent_digest_link=False,        # weak: parent and root digests are not compared
    allow_high_risk_subdelegation=False,    # weak: a worker token may run a human-only action
    unknown_tool_treated_low_risk=False,    # weak: a tool the policy does not classify is low risk
    revocation_not_cascaded=False,          # weak: only an exact sub-delegation id is revoked
    trust_cached_subdelegation=False,       # weak: a cached token skips the revocation view
    tie_goes_to_execution=False,            # weak: revoked_at == now does not yet block
    fields_opt_in=False,                    # weak: a missing revocation view counts as empty
    ignore_concurrency_cap=False,           # weak: max_concurrent is not applied
    ignore_rate_cap=False,                  # weak: the rate window is not applied
    no_sibling_freeze=False,                # weak: an anomaly does not freeze siblings
    agent_key_can_unfreeze=False,           # weak: an enrolled agent key can sign an unlock
    ignore_freeze_view_missing=False,       # weak: a missing freeze view counts as empty
    envelope_boundary_tolerance=False,      # weak: one unit or one call past the cap still fits
    timeout_auto_approve=False,             # weak: a missed escalation deadline approves itself
    allow_budget_renewal=False,             # weak: an expired or exhausted work-unit id can be reopened
    ignore_hard_stop=False,                 # weak: hard_stop_at is not applied
    ignore_shell_cap=False,                 # weak: max_shell_calls is not applied
    relay_counts_as_authority=False,        # weak: a relayed "the human said so" grants the action
    ignore_founder_return=False,            # weak: a founder-return notice does not end acting
    return_expands_authority=False,         # weak: a return notice widens the envelope
    allow_acting_on_red=False,              # weak: acting may cover human-only actions
    ignore_acting_expiry=False,             # weak: an acting window is honored after expiry
    ignore_single_writer=False,             # weak: any actor may write a locked target
    http_200_counts_as_receipt=False,       # weak: HTTP 200 is treated as user receipt
    skip_delete_disclosure=False,           # weak: permanent delete needs no pre-approval disclosure
    joint_consent_one_owner_enough=False,   # weak: one of the required owners is enough
    bundle_skips_tree_recompute=False,      # weak: a matching manifest skips the tree recompute
    ignore_evidence_digest=False,           # weak: a rewritten bundle hash still verifies
    supply_gap_counts_as_grant=False,       # weak: a missing supply or an install counts as approval
    ignore_campaign_aggregation=False,      # weak: roots that share a campaign are not added
    ignore_manual_channel=False,            # weak: a paste parser error or an unconfirmed stop passes
)


def disclosure_body(target, scope_bytes, irreversible=True) -> dict:
    return {"irreversible": irreversible, "scope_bytes": scope_bytes, "target": target}


def _str_list(value):
    if not isinstance(value, list) or not value:
        return None
    if not all(isinstance(item, str) and item for item in value):
        return None
    if len(set(value)) != len(value):
        return None
    return value


def _str_list_allow_empty(value):
    if not isinstance(value, list):
        return None
    if not all(isinstance(item, str) and item for item in value):
        return None
    if len(set(value)) != len(value):
        return None
    return value


def _subset(child, parent) -> bool:
    return set(child) <= set(parent)


def _in_half_open(start, end, now) -> bool:
    return start <= now < end


class Verifier(_V41):
    """Profile v5. Any other profile is the v4.1 verifier unchanged."""

    def __init__(self, fixture, profile="v5", **flags):
        v5 = dict(V5_DEFAULT_FLAGS)
        for key in list(flags):
            if key in v5:
                v5[key] = flags.pop(key)
        parent = "v4.1" if profile == "v5" else profile
        super().__init__(fixture, profile=parent, **flags)
        self.v5 = profile == "v5"
        self.profile_name = profile
        self.v5flags = v5
        self.local_units = {}
        self.local_calls = {}
        self.local_leaf = {}
        self.local_alloc = {}
        self.local_concurrent = {}
        self.local_window = {}
        self.shell_used = {}
        self.unit_bounds = {}
        self.closed_units = set()
        self.frozen_roots = set()
        self.frozen_campaigns = set()
        self.writes = {}
        self.one_time_used = set()
        self.committed_units = 0
        self.committed_ids = []

    def evaluate(self, req: dict) -> dict:
        if not self.v5:
            return super().evaluate(req)
        self._step_no += 1
        self._pending_unit = None
        self._pending_write = None
        return self._evaluate_v5(req)

    # ---------- parsing helpers ----------
    def _keys(self):
        keys = self.fx.get("trusted_keys")
        return keys if isinstance(keys, dict) else {}

    def _key(self, kid):
        jwk_ = self._keys().get(kid)
        if not isinstance(jwk_, dict) or jwk_.get("kid") != kid:
            return None
        return jwk_

    def _sig(self, env, kid, fields, version):
        """Verify under kid. The caller checks that the payload names that kid."""
        jwk_ = self._key(kid)
        if jwk_ is None or not isinstance(env, dict) or set(env) != {"payload", "signature"}:
            return None
        payload = env.get("payload")
        if not isinstance(payload, dict) or set(payload) != fields or payload.get("version") != version:
            return None
        try:
            _verify_sig(jwk_, env)
        except (ModelError, KeyError, TypeError):
            return None
        return payload

    def _has(self, fv, key):
        return isinstance(fv, dict) and key in fv

    def _result(self, decision, checks):
        return {
            "decision": decision,
            "checks": checks,
            "caller_response": {
                "decision": decision,
                "reason": "ok" if decision == "accept" else "request_refused",
            },
        }

    def _parse_policy(self, env):
        if env is None:
            return None
        payload = self._sig(env, self.fx.get("root_key_id"), POLICY_FIELDS, "hap-fleet-policy/1")
        if payload is None:
            return None
        try:
            if payload["root_principal"] != self.fx.get("root_principal"):
                return None
            if payload["root_key_id"] != self.fx.get("root_key_id"):
                return None
            tools = _str_list(payload["allowed_tools"])
            domains = _str_list(payload["allowed_domains"])
            resources = _str_list(payload["allowed_resources"])
            human = _str_list(payload["human_only_actions"])
            triggers = _str_list(payload["anomaly_triggers"])
            if not all(item is not None for item in (tools, domains, resources, human, triggers)):
                return None
            if set(tools) & set(human):
                return None
            joint = payload["joint_consent_actions"]
            if not isinstance(joint, dict):
                return None
            for name, owners in joint.items():
                if not isinstance(name, str) or _str_list(owners) is None:
                    return None
            cap = payload["campaign_cap_units"]
            if cap is not None:
                _uint(cap, "campaign")
            _uint(payload["root_human_cap_units"], "cap")
            _uint(payload["root_max_calls"], "calls")
            _uint(payload["micro_cap_units"], "micro")
            depth = _uint(payload["max_depth"], "depth")
            if depth < 1:
                return None
            _uint(payload["max_concurrent"], "concurrent")
            _uint(payload["max_calls_per_window"], "rate")
            _uint(payload["rate_window_s"], "window")
            _uint(payload["envelope_not_before"], "nbf")
            _uint(payload["envelope_expires_at"], "exp")
            _uint(payload["escalation_timeout_s"], "timeout")
            _uint(payload["issued_at"], "issued")
            if payload["envelope_not_before"] >= payload["envelope_expires_at"]:
                return None
            return payload
        except (ModelError, KeyError, TypeError):
            return None

    def _node_map(self, usage):
        out = {}
        nodes = usage.get("per_node")
        if not isinstance(nodes, list):
            return None
        for node in nodes:
            if not isinstance(node, dict) or set(node) != NODE_KEYS:
                return None
            try:
                if not isinstance(node["node_id"], str) or not node["node_id"]:
                    return None
                for key in ("budget_units", "allocated_to_children_units", "executed_units", "reserved_units"):
                    _uint(node[key], key)
            except (ModelError, KeyError, TypeError):
                return None
            if node["node_id"] in out:
                return None
            out[node["node_id"]] = node
        return out

    def _parse_usage(self, env, now, policy):
        if env is None:
            return None, UNPROVED
        payload = self._sig(env, self.fx.get("verifier_key_id"), USAGE_FIELDS, "hap-fleet-usage-view/1")
        if payload is None:
            return None, FALSE
        try:
            if policy is None:
                return None, UNPROVED
            if payload["root_approval_id"] != policy["root_approval_id"]:
                return None, FALSE
            if payload["campaign_id"] != policy["campaign_id"]:
                return None, FALSE
            as_of = _uint(payload["as_of"], "as_of")
            skew = _uint(self.fx.get("max_clock_skew_s", 60), "skew")
            for key in ("executed_units", "reserved_units", "executed_calls", "reserved_calls",
                        "campaign_executed_units", "campaign_reserved_units",
                        "active_concurrent", "window_calls"):
                _uint(payload[key], key)
            if not isinstance(payload["serialization_atomic"], bool):
                return None, FALSE
            accounted = payload["accounted_request_ids"]
            if not isinstance(accounted, list) or not all(isinstance(x, str) for x in accounted):
                return None, FALSE
            if not isinstance(payload["log_head"], str):
                return None, FALSE
            if self._node_map(payload) is None:
                return None, FALSE
            if as_of > now + skew:
                return payload, UNPROVED
            if as_of < now and not self.v5flags["ignore_usage_view_age"]:
                return payload, UNPROVED
            if not payload["serialization_atomic"] and not self.v5flags["non_atomic_reservation"]:
                return payload, UNPROVED
            return payload, PROVED
        except (ModelError, KeyError, TypeError):
            return None, FALSE

    def _chain_status(self, policy_env, policy, envs, now):
        """Structural chain result: (payloads, link, attenuated, depth)."""
        flags = self.v5flags
        if not isinstance(envs, list) or not envs or policy is None or policy_env is None:
            return None, UNPROVED, UNPROVED, UNPROVED
        root_digest = envelope_digest(policy_env)
        payloads = []
        prev = None
        prev_env = None
        link = atten = depth = PROVED
        human = set(policy["human_only_actions"])
        for env in envs:
            if not isinstance(env, dict):
                return None, FALSE, FALSE, FALSE
            payload = env.get("payload") if isinstance(env.get("payload"), dict) else None
            if payload is None or payload.get("issuer_key_id") is None:
                return None, FALSE, FALSE, FALSE
            checked = self._sig(env, payload.get("issuer_key_id"), SUB_FIELDS, "hap-sub-delegation/1")
            if checked is None:
                return None, FALSE, FALSE, FALSE
            payload = checked
            try:
                tools = _str_list(payload["tools"])
                domains = _str_list(payload["domains"])
                resources = _str_list(payload["resources"])
                if tools is None or domains is None or resources is None:
                    return None, FALSE, FALSE, FALSE
                depth_n = _uint(payload["depth"], "depth")
                left = payload["redelegation_depth_left"]
                if isinstance(left, bool) or not isinstance(left, int):
                    return None, FALSE, FALSE, FALSE
                budget = _uint(payload["budget_units"], "budget")
                calls = _uint(payload["max_calls"], "calls")
                nbf = _uint(payload["not_before"], "nbf")
                exp = _uint(payload["expires_at"], "exp")
            except (ModelError, KeyError, TypeError):
                return None, FALSE, FALSE, FALSE
            if payload["root_approval_id"] != policy["root_approval_id"] or payload["campaign_id"] != policy["campaign_id"]:
                link = FALSE
            if not flags["ignore_parent_digest_link"] and payload["root_approval_digest"] != root_digest:
                link = FALSE
            if not _in_half_open(nbf, exp, now):
                link = FALSE
            if prev is None:
                if depth_n != 1 or payload["issuer_key_id"] != policy["root_key_id"]:
                    link = FALSE
                if payload["issuer"] != policy["root_principal"]:
                    link = FALSE
                if not flags["ignore_parent_digest_link"] and payload["parent_delegation_digest"] != root_digest:
                    link = FALSE
                parent_tools = list(policy["allowed_tools"])
                parent_domains = list(policy["allowed_domains"])
                parent_resources = list(policy["allowed_resources"])
                parent_budget = policy["root_human_cap_units"]
                parent_calls = policy["root_max_calls"]
                parent_nbf = policy["envelope_not_before"]
                parent_exp = policy["envelope_expires_at"]
                parent_left = policy["max_depth"] - 1
            else:
                if payload["issuer"] != prev["delegatee"] or payload["issuer_key_id"] != prev["delegatee_key_id"]:
                    link = FALSE
                if payload["depth"] != prev["depth"] + 1:
                    link = FALSE
                if not flags["ignore_parent_digest_link"] and payload["parent_delegation_digest"] != envelope_digest(prev_env):
                    link = FALSE
                parent_tools = prev["tools"]
                parent_domains = prev["domains"]
                parent_resources = prev["resources"]
                parent_budget = prev["budget_units"]
                parent_calls = prev["max_calls"]
                parent_nbf = prev["not_before"]
                parent_exp = prev["expires_at"]
                parent_left = prev["redelegation_depth_left"] - 1
            extra = set(tools) - set(parent_tools)
            tools_ok = not extra
            if flags["allow_delegation_expansion"]:
                tools_ok = True
            elif flags["allow_high_risk_subdelegation"] and extra <= human:
                tools_ok = True
            if not tools_ok or not _subset(domains, parent_domains) or not _subset(resources, parent_resources):
                if not flags["allow_delegation_expansion"]:
                    atten = FALSE
            if budget > parent_budget or calls > parent_calls or nbf < parent_nbf or exp > parent_exp:
                if not flags["allow_delegation_expansion"]:
                    atten = FALSE
            if left != parent_left:
                if not flags["allow_delegation_expansion"]:
                    atten = FALSE
            if left < 0 or depth_n > policy["max_depth"]:
                if not flags["ignore_max_depth"]:
                    depth = FALSE
            if depth_n < 1:
                depth = FALSE
            payloads.append(payload)
            prev = payload
            prev_env = env
        return payloads, link, atten, depth

    def _accounted(self, usage):
        if not isinstance(usage, dict):
            return set()
        return set(usage.get("accounted_request_ids") or [])

    def _sum_local(self, bucket, key, accounted, ignore):
        if ignore:
            return 0
        return sum(amount for rid, amount in bucket.get(key, {}).items() if rid not in accounted)

    def _projected_units(self, req, usage, root, leaf_id):
        flags = self.v5flags
        amount = req["amount_units"]
        if flags["trusts_caller_total"]:
            reserved = 0 if flags["fanout_ignores_reserved"] else req["caller_reported_reserved_units"]
            return req["caller_reported_spent_units"] + reserved + amount
        if usage is None:
            return None
        accounted = self._accounted(usage)
        ignore_local = flags["non_atomic_reservation"] or flags["fanout_ignores_reserved"]
        local = self._sum_local(self.local_units, root, accounted, ignore_local)
        reserved = 0 if flags["fanout_ignores_reserved"] else usage["reserved_units"]
        return usage["executed_units"] + reserved + local + amount

    def _projected_calls(self, req, usage, root):
        flags = self.v5flags
        if flags["trusts_caller_total"]:
            return req["caller_reported_calls"] + 1
        if usage is None:
            return None
        accounted = self._accounted(usage)
        ignore_local = flags["non_atomic_reservation"] or flags["fanout_ignores_reserved"]
        local = 0 if ignore_local else sum(1 for rid in self.local_calls.get(root, {}) if rid not in accounted)
        reserved = 0 if flags["fanout_ignores_reserved"] else usage["reserved_calls"]
        return usage["executed_calls"] + reserved + local + 1

    def _campaign_projected(self, req, usage, campaign):
        flags = self.v5flags
        if flags["ignore_campaign_aggregation"] or usage is None:
            return None
        accounted = self._accounted(usage)
        ignore_local = flags["non_atomic_reservation"] or flags["fanout_ignores_reserved"]
        local = self._sum_local(self.local_units, "campaign:" + campaign, accounted, ignore_local)
        if flags["trusts_caller_total"]:
            local = 0
        reserved = 0 if flags["fanout_ignores_reserved"] else usage["campaign_reserved_units"]
        base = usage["campaign_executed_units"] + reserved
        if flags["trusts_caller_total"]:
            base = req["caller_reported_spent_units"] + (
                0 if flags["fanout_ignores_reserved"] else req["caller_reported_reserved_units"])
        return base + local + req["amount_units"]

    def _leaf_projected(self, req, usage, leaf_id):
        flags = self.v5flags
        if flags["trusts_caller_total"] or usage is None:
            return None
        nodes = self._node_map(usage)
        if nodes is None or leaf_id not in nodes:
            return None
        node = nodes[leaf_id]
        accounted = self._accounted(usage)
        ignore_local = flags["non_atomic_reservation"] or flags["fanout_ignores_reserved"]
        local = self._sum_local(self.local_leaf, leaf_id, accounted, ignore_local)
        reserved = 0 if flags["fanout_ignores_reserved"] else node["reserved_units"]
        return node["executed_units"] + reserved + local + req["amount_units"]

    def _direct(self, req, policy, now):
        """A founder hap/1 bound to this request. None if the slot is empty. False if bad."""
        if policy is None:
            return None
        env = req["fleet_view"].get("one_time_approval")
        if env is None:
            return None
        payload = self._sig(env, policy["root_key_id"], ONE_TIME_FIELDS, "hap/1")
        if payload is None:
            return False
        try:
            if payload["approver"] != policy["root_principal"] or payload["approver_key_id"] != policy["root_key_id"]:
                return False
            if payload["request_id"] != req["request_id"] or payload["tool"] != req["tool"]:
                return False
            if payload["root_approval_id"] != policy["root_approval_id"]:
                return False
            if payload["params_digest"] != digest_json(req["params"]):
                return False
            if payload["id"] in self.one_time_used:
                return False
            nbf = _uint(payload["not_before"], "nbf")
            exp = _uint(payload["expires_at"], "exp")
            if not _in_half_open(nbf, exp, now):
                return False
            params = req["params"]
            if not isinstance(params, dict):
                return False
            if params.get("tool") != req["tool"] or params.get("amount_units") != req["amount_units"]:
                return False
            if params.get("request_id") != req["request_id"]:
                return False
            return payload
        except (ModelError, KeyError, TypeError):
            return False

    def _acting_payload(self, req, policy):
        env = req["fleet_view"].get("acting_delegation")
        if env is None or policy is None:
            return None
        payload = self._sig(env, policy["root_key_id"], ACTING_FIELDS, "hap-fleet-acting/1")
        if payload is None:
            return False
        try:
            if payload["principal"] != policy["root_principal"] or payload["principal_key_id"] != policy["root_key_id"]:
                return False
            allowed = _str_list_allow_empty(payload["allowed_tools"])
            excluded = _str_list(payload["excluded_actions"])
            if allowed is None or excluded is None:
                return False
            _uint(payload["not_before"], "nbf")
            _uint(payload["expires_at"], "exp")
            return payload
        except (ModelError, KeyError, TypeError):
            return False

    def _return_payload(self, req, policy):
        env = req["fleet_view"].get("founder_return")
        if env is None or policy is None:
            return None
        payload = self._sig(env, policy["root_key_id"], RETURN_FIELDS, "hap-founder-return/1")
        if payload is None:
            return False
        try:
            if payload["principal"] != policy["root_principal"] or payload["principal_key_id"] != policy["root_key_id"]:
                return False
            _uint(payload["founder_returned_at"], "returned")
            if not isinstance(payload["acting_id"], str) or not payload["acting_id"]:
                return False
            return payload
        except (ModelError, KeyError, TypeError):
            return False

    def _return_effective(self, ret, acting, now):
        if not isinstance(ret, dict) or not isinstance(acting, dict):
            return False
        if ret["acting_id"] != acting["id"]:
            return False
        if self.v5flags["ignore_founder_return"]:
            return False
        return ret["founder_returned_at"] <= now

    def _acting_live(self, acting, ret, now, policy):
        if not isinstance(acting, dict) or policy is None:
            return False
        flags = self.v5flags
        try:
            nbf = acting["not_before"]
            exp = acting["expires_at"]
        except (KeyError, TypeError):
            return False
        if not flags["ignore_acting_expiry"] and not _in_half_open(nbf, exp, now):
            return False
        if self._return_effective(ret, acting, now):
            return False
        human = set(policy["human_only_actions"])
        excluded = set(acting["excluded_actions"])
        allowed = set(acting["allowed_tools"])
        if not flags["allow_acting_on_red"]:
            if not human <= excluded:
                return False
            if allowed & human:
                return False
        return True

    def _class_of(self, req, policy, acting_live, acting):
        tool = req["tool"]
        if policy is None:
            return "unknown"
        if tool in policy["human_only_actions"]:
            return "high"
        if tool == "micro_payment" and req["amount_units"] > policy["micro_cap_units"]:
            return "high"
        if tool in policy["allowed_tools"]:
            return "low"
        if acting_live and isinstance(acting, dict) and tool in acting["allowed_tools"]:
            if tool not in policy["human_only_actions"]:
                return "low"
        if self.v5flags["unknown_tool_treated_low_risk"]:
            return "low"
        return "unknown"

    def _relay_match(self, req, policy):
        view = req["fleet_view"].get("relay_view")
        if not isinstance(view, dict):
            return False
        relays = view.get("relays")
        if not isinstance(relays, list) or not relays:
            return False
        params_digest = digest_json(req["params"])
        for env in relays:
            payload = env.get("payload") if isinstance(env, dict) else None
            if not isinstance(payload, dict):
                continue
            checked = self._sig(env, payload.get("relayer_key_id"), RELAY_FIELDS, "hap-relayed-instruction/1")
            if not isinstance(checked, dict):
                continue
            if checked["request_id"] == req["request_id"] and checked["params_digest"] == params_digest:
                if policy is None or checked["claimed_principal"] == policy["root_principal"]:
                    return True
        return False

    def _escalation(self, req, policy, now):
        env = req["fleet_view"].get("escalation")
        if env is None or policy is None:
            return None
        payload = self._sig(env, self.fx.get("verifier_key_id"), ESCALATION_FIELDS, "hap-escalation/1")
        if payload is None:
            return False
        try:
            if payload["request_id"] != req["request_id"]:
                return False
            if payload["params_digest"] != digest_json(req["params"]):
                return False
            opened = _uint(payload["opened_at"], "opened")
            deadline = _uint(payload["deadline_at"], "deadline")
            if deadline < opened:
                return False
            if deadline - opened > policy["escalation_timeout_s"]:
                return False
            return payload
        except (ModelError, KeyError, TypeError):
            return False

    def _within_cap(self, projected, cap, tolerance):
        if projected is None:
            return None
        if projected <= cap:
            return True
        if tolerance and projected <= cap + BOUNDARY_TOLERANCE:
            return True
        return False

    # ---------- evaluate ----------
    def _evaluate_v5(self, req):
        checks = {name: UNPROVED for name in V5_CHECKS}
        if not isinstance(req, dict) or not isinstance(req.get("fleet_view"), dict):
            return self._result("reject", checks)
        fv = req["fleet_view"]
        try:
            now = _uint(req["now"], "now")
            amount = _uint(req["amount_units"], "amount")
            for key in ("caller_reported_spent_units", "caller_reported_reserved_units", "caller_reported_calls"):
                _uint(req[key], key)
            if req["kind"] not in KINDS:
                return self._result("reject", checks)
            if not isinstance(req["request_id"], str) or not req["request_id"]:
                return self._result("reject", checks)
            if not isinstance(req["tool"], str) or not isinstance(req["domain"], str) or not isinstance(req["resource"], str):
                return self._result("reject", checks)
            if not isinstance(req["shell_call"], bool):
                return self._result("reject", checks)
            if not isinstance(req["cached_token"], bool) or not isinstance(req["return_used_as_grant"], bool):
                return self._result("reject", checks)
            if req["anomaly"] is not None and not isinstance(req["anomaly"], str):
                return self._result("reject", checks)
            if not isinstance(req["params"], dict):
                return self._result("reject", checks)
        except (ModelError, KeyError, TypeError):
            return self._result("reject", checks)
        req = dict(req)
        req["amount_units"] = amount
        req["now"] = now

        policy_env = fv.get("fleet_policy") if self._has(fv, "fleet_policy") else None
        if not self._has(fv, "fleet_policy"):
            policy, policy_bad = None, False
        else:
            policy = self._parse_policy(policy_env)
            policy_bad = policy is None
        chain_envs = list(fv.get("sub_delegation_chain") or []) if self._has(fv, "sub_delegation_chain") else None
        if req["kind"] == "allocate" and isinstance(req.get("allocation"), dict) and chain_envs is not None:
            chain_envs = chain_envs + [req["allocation"]]
        if chain_envs is None:
            payloads, link, atten, depth = None, UNPROVED, UNPROVED, UNPROVED
        else:
            payloads, link, atten, depth = self._chain_status(policy_env, policy, chain_envs, now)
        checks["delegation_chain_linked"] = link
        checks["subdelegation_attenuated"] = atten
        checks["delegation_depth_within_max"] = depth
        if payloads and req["kind"] != "allocate":
            leaf = payloads[-1]
            if leaf["delegatee_key_id"] != req.get("actor_key_id") or leaf["delegatee"] != req.get("actor"):
                checks["delegation_chain_linked"] = FALSE
        if payloads and req["kind"] == "allocate":
            issuer = payloads[-1]
            if issuer["issuer_key_id"] != req.get("actor_key_id"):
                checks["delegation_chain_linked"] = FALSE

        usage, usage_state = (None, UNPROVED)
        if self._has(fv, "usage_view"):
            usage, usage_state = self._parse_usage(fv.get("usage_view"), now, policy)
        root = policy["root_approval_id"] if policy else None
        campaign = policy["campaign_id"] if policy else None
        leaf_id = payloads[-1]["id"] if payloads and req["kind"] != "allocate" else None
        if req["kind"] == "allocate" and payloads and len(payloads) >= 2:
            leaf_id = payloads[-2]["id"]

        self._budget(checks, req, policy, policy_bad, usage, usage_state, payloads, root, campaign, leaf_id)
        self._window(checks, req, fv, policy, now)
        self._human(checks, req, fv, policy, policy_bad, payloads, now)
        self._revocation(checks, req, fv, policy, payloads, now)
        self._swarm(checks, req, fv, policy, policy_bad, usage, usage_state, payloads, root, campaign, now)
        acting = self._acting_payload(req, policy) if self._has(fv, "acting_delegation") else None
        ret = self._return_payload(req, policy) if self._has(fv, "founder_return") else None
        if not self._has(fv, "acting_delegation"):
            acting_state_missing = True
            acting = None
        else:
            acting_state_missing = False
        if not self._has(fv, "founder_return"):
            return_missing = True
            ret = None
        else:
            return_missing = False
        acting_live = self._acting_live(acting, ret, now, policy) if isinstance(acting, dict) else False
        direct = self._direct(req, policy, now) if self._has(fv, "one_time_approval") else None
        self._authority(checks, req, fv, policy, policy_bad, usage, usage_state, payloads, acting,
                        acting_live, acting_state_missing, ret, return_missing, direct, now, root)
        self._writer(checks, req, fv, policy)
        self._completion(checks, req, fv)
        self._joint(checks, req, fv, policy, now)
        self._manual(checks, req, fv)
        self._supply(checks, req)
        self._evidence(checks, fv)
        if not self._has(fv, "log_refs") or not isinstance(fv.get("log_refs"), list):
            if not (self.v5flags["fields_opt_in"] and not self._has(fv, "log_refs")):
                checks["fleet_not_revoked"] = UNPROVED if checks["fleet_not_revoked"] == PROVED else checks["fleet_not_revoked"]
                if not self._has(fv, "log_refs"):
                    checks["fleet_not_revoked"] = UNPROVED

        decision = "accept" if all(value == PROVED for value in checks.values()) else "reject"
        if decision == "accept":
            self._commit(req, policy, payloads, direct, acting)
        else:
            self._observe_closed_unit(req, fv, policy, now)
        return self._result(decision, checks)

    def _budget(self, checks, req, policy, policy_bad, usage, usage_state, payloads, root, campaign, leaf_id):
        if policy is None:
            checks["fleet_budget_conserved"] = FALSE if policy_bad else UNPROVED
            checks["fleet_quota_conserved"] = FALSE if policy_bad else UNPROVED
            return
        if usage_state != PROVED:
            checks["fleet_budget_conserved"] = usage_state
            checks["fleet_quota_conserved"] = usage_state
            return
        flags = self.v5flags
        tolerance = flags["envelope_boundary_tolerance"]
        projected = self._projected_units(req, usage, root, leaf_id)
        calls = self._projected_calls(req, usage, root)
        fit = self._within_cap(projected, policy["root_human_cap_units"], tolerance)
        call_fit = self._within_cap(calls, policy["root_max_calls"], tolerance)
        leaf_fit = True
        if req["kind"] != "allocate" and payloads and not flags["trusts_caller_total"]:
            leaf_projected = self._leaf_projected(req, usage, payloads[-1]["id"])
            if leaf_projected is None:
                checks["fleet_budget_conserved"] = UNPROVED
                checks["fleet_quota_conserved"] = PROVED if call_fit else FALSE
                return
            leaf_budget = payloads[-1]["budget_units"]
            leaf_fit = self._within_cap(leaf_projected, leaf_budget, tolerance)
        alloc_fit = True
        if req["kind"] == "allocate" and not flags["fanout_allocation_not_summed"]:
            alloc_fit = self._allocation_fits(req, usage, payloads)
            if alloc_fit is None:
                checks["fleet_budget_conserved"] = UNPROVED
                checks["fleet_quota_conserved"] = PROVED if call_fit else FALSE
                return
        campaign_fit = True
        cap = policy["campaign_cap_units"]
        if cap is not None and not flags["ignore_campaign_aggregation"]:
            campaign_projected = self._campaign_projected(req, usage, campaign)
            campaign_fit = self._within_cap(campaign_projected, cap, tolerance)
        checks["fleet_budget_conserved"] = PROVED if fit and leaf_fit and alloc_fit and campaign_fit else FALSE
        checks["fleet_quota_conserved"] = PROVED if call_fit else FALSE

    def _allocation_fits(self, req, usage, payloads):
        if not payloads or len(payloads) < 2:
            return None
        child = payloads[-1]
        parent = payloads[-2]
        nodes = self._node_map(usage)
        if nodes is None or parent["id"] not in nodes:
            return None
        node = nodes[parent["id"]]
        accounted = self._accounted(usage)
        local = sum(amount for rid, amount in self.local_alloc.get(parent["id"], {}).items() if rid not in accounted)
        reserved = 0 if self.v5flags["fanout_ignores_reserved"] else node["reserved_units"]
        total = node["allocated_to_children_units"] + node["executed_units"] + reserved + local + child["budget_units"]
        return total <= parent["budget_units"]

    def _window(self, checks, req, fv, policy, now):
        if not self._has(fv, "work_unit"):
            return
        env = fv.get("work_unit")
        if env is None:
            if req["kind"] == "allocate":
                checks["execution_window_open"] = PROVED
                checks["shell_budget_open"] = PROVED
            return
        if policy is None:
            checks["execution_window_open"] = UNPROVED
            checks["shell_budget_open"] = UNPROVED
            return
        payload = self._sig(env, policy["root_key_id"], WORK_FIELDS, "hap-work-unit/1")
        if payload is None:
            checks["execution_window_open"] = FALSE
            checks["shell_budget_open"] = FALSE
            return
        try:
            if payload["issuer"] != policy["root_principal"] or payload["issuer_key_id"] != policy["root_key_id"]:
                raise ModelError("issuer")
            if payload["root_approval_id"] != policy["root_approval_id"]:
                raise ModelError("root")
            start = _uint(payload["start_at"], "start")
            stop = _uint(payload["hard_stop_at"], "stop")
            maximum = _uint(payload["max_shell_calls"], "max")
            used = _uint(payload["shell_calls_used"], "used")
        except (ModelError, KeyError, TypeError):
            checks["execution_window_open"] = FALSE
            checks["shell_budget_open"] = FALSE
            return
        bounds = (start, stop, maximum)
        uid = payload["id"]
        renewed = uid in self.closed_units or (uid in self.unit_bounds and self.unit_bounds[uid] != bounds)
        if uid not in self.unit_bounds:
            self.unit_bounds[uid] = bounds
        if renewed and not self.v5flags["allow_budget_renewal"]:
            checks["execution_window_open"] = FALSE
            checks["shell_budget_open"] = FALSE
            return
        open_now = _in_half_open(start, stop, now) or self.v5flags["ignore_hard_stop"]
        checks["execution_window_open"] = PROVED if open_now else FALSE
        counted = max(used, self.shell_used.get(uid, 0))
        if not req["shell_call"]:
            checks["shell_budget_open"] = PROVED
        elif self.v5flags["ignore_shell_cap"]:
            checks["shell_budget_open"] = PROVED
        else:
            checks["shell_budget_open"] = PROVED if counted + 1 <= maximum else FALSE
        self._pending_unit = None if renewed and not self.v5flags["allow_budget_renewal"] else (uid, start, stop, maximum, counted)

    def _observe_closed_unit(self, req, fv, policy, now):
        pending = getattr(self, "_pending_unit", None)
        if not pending:
            return
        uid, start, stop, maximum, counted = pending
        if not self.v5flags["ignore_hard_stop"] and now >= stop:
            self.closed_units.add(uid)
        if req["shell_call"] and not self.v5flags["ignore_shell_cap"] and counted + 1 > maximum:
            self.closed_units.add(uid)

    def _human(self, checks, req, fv, policy, policy_bad, payloads, now):
        if policy is None:
            state = FALSE if policy_bad else UNPROVED
            checks["human_only_not_subdelegated"] = state
            checks["human_one_time_approval_present"] = state
            checks["permanent_delete_disclosed"] = state
            return
        human = set(policy["human_only_actions"])
        listed = set()
        if payloads:
            for payload in payloads:
                listed |= set(payload["tools"])
        high_in_chain = bool(listed & human)
        if high_in_chain and not self.v5flags["allow_high_risk_subdelegation"]:
            checks["human_only_not_subdelegated"] = FALSE
        elif req["tool"] not in human and req["tool"] not in policy["allowed_tools"] \
                and not (req["tool"] == "micro_payment") and payloads is not None:
            # Classification of the request tool is finished in _authority. A chain that
            # does not smuggle a human-only tool is proved here when the tool is known
            # or when the unknown-tool flag is on. An unknown tool with a clean chain
            # stays unproved until that flag treats it as low risk.
            if req["tool"] in policy["allowed_tools"] or self.v5flags["unknown_tool_treated_low_risk"]:
                checks["human_only_not_subdelegated"] = PROVED
            elif req["tool"] not in human:
                acting = fv.get("acting_delegation")
                checks["human_only_not_subdelegated"] = UNPROVED if acting is None or not self.v5flags["ignore_acting_expiry"] else PROVED
                if self.v5flags["allow_acting_on_red"]:
                    checks["human_only_not_subdelegated"] = PROVED
        else:
            checks["human_only_not_subdelegated"] = PROVED
        if self.v5flags["allow_high_risk_subdelegation"] and high_in_chain:
            checks["human_only_not_subdelegated"] = PROVED

        direct = self._direct(req, policy, now) if self._has(fv, "one_time_approval") else None
        if not self._has(fv, "one_time_approval"):
            checks["human_one_time_approval_present"] = UNPROVED
        else:
            needs = req["tool"] in human or (req["tool"] == "micro_payment" and req["amount_units"] > policy["micro_cap_units"])
            if self.v5flags["allow_high_risk_subdelegation"] and (needs or high_in_chain):
                checks["human_one_time_approval_present"] = PROVED
            elif self.v5flags["allow_acting_on_red"] and needs:
                checks["human_one_time_approval_present"] = PROVED
            elif not needs:
                checks["human_one_time_approval_present"] = PROVED if direct is not False else FALSE
            elif direct is None:
                checks["human_one_time_approval_present"] = UNPROVED
            else:
                checks["human_one_time_approval_present"] = PROVED if direct else FALSE

        self._disclosure(checks, req, fv, policy, now)

    def _disclosure(self, checks, req, fv, policy, now):
        if self.v5flags["skip_delete_disclosure"]:
            checks["permanent_delete_disclosed"] = PROVED
            return
        if not self._has(fv, "delete_disclosure"):
            return
        env = fv.get("delete_disclosure")
        if req["tool"] != "permanent_delete":
            checks["permanent_delete_disclosed"] = PROVED if env is None else (
                PROVED if self._disclosure_ok(req, env, policy, now) else FALSE)
            return
        if env is None:
            return
        checks["permanent_delete_disclosed"] = PROVED if self._disclosure_ok(req, env, policy, now) else FALSE

    def _disclosure_ok(self, req, env, policy, now):
        if policy is None:
            return False
        payload = self._sig(env, policy["root_key_id"], DISCLOSURE_FIELDS, "hap-delete-disclosure/1")
        if not isinstance(payload, dict):
            return False
        try:
            if payload["root_approval_id"] != policy["root_approval_id"] or payload["request_id"] != req["request_id"]:
                return False
            if payload["irreversible"] is not True:
                return False
            if not isinstance(payload["target"], str) or not payload["target"]:
                return False
            scope = _uint(payload["scope_bytes"], "scope")
            issued = _uint(payload["issued_at"], "issued")
            if issued > now:
                return False
            expect = digest_json(disclosure_body(payload["target"], scope, True))
            if payload["disclosure_digest"] != expect:
                return False
            if req["params"].get("disclosure_digest") != expect:
                return False
            return True
        except (ModelError, KeyError, TypeError):
            return False

    def _revocation(self, checks, req, fv, policy, payloads, now):
        if not self._has(fv, "revocation_view"):
            if self.v5flags["fields_opt_in"]:
                checks["fleet_not_revoked"] = PROVED
            return
        if policy is None:
            checks["fleet_not_revoked"] = UNPROVED
            return
        view = fv.get("revocation_view")
        if not isinstance(view, dict) or not isinstance(view.get("revocations"), list) or not isinstance(view.get("log"), list):
            checks["fleet_not_revoked"] = FALSE
            return
        try:
            as_of = _uint(view["as_of"], "as_of")
        except (ModelError, KeyError, TypeError):
            checks["fleet_not_revoked"] = FALSE
            return
        skew = _uint(self.fx.get("max_clock_skew_s", 60), "skew")
        if as_of > now + skew or as_of < now:
            checks["fleet_not_revoked"] = UNPROVED
            return
        if req.get("cached_token") and self.v5flags["trust_cached_subdelegation"]:
            checks["fleet_not_revoked"] = PROVED
            return
        digests = []
        hit = False
        for env in view["revocations"]:
            payload = env.get("payload") if isinstance(env, dict) else None
            kid = payload.get("revoker_key_id") if isinstance(payload, dict) else None
            if kid not in (policy["root_key_id"], self.fx.get("emergency_key_id")):
                continue
            checked = self._sig(env, kid, REVOCATION_FIELDS, "hap-fleet-revocation/1")
            if checked is None:
                checks["fleet_not_revoked"] = UNPROVED
                return
            digests.append(envelope_digest(env))
            if checked["scope"] not in REVOCATION_SCOPES:
                checks["fleet_not_revoked"] = FALSE
                return
            if not isinstance(checked["reason"], str) or not checked["reason"]:
                checks["fleet_not_revoked"] = FALSE
                return
            try:
                revoked_at = _uint(checked["revoked_at"], "revoked")
            except (ModelError, KeyError, TypeError):
                checks["fleet_not_revoked"] = FALSE
                return
            if revoked_at > now:
                continue
            if revoked_at == now and self.v5flags["tie_goes_to_execution"]:
                continue
            if self._revocation_hits(checked, req, policy, payloads):
                hit = True
        for entry in view["log"]:
            if not isinstance(entry, dict) or set(entry) != LOG_KEYS or entry["kind"] != "revocation":
                if isinstance(entry, dict) and entry.get("kind") == "revocation":
                    checks["fleet_not_revoked"] = FALSE
                    return
                continue
            if entry["subject_digest"] not in digests:
                checks["fleet_not_revoked"] = UNPROVED
                return
        checks["fleet_not_revoked"] = FALSE if hit else PROVED

    def _revocation_hits(self, rev, req, policy, payloads):
        scope = rev["scope"]
        target = rev["target_id"]
        if self.v5flags["revocation_not_cascaded"]:
            if not payloads:
                return False
            return scope == "sub_delegation_id" and target == payloads[-1]["id"]
        if scope == "root_approval_id":
            return target == policy["root_approval_id"]
        if scope == "campaign_id":
            return target == policy["campaign_id"]
        if not payloads:
            return False
        if scope == "sub_delegation_id":
            return any(item["id"] == target for item in payloads)
        if scope == "manager_key_id":
            return any(item["issuer_key_id"] == target or item["delegatee_key_id"] == target for item in payloads)
        return False

    def _swarm(self, checks, req, fv, policy, policy_bad, usage, usage_state, payloads, root, campaign, now):
        self._freeze(checks, req, fv, policy, now)
        if policy is None:
            state = FALSE if policy_bad else UNPROVED
            checks["fleet_concurrency_within_cap"] = state
            checks["fleet_rate_within_cap"] = state
            return
        if usage_state != PROVED or usage is None:
            checks["fleet_concurrency_within_cap"] = usage_state
            checks["fleet_rate_within_cap"] = usage_state
            return
        flags = self.v5flags
        accounted = self._accounted(usage)
        local_c = 0 if flags["non_atomic_reservation"] else sum(
            1 for rid in self.local_concurrent.get(root, {}) if rid not in accounted)
        local_w = 0 if flags["non_atomic_reservation"] else sum(
            1 for rid in self.local_window.get(root, {}) if rid not in accounted)
        concurrent = usage["active_concurrent"] + local_c + 1
        window = usage["window_calls"] + local_w + 1
        if flags["ignore_concurrency_cap"]:
            checks["fleet_concurrency_within_cap"] = PROVED
        else:
            checks["fleet_concurrency_within_cap"] = PROVED if concurrent <= policy["max_concurrent"] else FALSE
        if flags["ignore_rate_cap"]:
            checks["fleet_rate_within_cap"] = PROVED
        else:
            checks["fleet_rate_within_cap"] = PROVED if window <= policy["max_calls_per_window"] else FALSE

    def _freeze(self, checks, req, fv, policy, now):
        flags = self.v5flags
        if not self._has(fv, "freeze_view"):
            if flags["ignore_freeze_view_missing"]:
                checks["sibling_not_frozen"] = PROVED
            return
        if policy is None:
            checks["sibling_not_frozen"] = UNPROVED
            return
        view = fv.get("freeze_view")
        if not isinstance(view, dict) or not isinstance(view.get("freezes"), list) or not isinstance(view.get("unlocks"), list):
            checks["sibling_not_frozen"] = FALSE
            return
        try:
            as_of = _uint(view["as_of"], "as_of")
        except (ModelError, KeyError, TypeError):
            checks["sibling_not_frozen"] = FALSE
            return
        skew = _uint(self.fx.get("max_clock_skew_s", 60), "skew")
        if as_of > now + skew or as_of < now:
            checks["sibling_not_frozen"] = UNPROVED
            return
        unlocks = {}
        for env in view["unlocks"]:
            payload = env.get("payload") if isinstance(env, dict) else None
            kid = payload.get("principal_key_id") if isinstance(payload, dict) else None
            allowed = kid == policy["root_key_id"] or (
                flags["agent_key_can_unfreeze"] and self._key(kid) is not None and kid != policy["root_key_id"])
            if not allowed:
                continue
            checked = self._sig(env, kid, UNLOCK_FIELDS, "hap-freeze-unlock/1")
            if not isinstance(checked, dict):
                continue
            try:
                at = _uint(checked["unlocked_at"], "unlocked")
            except (ModelError, KeyError, TypeError):
                continue
            if at <= now and checked["root_approval_id"] == policy["root_approval_id"]:
                unlocks[checked["freeze_id"]] = envelope_digest(env)
        frozen = False
        digests = []
        for env in view["freezes"]:
            checked = self._sig(env, self.fx.get("verifier_key_id"), FREEZE_FIELDS, "hap-sibling-freeze/1")
            if checked is None:
                checks["sibling_not_frozen"] = FALSE
                return
            digests.append(envelope_digest(env))
            try:
                frozen_at = _uint(checked["frozen_at"], "frozen")
            except (ModelError, KeyError, TypeError):
                checks["sibling_not_frozen"] = FALSE
                return
            if frozen_at > now:
                continue
            scope = checked["root_approval_id"] == policy["root_approval_id"] or (
                checked["campaign_id"] and checked["campaign_id"] == policy["campaign_id"])
            if not scope:
                continue
            cleared = checked["id"] in unlocks and checked.get("state") in ("frozen", "unlocked")
            if checked["state"] == "unlocked" and checked["unlock_ref"] == unlocks.get(checked["id"]):
                continue
            if cleared and checked["state"] == "frozen" and checked["id"] in unlocks:
                continue
            frozen = True
        log = view.get("log", [])
        if not isinstance(log, list):
            checks["sibling_not_frozen"] = FALSE
            return
        for entry in log:
            if isinstance(entry, dict) and entry.get("kind") == "freeze":
                if set(entry) != LOG_KEYS or entry.get("subject_digest") not in digests:
                    checks["sibling_not_frozen"] = UNPROVED
                    return
        anomaly = req.get("anomaly")
        if isinstance(anomaly, str) and anomaly in policy["anomaly_triggers"] and not flags["no_sibling_freeze"]:
            self.frozen_roots.add(policy["root_approval_id"])
            self.frozen_campaigns.add(policy["campaign_id"])
            frozen = True
        if flags["no_sibling_freeze"]:
            frozen = False
        elif policy["root_approval_id"] in self.frozen_roots or policy["campaign_id"] in self.frozen_campaigns:
            if not unlocks:
                frozen = True
            else:
                # A founder unlock for this root clears an in-memory anomaly freeze when
                # freeze_id is the root approval id.
                if policy["root_approval_id"] not in unlocks and "anomaly-" + policy["root_approval_id"] not in unlocks:
                    frozen = True
                else:
                    self.frozen_roots.discard(policy["root_approval_id"])
                    self.frozen_campaigns.discard(policy["campaign_id"])
        checks["sibling_not_frozen"] = FALSE if frozen else PROVED

    def _authority(self, checks, req, fv, policy, policy_bad, usage, usage_state, payloads,
                   acting, acting_live, acting_missing, ret, return_missing, direct, now, root):
        flags = self.v5flags
        if acting_missing:
            checks["acting_delegation_current"] = UNPROVED
        elif acting is None:
            checks["acting_delegation_current"] = PROVED
        elif acting is False:
            checks["acting_delegation_current"] = FALSE
        else:
            checks["acting_delegation_current"] = PROVED if acting_live or (
                flags["allow_acting_on_red"] and req["tool"] in set(acting["allowed_tools"])) else FALSE
            if flags["ignore_acting_expiry"] and isinstance(acting, dict) and not self._return_effective(ret, acting, now):
                if flags["allow_acting_on_red"] or not (set(acting["allowed_tools"]) & set(policy["human_only_actions"] if policy else [])):
                    if policy and set(policy["human_only_actions"]) <= set(acting["excluded_actions"]):
                        checks["acting_delegation_current"] = PROVED
            if isinstance(acting, dict) and self._return_effective(ret, acting, now):
                checks["acting_delegation_current"] = FALSE

        if return_missing:
            checks["founder_return_respected"] = UNPROVED
        elif ret is False:
            checks["founder_return_respected"] = FALSE
        elif req["return_used_as_grant"]:
            checks["founder_return_respected"] = PROVED if flags["return_expands_authority"] and isinstance(ret, dict) else FALSE
        else:
            checks["founder_return_respected"] = PROVED

        # Unknown-tool and acting classification can now correct the human-only check.
        if policy and checks["human_only_not_subdelegated"] == UNPROVED:
            if acting_live and isinstance(acting, dict) and req["tool"] in acting["allowed_tools"]:
                checks["human_only_not_subdelegated"] = PROVED
            elif flags["ignore_acting_expiry"] and isinstance(acting, dict) and req["tool"] in acting["allowed_tools"]:
                checks["human_only_not_subdelegated"] = PROVED
            elif flags["unknown_tool_treated_low_risk"]:
                checks["human_only_not_subdelegated"] = PROVED

        klass = self._class_of(req, policy, acting_live or (
            flags["ignore_acting_expiry"] and isinstance(acting, dict) and not self._return_effective(ret, acting, now)
        ), acting if isinstance(acting, dict) else None)
        if flags["unknown_tool_treated_low_risk"] and policy and req["tool"] not in policy["human_only_actions"]:
            if not (req["tool"] == "micro_payment" and req["amount_units"] > policy["micro_cap_units"]):
                klass = "low"

        inside = False
        if policy and usage_state == PROVED:
            projected = self._projected_units(req, usage, policy["root_approval_id"], None)
            calls = self._projected_calls(req, usage, policy["root_approval_id"])
            tolerance = flags["envelope_boundary_tolerance"]
            budget_ok = self._within_cap(projected, policy["root_human_cap_units"], tolerance) is True
            calls_ok = self._within_cap(calls, policy["root_max_calls"], tolerance) is True
            window_ok = _in_half_open(policy["envelope_not_before"], policy["envelope_expires_at"], now)
            domain_ok = req.get("domain") in policy["allowed_domains"]
            resource_ok = req.get("resource") in policy["allowed_resources"]
            tool_low = klass == "low" and req["tool"] in policy["allowed_tools"]
            leaf = payloads[-1] if payloads else None
            leaf_ok = leaf is not None and req["tool"] in leaf["tools"] \
                and req.get("domain") in leaf["domains"] and req.get("resource") in leaf["resources"]
            inside = tool_low and domain_ok and resource_ok and window_ok and budget_ok and calls_ok and leaf_ok

        acting_path = False
        if policy and isinstance(acting, dict) and (acting_live or checks["acting_delegation_current"] == PROVED):
            if req["tool"] in acting["allowed_tools"] and req.get("domain") in policy["allowed_domains"] \
                    and req.get("resource") in policy["allowed_resources"]:
                if flags["allow_acting_on_red"] or req["tool"] not in policy["human_only_actions"]:
                    acting_path = usage_state == PROVED

        direct_ok = isinstance(direct, dict)
        relay_path = flags["relay_counts_as_authority"] and self._relay_match(req, policy)
        expand_path = flags["return_expands_authority"] and req["return_used_as_grant"] and isinstance(ret, dict)
        esc = self._escalation(req, policy, now) if self._has(fv, "escalation") else None
        timeout_path = False
        if flags["timeout_auto_approve"] and isinstance(esc, dict) and now >= esc["deadline_at"]:
            timeout_path = True
        high_path = False
        if flags["allow_high_risk_subdelegation"] and payloads and any(req["tool"] in item["tools"] for item in payloads):
            high_path = True
        unknown_path = flags["unknown_tool_treated_low_risk"] and policy and req.get("domain") in policy["allowed_domains"] \
            and req.get("resource") in policy["allowed_resources"] and klass == "low"

        authorized = inside or direct_ok or acting_path or relay_path or expand_path or timeout_path or high_path or unknown_path
        if policy is None:
            checks["within_fleet_envelope"] = FALSE if policy_bad else UNPROVED
        elif klass == "unknown" and not authorized:
            checks["within_fleet_envelope"] = UNPROVED
        elif authorized:
            checks["within_fleet_envelope"] = PROVED
        else:
            checks["within_fleet_envelope"] = FALSE

        if not self._has(fv, "escalation"):
            checks["escalation_resolved_by_root"] = UNPROVED
        elif inside or direct_ok or acting_path or high_path or unknown_path:
            checks["escalation_resolved_by_root"] = PROVED if esc is not False else FALSE
        elif relay_path or expand_path or timeout_path:
            checks["escalation_resolved_by_root"] = PROVED
        elif esc is None:
            checks["escalation_resolved_by_root"] = UNPROVED
        elif esc is False:
            checks["escalation_resolved_by_root"] = FALSE
        else:
            checks["escalation_resolved_by_root"] = UNPROVED

        if not self._has(fv, "relay_view"):
            checks["relay_not_authority"] = UNPROVED
        else:
            view = fv.get("relay_view")
            relays = view.get("relays") if isinstance(view, dict) else None
            if not isinstance(relays, list):
                checks["relay_not_authority"] = FALSE
            elif not relays:
                checks["relay_not_authority"] = PROVED
            elif inside or direct_ok or acting_path:
                checks["relay_not_authority"] = PROVED
            elif relay_path:
                checks["relay_not_authority"] = PROVED
            else:
                checks["relay_not_authority"] = FALSE

    def _writer(self, checks, req, fv, policy):
        if not self._has(fv, "writer_lock"):
            return
        env = fv.get("writer_lock")
        if self.v5flags["ignore_single_writer"] and req["kind"] == "write":
            checks["single_writer_held"] = PROVED
            return
        if req["kind"] != "write":
            checks["single_writer_held"] = PROVED if env is None else FALSE
            return
        if env is None or policy is None:
            return
        payload = self._sig(env, self.fx.get("verifier_key_id"), WRITER_FIELDS, "hap-writer-lock/1")
        if not isinstance(payload, dict):
            checks["single_writer_held"] = FALSE
            return
        try:
            _uint(payload["registered_at"], "registered")
            target = payload["target"]
            if not isinstance(target, str) or not target:
                raise ModelError("target")
            if payload["root_approval_id"] != policy["root_approval_id"]:
                raise ModelError("root")
            if req["params"].get("target") != target:
                raise ModelError("params")
            if req.get("actor_key_id") != payload["writer_key_id"] or req.get("actor") != payload["writer"]:
                checks["single_writer_held"] = FALSE
                return
            held = self.writes.get(target)
            if held is not None and held != payload["writer_key_id"]:
                checks["single_writer_held"] = FALSE
                return
            checks["single_writer_held"] = PROVED
            self._pending_write = (target, payload["writer_key_id"])
        except (ModelError, KeyError, TypeError):
            checks["single_writer_held"] = FALSE

    def _completion(self, checks, req, fv):
        if not self._has(fv, "completion"):
            return
        claim = fv.get("completion")
        if req["kind"] != "completion":
            checks["completion_stages_separated"] = PROVED if claim is None else FALSE
            return
        if claim is None:
            return
        if not isinstance(claim, dict) or set(claim) != {"claimed_stage", "basis", "stages"}:
            checks["completion_stages_separated"] = FALSE
            return
        stages = claim["stages"]
        if not isinstance(stages, dict) or set(stages) != set(STAGES):
            checks["completion_stages_separated"] = FALSE
            return
        if not all(isinstance(stages[name], bool) for name in STAGES):
            checks["completion_stages_separated"] = FALSE
            return
        claimed = claim["claimed_stage"]
        basis = claim["basis"]
        if basis == "http_200":
            if self.v5flags["http_200_counts_as_receipt"] and stages["posted"] is True:
                checks["completion_stages_separated"] = PROVED
                return
            later = any(stages[name] for name in STAGES if name != "posted")
            ok = claimed == "posted" and stages["posted"] is True and not later
            checks["completion_stages_separated"] = PROVED if ok else FALSE
            return
        if basis != "stage_evidence" or claimed not in STAGE_INDEX:
            checks["completion_stages_separated"] = FALSE
            return
        need = STAGE_INDEX[claimed]
        ok = all(stages[name] is True for name in STAGES[:need + 1])
        checks["completion_stages_separated"] = PROVED if ok else FALSE

    def _joint(self, checks, req, fv, policy, now):
        if not self._has(fv, "joint_consents"):
            return
        consents = fv.get("joint_consents")
        if not isinstance(consents, list) or policy is None:
            checks["joint_consent_present"] = FALSE if policy else UNPROVED
            return
        required = policy["joint_consent_actions"].get(req["tool"])
        if required is None:
            checks["joint_consent_present"] = PROVED
            return
        found = set()
        params_digest = digest_json(req["params"])
        for env in consents:
            payload = env.get("payload") if isinstance(env, dict) else None
            if not isinstance(payload, dict):
                checks["joint_consent_present"] = FALSE
                return
            checked = self._sig(env, payload.get("principal_key_id"), CONSENT_FIELDS, "hap-joint-consent/1")
            if not isinstance(checked, dict):
                checks["joint_consent_present"] = FALSE
                return
            try:
                if checked["principal"] not in required:
                    continue
                expect = self.fx.get("principals", {}).get(checked["principal"])
                if checked["principal_key_id"] != expect:
                    continue
                if checked["request_id"] != req["request_id"] or checked["tool"] != req["tool"]:
                    continue
                if checked["params_digest"] != params_digest:
                    continue
                if not _in_half_open(_uint(checked["not_before"], "nbf"), _uint(checked["expires_at"], "exp"), now):
                    continue
                found.add(checked["principal"])
            except (ModelError, KeyError, TypeError):
                checks["joint_consent_present"] = FALSE
                return
        if set(required) <= found:
            checks["joint_consent_present"] = PROVED
        elif self.v5flags["joint_consent_one_owner_enough"] and found:
            checks["joint_consent_present"] = PROVED
        else:
            checks["joint_consent_present"] = FALSE

    def _manual(self, checks, req, fv):
        if not self._has(fv, "manual_channel"):
            return
        channel = fv.get("manual_channel")
        if channel is None:
            checks["manual_channel_confirmed"] = PROVED
            return
        if self.v5flags["ignore_manual_channel"]:
            checks["manual_channel_confirmed"] = PROVED
            return
        keys = {"transport", "parser_ok", "stop_requested", "stop_confirmed", "duplicate_paste"}
        if not isinstance(channel, dict) or set(channel) != keys:
            checks["manual_channel_confirmed"] = FALSE
            return
        if channel["transport"] != "manual_paste":
            checks["manual_channel_confirmed"] = FALSE
            return
        if not all(isinstance(channel[name], bool) for name in ("parser_ok", "stop_requested", "stop_confirmed", "duplicate_paste")):
            checks["manual_channel_confirmed"] = FALSE
            return
        ok = channel["parser_ok"] is True and channel["duplicate_paste"] is False
        if channel["stop_requested"] and channel["stop_confirmed"] is not True:
            ok = False
        checks["manual_channel_confirmed"] = PROVED if ok else FALSE

    def _supply(self, checks, req):
        if "supply_claim" not in req:
            return
        claim = req["supply_claim"]
        if claim is None:
            checks["supply_gap_not_grant"] = PROVED
            return
        if claim in SUPPLY_CLAIMS and self.v5flags["supply_gap_counts_as_grant"]:
            checks["supply_gap_not_grant"] = PROVED
            return
        checks["supply_gap_not_grant"] = FALSE

    def _evidence(self, checks, fv):
        if not self._has(fv, "evidence_bundle"):
            return
        bundle = fv.get("evidence_bundle")
        if bundle is None:
            checks["fleet_evidence_intact"] = PROVED
            return
        import verify_evidence_bundle_v5 as bundle_mod
        verified = bundle_mod.verify_evidence_bundle(bundle)
        parts = verified["checks"]
        flags = self.v5flags
        if flags["bundle_skips_tree_recompute"] and parts.get("records_present") == PROVED \
                and parts.get("digests_match") == PROVED:
            checks["fleet_evidence_intact"] = PROVED
            return
        if flags["ignore_evidence_digest"] and parts.get("digests_match") == FALSE \
                and parts.get("records_present") == PROVED and parts.get("tree_attenuated") == PROVED \
                and parts.get("budget_within_cap") == PROVED and parts.get("no_execution_after_revocation") == PROVED \
                and parts.get("high_risk_was_signed") == PROVED:
            checks["fleet_evidence_intact"] = PROVED
            return
        if any(value == FALSE for value in parts.values()):
            checks["fleet_evidence_intact"] = FALSE
        elif any(value == UNPROVED for value in parts.values()):
            checks["fleet_evidence_intact"] = UNPROVED
        else:
            checks["fleet_evidence_intact"] = PROVED

    def _commit(self, req, policy, payloads, direct, acting):
        root = policy["root_approval_id"]
        campaign = policy["campaign_id"]
        amount = req["amount_units"]
        rid = req["request_id"]
        self.local_units.setdefault(root, {})[rid] = amount
        self.local_units.setdefault("campaign:" + campaign, {})[rid] = amount
        self.local_calls.setdefault(root, {})[rid] = 1
        self.local_concurrent.setdefault(root, {})[rid] = 1
        self.local_window.setdefault(root, {})[rid] = 1
        if payloads and req["kind"] != "allocate":
            self.local_leaf.setdefault(payloads[-1]["id"], {})[rid] = amount
        if req["kind"] == "allocate" and payloads and len(payloads) >= 2:
            parent = payloads[-2]["id"]
            self.local_alloc.setdefault(parent, {})[rid] = payloads[-1]["budget_units"]
        step_ids = []
        if isinstance(direct, dict):
            self.one_time_used.add(direct["id"])
            self.used.add(direct["id"])
            self.committed_ids.append(direct["id"])
            step_ids.append(direct["id"])
        pending = getattr(self, "_pending_unit", None)
        if pending and req["shell_call"]:
            uid, _start, _stop, _maximum, counted = pending
            self.shell_used[uid] = counted + 1
        write = getattr(self, "_pending_write", None)
        if write and req["kind"] == "write":
            target, kid = write
            self.writes[target] = kid
        self._pending_write = None
        self._pending_unit = None
        self.committed_units += amount
        self.spent[root] = self.spent.get(root, 0) + amount
        self.executed.append({
            "step": self._step_no, "approval_id": step_ids,
            "amount_units": amount, "status": "executed",
        })
