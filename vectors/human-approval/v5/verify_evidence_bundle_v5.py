# SPDX-License-Identifier: Apache-2.0
"""verify_evidence_bundle_v5.py — offline verifier for a fleet Evidence Bundle.

The bundle carries the fleet policy, the sub-delegation tree, the usage ledger, revocations,
freezes, one-time approvals, a hash-chained log, and the public trust anchors. Checking it
needs no network and no live service. The checks recompute attenuation, the root cap, the
absence of executions at or after a revocation, and a one-time founder signature on every
human-only ledger row.

What this cannot do: a bundle minted while the verifier host was compromised can be internally
consistent and still be false. Compare the embedded trust anchors with anchors you already
hold. The bundle does not contain calls that never reached the verifier, and it does not undo
an external effect that already happened.

Status: draft for discussion, written as an individual contributor. Not an official artifact
of any body. Test-only deterministic keys. Reference model only, not a product.
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_V3_DIR = os.path.abspath(os.path.join(_HERE, "..", "v3"))
for _path in (_HERE, _V3_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import hap_model_v3 as _m3
import hap_model_v5 as m

PROVED, UNPROVED, FALSE = m.PROVED, m.UNPROVED, m.FALSE
GENESIS_HASH = m.GENESIS_HASH
BUNDLE_VERSION = "hap-fleet-evidence-bundle/1"
REQUIRED_RECORDS = (
    "fleet_policy",
    "sub_delegations",
    "usage_entries",
    "revocations",
    "freezes",
    "one_time_approvals",
    "log",
    "trust",
)
TRUST_KEYS = {
    "root_principal", "root_key_id", "founder_key", "emergency_key", "verifier_key", "keys",
}
USAGE_KEYS = {"request_id", "root_approval_id", "tool", "amount_units", "executed_at"}
LOG_ENTRY_KEYS = {"seq", "prev_hash", "kind", "subject_digest"}


def build_evidence_bundle(records: dict) -> dict:
    """Canonical bundle. `records` must already contain every required key."""
    missing = [key for key in REQUIRED_RECORDS if key not in records]
    if missing:
        raise ValueError("evidence bundle is missing: " + ", ".join(missing))
    extra = [key for key in records if key not in REQUIRED_RECORDS]
    if extra:
        raise ValueError("evidence bundle has unknown records: " + ", ".join(sorted(extra)))
    digests = {key: m.digest_json(records[key]) for key in REQUIRED_RECORDS}
    manifest_body = {"record_digests": digests}
    return {
        "version": BUNDLE_VERSION,
        "profile": "v5",
        "records": records,
        "manifest": {
            "record_digests": digests,
            "bundle_sha256": m.digest_json(manifest_body),
        },
    }


def _blank():
    return {
        "records_present": UNPROVED,
        "digests_match": UNPROVED,
        "tree_attenuated": UNPROVED,
        "budget_within_cap": UNPROVED,
        "no_execution_after_revocation": UNPROVED,
        "high_risk_was_signed": UNPROVED,
        "trust_anchors_present": UNPROVED,
        "log_chain_linked": UNPROVED,
    }


def _key_parses(jwk_, kid) -> bool:
    try:
        if not isinstance(jwk_, dict) or jwk_.get("kid") != kid:
            return False
        _m3._pub(jwk_)
        return True
    except (m.ModelError, KeyError, TypeError):
        return False


def _trust_ok(trust) -> bool:
    if not isinstance(trust, dict) or set(trust) != TRUST_KEYS:
        return False
    if not isinstance(trust.get("root_principal"), str) or not trust["root_principal"]:
        return False
    if not _key_parses(trust.get("founder_key"), trust.get("root_key_id")):
        return False
    emergency = trust.get("emergency_key")
    verifier = trust.get("verifier_key")
    if not _key_parses(emergency, emergency.get("kid") if isinstance(emergency, dict) else None):
        return False
    if not _key_parses(verifier, verifier.get("kid") if isinstance(verifier, dict) else None):
        return False
    keys = trust.get("keys")
    if not isinstance(keys, dict) or not keys:
        return False
    for kid, jwk_ in keys.items():
        if not _key_parses(jwk_, kid):
            return False
    return True


def _signed(env, jwk_, fields, version):
    try:
        if not isinstance(env, dict) or set(env) != {"payload", "signature"}:
            return None
        payload = env["payload"]
        if not isinstance(payload, dict) or set(payload) != fields or payload.get("version") != version:
            return None
        m._verify_sig(jwk_, env)
        return payload
    except (m.ModelError, KeyError, TypeError):
        return None


def _attenuates(policy_env, policy, chain, trust) -> str:
    if not isinstance(chain, list) or not chain:
        return UNPROVED
    root_digest = m.envelope_digest(policy_env)
    prev = None
    prev_env = None
    human = set(policy["human_only_actions"])
    for env in chain:
        payload = env.get("payload") if isinstance(env, dict) else None
        if not isinstance(payload, dict):
            return FALSE
        kid = payload.get("issuer_key_id")
        jwk_ = trust["keys"].get(kid)
        checked = _signed(env, jwk_, m.SUB_FIELDS, "hap-sub-delegation/1")
        if checked is None:
            return FALSE
        if checked["root_approval_digest"] != root_digest or checked["root_approval_id"] != policy["root_approval_id"]:
            return FALSE
        if checked["redelegation_depth_left"] < 0 or checked["depth"] > policy["max_depth"] or checked["depth"] < 1:
            return FALSE
        if prev is None:
            if checked["depth"] != 1 or checked["issuer_key_id"] != policy["root_key_id"]:
                return FALSE
            if checked["parent_delegation_digest"] != root_digest:
                return FALSE
            if checked["redelegation_depth_left"] != policy["max_depth"] - 1:
                return FALSE
            parent_tools, parent_domains, parent_resources = policy["allowed_tools"], policy["allowed_domains"], policy["allowed_resources"]
            parent_budget, parent_calls = policy["root_human_cap_units"], policy["root_max_calls"]
            parent_nbf, parent_exp = policy["envelope_not_before"], policy["envelope_expires_at"]
        else:
            if checked["issuer_key_id"] != prev["delegatee_key_id"] or checked["depth"] != prev["depth"] + 1:
                return FALSE
            if checked["parent_delegation_digest"] != m.envelope_digest(prev_env):
                return FALSE
            if checked["redelegation_depth_left"] != prev["redelegation_depth_left"] - 1:
                return FALSE
            parent_tools, parent_domains, parent_resources = prev["tools"], prev["domains"], prev["resources"]
            parent_budget, parent_calls = prev["budget_units"], prev["max_calls"]
            parent_nbf, parent_exp = prev["not_before"], prev["expires_at"]
        if set(checked["tools"]) & human:
            return FALSE
        if not set(checked["tools"]) <= set(parent_tools):
            return FALSE
        if not set(checked["domains"]) <= set(parent_domains) or not set(checked["resources"]) <= set(parent_resources):
            return FALSE
        if checked["budget_units"] > parent_budget or checked["max_calls"] > parent_calls:
            return FALSE
        if checked["not_before"] < parent_nbf or checked["expires_at"] > parent_exp:
            return FALSE
        prev, prev_env = checked, env
    return PROVED


def _log_ok(log) -> str:
    if not isinstance(log, list):
        return FALSE
    prev_hash = GENESIS_HASH
    prev_seq = 0
    for entry in log:
        if not isinstance(entry, dict) or set(entry) != LOG_ENTRY_KEYS:
            return FALSE
        if entry["seq"] != prev_seq + 1 or entry["prev_hash"] != prev_hash:
            return FALSE
        if not isinstance(entry["kind"], str) or not isinstance(entry["subject_digest"], str):
            return FALSE
        prev_hash = m.digest_json(entry)
        prev_seq = entry["seq"]
    return PROVED


def verify_evidence_bundle(bundle: dict) -> dict:
    checks = _blank()
    if not isinstance(bundle, dict) or bundle.get("version") != BUNDLE_VERSION or bundle.get("profile") != "v5":
        return {"decision": "reject", "checks": checks}
    records = bundle.get("records")
    manifest = bundle.get("manifest")
    if not isinstance(records, dict) or not isinstance(manifest, dict):
        return {"decision": "reject", "checks": checks}
    missing = [key for key in REQUIRED_RECORDS if key not in records]
    if missing or any(key not in REQUIRED_RECORDS for key in records):
        checks["records_present"] = UNPROVED
        return {"decision": "reject", "checks": checks}
    checks["records_present"] = PROVED
    digests = {key: m.digest_json(records[key]) for key in REQUIRED_RECORDS}
    body = {"record_digests": digests}
    expected = m.digest_json(body)
    claimed = manifest.get("record_digests")
    if claimed != digests or manifest.get("bundle_sha256") != expected:
        checks["digests_match"] = FALSE
    else:
        checks["digests_match"] = PROVED
    trust = records["trust"]
    if not _trust_ok(trust):
        checks["trust_anchors_present"] = FALSE
        checks["tree_attenuated"] = UNPROVED
        checks["budget_within_cap"] = UNPROVED
        checks["no_execution_after_revocation"] = UNPROVED
        checks["high_risk_was_signed"] = UNPROVED
        checks["log_chain_linked"] = UNPROVED
        return {"decision": "reject", "checks": checks}
    checks["trust_anchors_present"] = PROVED
    policy_env = records["fleet_policy"]
    policy = _signed(policy_env, trust["founder_key"], m.POLICY_FIELDS, "hap-fleet-policy/1")
    if not isinstance(policy, dict) or policy.get("root_key_id") != trust["root_key_id"]:
        checks["tree_attenuated"] = FALSE
        checks["budget_within_cap"] = FALSE
        checks["no_execution_after_revocation"] = FALSE
        checks["high_risk_was_signed"] = FALSE
        checks["log_chain_linked"] = _log_ok(records["log"])
        return {"decision": "reject", "checks": checks}
    checks["tree_attenuated"] = _attenuates(policy_env, policy, records["sub_delegations"], trust)
    checks["log_chain_linked"] = _log_ok(records["log"])
    checks["budget_within_cap"] = _budget(policy, records["usage_entries"])
    checks["no_execution_after_revocation"] = _after_revocation(policy, records, trust)
    checks["high_risk_was_signed"] = _high_risk(policy, records, trust)
    failed = any(value != PROVED for value in checks.values())
    return {"decision": "reject" if failed else "accept", "checks": checks}


def _budget(policy, entries) -> str:
    if not isinstance(entries, list):
        return FALSE
    totals = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != USAGE_KEYS:
            return FALSE
        try:
            amount = m._uint(entry["amount_units"], "amount")
            m._uint(entry["executed_at"], "at")
        except (m.ModelError, KeyError, TypeError):
            return FALSE
        if not isinstance(entry["request_id"], str) or not isinstance(entry["tool"], str):
            return FALSE
        if entry["root_approval_id"] != policy["root_approval_id"]:
            return FALSE
        totals[entry["root_approval_id"]] = totals.get(entry["root_approval_id"], 0) + amount
    if totals.get(policy["root_approval_id"], 0) > policy["root_human_cap_units"]:
        return FALSE
    return PROVED


def _after_revocation(policy, records, trust) -> str:
    revocations = records["revocations"]
    entries = records["usage_entries"]
    if not isinstance(revocations, list) or not isinstance(entries, list):
        return FALSE
    cutoffs = []
    for env in revocations:
        payload = env.get("payload") if isinstance(env, dict) else None
        kid = payload.get("revoker_key_id") if isinstance(payload, dict) else None
        jwk_ = trust["founder_key"] if kid == trust["root_key_id"] else trust["emergency_key"]
        checked = _signed(env, jwk_, m.REVOCATION_FIELDS, "hap-fleet-revocation/1")
        if checked is None:
            return FALSE
        if checked["scope"] == "root_approval_id" and checked["target_id"] == policy["root_approval_id"]:
            cutoffs.append(checked["revoked_at"])
        if checked["scope"] == "campaign_id" and checked["target_id"] == policy["campaign_id"]:
            cutoffs.append(checked["revoked_at"])
    if not cutoffs:
        return PROVED
    earliest = min(cutoffs)
    for entry in entries:
        if entry["executed_at"] >= earliest:
            return FALSE
    return PROVED


def _high_risk(policy, records, trust) -> str:
    entries = records["usage_entries"]
    approvals = records["one_time_approvals"]
    if not isinstance(entries, list) or not isinstance(approvals, list):
        return FALSE
    signed = {}
    for env in approvals:
        checked = _signed(env, trust["founder_key"], m.ONE_TIME_FIELDS, "hap/1")
        if checked is None:
            return FALSE
        signed.setdefault(checked["request_id"], set()).add(checked["tool"])
    human = set(policy["human_only_actions"])
    for entry in entries:
        if entry["tool"] in human and entry["tool"] not in signed.get(entry["request_id"], set()):
            return FALSE
    return PROVED


def _self_test() -> None:
    """A tiny structural self-test. The vector suite is the conformance run."""
    founder = m.test_key("v5-self-founder")
    verifier = m.test_key("v5-self-verifier")
    emergency = m.test_key("v5-self-emergency")
    founder_jwk = m.jwk(founder, "self-founder")
    trust = {
        "root_principal": "human:founder",
        "root_key_id": "self-founder",
        "founder_key": founder_jwk,
        "emergency_key": m.jwk(emergency, "self-emergency"),
        "verifier_key": m.jwk(verifier, "self-verifier"),
        "keys": {"self-founder": founder_jwk},
    }
    policy = m.sign_envelope({
        "version": "hap-fleet-policy/1", "id": "p", "root_principal": "human:founder",
        "root_key_id": "self-founder", "campaign_id": "c", "root_approval_id": "r",
        "allowed_tools": ["draft"], "allowed_domains": ["example.test"],
        "allowed_resources": ["campaign-copy"], "root_human_cap_units": 100,
        "root_max_calls": 10, "campaign_cap_units": None, "micro_cap_units": 5,
        "human_only_actions": ["transfer"], "joint_consent_actions": {},
        "max_depth": 2, "max_concurrent": 2, "max_calls_per_window": 5, "rate_window_s": 60,
        "anomaly_triggers": ["prompt_injection"], "envelope_not_before": 1, "envelope_expires_at": 100,
        "escalation_timeout_s": 30, "issued_at": 1, "base_policy_digest": "ab", "nonce": "n",
    }, founder)
    digest = m.envelope_digest(policy)
    delegation = m.sign_envelope({
        "version": "hap-sub-delegation/1", "id": "d1", "root_approval_id": "r", "campaign_id": "c",
        "depth": 1, "issuer": "human:founder", "issuer_key_id": "self-founder",
        "delegatee": "agent:manager", "delegatee_key_id": "self-founder",
        "parent_delegation_digest": digest, "root_approval_digest": digest,
        "tools": ["draft"], "domains": ["example.test"], "resources": ["campaign-copy"],
        "budget_units": 100, "max_calls": 10, "redelegation_depth_left": 1,
        "not_before": 1, "expires_at": 100, "nonce": "nd",
    }, founder)
    entry = {
        "request_id": "req", "root_approval_id": "r", "tool": "draft",
        "amount_units": 40, "executed_at": 10,
    }
    log = [{"seq": 1, "prev_hash": GENESIS_HASH, "kind": "execution", "subject_digest": m.digest_json(entry)}]
    records = {
        "fleet_policy": policy, "sub_delegations": [delegation], "usage_entries": [entry],
        "revocations": [], "freezes": [], "one_time_approvals": [], "log": log, "trust": trust,
    }
    good = verify_evidence_bundle(build_evidence_bundle(records))
    over = dict(records)
    over["usage_entries"] = [dict(entry, amount_units=1000)]
    over["log"] = [{"seq": 1, "prev_hash": GENESIS_HASH, "kind": "execution", "subject_digest": "ab"}]
    blown = verify_evidence_bundle(build_evidence_bundle(over))
    if good["decision"] != "accept" or blown["checks"]["budget_within_cap"] != FALSE:
        raise SystemExit("self-test failed: %s %s" % (good["decision"], blown["checks"]["budget_within_cap"]))
    print("fleet evidence bundle self-test: PASS")


if __name__ == "__main__":
    _self_test()
