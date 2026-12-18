# SPDX-License-Identifier: Apache-2.0
"""verify_evidence_bundle_v4_1.py — offline verifier for a self-contained Evidence Bundle.

The bundle carries the approvals, rejections, withdrawals, emergency revocations, acting
delegations, org policy, role views, org log, witness checkpoints, and the public trust
anchors those signatures verify under. Checking it needs no network and no live service.

What this cannot do: a bundle minted while the verifier host was compromised can be
internally consistent and still be false. Compare the embedded trust anchors with anchors
you already hold. The bundle does not prove that an outside payment rail performed a
compensating transfer, and it cannot invent an HR event nobody had recorded.

Status: draft for discussion, written as an individual contributor. Not an official artifact
of any body. Test-only deterministic keys. Reference model only, not a product.
"""
from __future__ import annotations

import copy
import os
import sys

_V3_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "v3"))
if _V3_DIR not in sys.path:
    sys.path.insert(0, _V3_DIR)

import hap_model_v3 as _m3

PROVED, UNPROVED, FALSE = _m3.PROVED, _m3.UNPROVED, _m3.FALSE
GENESIS_HASH = _m3.GENESIS_HASH

BUNDLE_VERSION = "hap-evidence-bundle/1"
REQUIRED_RECORDS = (
    "approvals",
    "rejections",
    "withdrawals",
    "emergency_revocations",
    "acting_delegations",
    "org_policy",
    "role_views",
    "log",
    "witness_checkpoints",
    "trust",
)
TRUST_KEYS = {
    "org", "policy_key", "role_key", "witness_key", "security_key", "recovery_key", "approver_keys",
}
LOG_FIELDS = {
    "version", "seq", "prev_hash", "kind", "subject_digest", "signed_at", "recorded_at", "signer_key_id",
}
LOG_KINDS = {
    "approval", "rejection", "withdrawal", "execution", "acting", "duress",
    "emergency_revocation", "break_glass", "compensation", "session_freeze",
}
CHECKPOINT_FIELDS = {"version", "id", "org", "signer_key_id", "log_head", "seq", "issued_at", "nonce"}


def build_evidence_bundle(records: dict) -> dict:
    """Canonical bundle. `records` must already contain every required key."""
    missing = [k for k in REQUIRED_RECORDS if k not in records]
    if missing:
        raise ValueError("evidence bundle is missing: " + ", ".join(missing))
    extra = [k for k in records if k not in REQUIRED_RECORDS]
    if extra:
        raise ValueError("evidence bundle has unknown records: " + ", ".join(sorted(extra)))
    digests = {k: _m3.digest_json(records[k]) for k in REQUIRED_RECORDS}
    manifest_body = {"record_digests": digests}
    return {
        "version": BUNDLE_VERSION,
        "profile": "v4.1",
        "records": records,
        "manifest": {
            "record_digests": digests,
            "bundle_sha256": _m3.digest_json(manifest_body),
        },
    }


def _signed(env, jwk, fields, version) -> bool:
    try:
        if not isinstance(env, dict) or set(env) != {"payload", "signature"}:
            return False
        payload = env["payload"]
        if not isinstance(payload, dict) or set(payload) != fields or payload.get("version") != version:
            return False
        _m3._verify_sig(jwk, env)
        return True
    except (_m3.ModelError, KeyError, TypeError):
        return False


def _key_ok(jwk) -> bool:
    try:
        _m3._pub(jwk)
        return True
    except (_m3.ModelError, KeyError, TypeError):
        return False


def _trust_ok(trust) -> bool:
    if not isinstance(trust, dict) or set(trust) != TRUST_KEYS:
        return False
    if not isinstance(trust.get("org"), str) or not trust["org"]:
        return False
    for name in ("policy_key", "role_key", "witness_key", "security_key", "recovery_key"):
        if not _key_ok(trust.get(name)):
            return False
    keys = trust.get("approver_keys")
    if not isinstance(keys, dict) or not keys:
        return False
    for kid, jwk in keys.items():
        if not isinstance(kid, str) or not _key_ok(jwk) or jwk.get("kid") != kid:
            return False
    return True


def _log_ok(log, trust) -> bool:
    if not isinstance(log, list):
        return False
    witness = trust["witness_key"]
    prev, prev_time = GENESIS_HASH, None
    for i, env in enumerate(log):
        if not _signed(env, witness, LOG_FIELDS, "hap-org-log-entry/1"):
            return False
        payload = env["payload"]
        if payload["signer_key_id"] != witness["kid"]:
            return False
        if payload["seq"] != i or payload["prev_hash"] != prev or payload["kind"] not in LOG_KINDS:
            return False
        if not isinstance(payload["subject_digest"], str) or len(payload["subject_digest"]) != 64:
            return False
        try:
            _m3._uint(payload["signed_at"], "s")
            recorded = _m3._uint(payload["recorded_at"], "r")
        except (_m3.ModelError, KeyError, TypeError):
            return False
        if prev_time is not None and recorded < prev_time:
            return False
        prev, prev_time = _m3.envelope_digest(env), payload["recorded_at"]
    return True


def _each_signed(items, jwk_of, fields, version) -> bool:
    if not isinstance(items, list):
        return False
    for env in items:
        try:
            jwk = jwk_of(env)
        except (KeyError, TypeError):
            return False
        if jwk is None or not _signed(env, jwk, fields, version):
            return False
    return True


def _contents_ok(records):
    """Return (signatures_ok, checkpoint_ok). Trust shape is checked by the caller."""
    trust = records["trust"]
    approvers = trust["approver_keys"]

    def by_kid(field):
        def pick(env):
            kid = env["payload"][field]
            return approvers.get(kid)
        return pick

    if not _each_signed(records["approvals"], by_kid("approver_key_id"), _APPROVAL_FIELDS, "hap/1"):
        return False, False
    if not _each_signed(records["rejections"], by_kid("rejector_key_id"), _REJECTION_FIELDS, "hap-rejection/1"):
        return False, False
    if not _each_signed(records["withdrawals"], by_kid("approver_key_id"), _WITHDRAWAL_FIELDS, "hap-withdrawal/1"):
        return False, False
    if not _each_signed(records["acting_delegations"], by_kid("principal_key_id"), _ACTING_FIELDS, "hap-acting-delegation/1"):
        return False, False
    if not isinstance(records["emergency_revocations"], list):
        return False, False
    for env in records["emergency_revocations"]:
        try:
            kid = env["payload"]["signer_key_id"]
        except (KeyError, TypeError):
            return False, False
        jwk = None
        if kid == trust["policy_key"].get("kid"):
            jwk = trust["policy_key"]
        elif kid == trust["security_key"].get("kid"):
            jwk = trust["security_key"]
        if jwk is None or not _signed(env, jwk, _EMERGENCY_FIELDS, "hap-emergency-revocation/1"):
            return False, False
    if not _signed(records["org_policy"], trust["policy_key"], _POLICY_FIELDS, "hap-org-policy/1"):
        return False, False
    if records["org_policy"]["payload"].get("policy_key_id") != trust["policy_key"].get("kid"):
        return False, False
    if not isinstance(records["role_views"], list) or not records["role_views"]:
        return False, False
    for env in records["role_views"]:
        if not _signed(env, trust["role_key"], _ROLE_FIELDS, "hap-role-view/1"):
            return False, False
    if not _log_ok(records["log"], trust):
        return False, False
    checkpoints = records["witness_checkpoints"]
    if not isinstance(checkpoints, list) or not checkpoints:
        return True, False
    if records["log"]:
        head = _m3.envelope_digest(records["log"][-1])
        seq = records["log"][-1]["payload"]["seq"]
    else:
        head, seq = GENESIS_HASH, 0
    for env in checkpoints:
        if not _signed(env, trust["witness_key"], CHECKPOINT_FIELDS, "hap-witness-checkpoint/1"):
            return False, False
        payload = env["payload"]
        if payload["signer_key_id"] != trust["witness_key"]["kid"]:
            return False, False
        if payload["org"] != trust["org"] or payload["log_head"] != head or payload["seq"] != seq:
            return True, False
    return True, True


# Field sets mirror profile v4 / v4.1. A stripped field fails the exact set.
_APPROVAL_FIELDS = {
    "version", "id", "approver", "approver_key_id", "delegation_ref", "tool", "params_digest",
    "not_before", "expires_at", "nonce", "max_total_units", "request_id", "step",
    "prev_approval_digest", "acting_ref",
}
_POLICY_FIELDS = {
    "version", "id", "org", "policy_key_id", "steps", "staff_limit_units", "split_window_s",
    "requester_may_approve", "issued_at", "base_policy_digest", "nonce",
}
_REJECTION_FIELDS = {
    "version", "id", "request_id", "params_digest", "delegation_ref", "rejector",
    "rejector_key_id", "step", "rejected_at", "reason", "nonce",
}
_ACTING_FIELDS = {
    "version", "id", "principal", "principal_key_id", "acting", "acting_key_id", "step",
    "not_before", "expires_at", "max_per_action_units", "max_total_units", "tools",
    "redelegation_allowed", "nonce",
}
_ROLE_FIELDS = {"version", "id", "org", "as_of", "roles", "nonce"}
_WITHDRAWAL_FIELDS = {"version", "id", "approver", "approver_key_id", "request_id", "withdrawn_at", "nonce"}
_EMERGENCY_FIELDS = {
    "version", "id", "org", "signer_key_id", "approver", "approver_key_id",
    "revoked_at", "reason", "nonce",
}


def verify_evidence_bundle(bundle, expected_trust=None) -> dict:
    """Fail closed. Missing required records are unproved. A bad digest or signature is false.

    `expected_trust`, when passed, is an anchor the caller already holds. A bundle whose
    embedded trust differs is false. Omitting it checks internal consistency only.
    """
    checks = {
        "records_present": UNPROVED,
        "digests_match": UNPROVED,
        "signatures_valid": UNPROVED,
        "checkpoint_binds_log": UNPROVED,
        "trust_anchor_match": PROVED,
    }

    def finish():
        decision = "accept" if all(v == PROVED for v in checks.values()) else "reject"
        return {"decision": decision, "checks": checks}

    if not isinstance(bundle, dict) or set(bundle) != {"version", "profile", "records", "manifest"}:
        checks.update(records_present=FALSE, digests_match=FALSE, signatures_valid=FALSE,
                      checkpoint_binds_log=FALSE, trust_anchor_match=FALSE)
        return finish()
    if bundle.get("version") != BUNDLE_VERSION or bundle.get("profile") != "v4.1":
        checks.update(records_present=FALSE, digests_match=FALSE, signatures_valid=FALSE,
                      checkpoint_binds_log=FALSE)
        return finish()
    records = bundle.get("records")
    manifest = bundle.get("manifest")
    if not isinstance(records, dict):
        checks.update(records_present=FALSE, digests_match=FALSE, signatures_valid=FALSE,
                      checkpoint_binds_log=FALSE)
        return finish()
    missing = [k for k in REQUIRED_RECORDS if k not in records]
    extra = [k for k in records if k not in REQUIRED_RECORDS]
    if extra:
        checks["records_present"] = FALSE
    elif missing:
        checks["records_present"] = UNPROVED
    else:
        checks["records_present"] = PROVED

    if not isinstance(manifest, dict) or set(manifest) != {"record_digests", "bundle_sha256"}:
        checks["digests_match"] = FALSE if checks["records_present"] == PROVED else UNPROVED
    elif checks["records_present"] != PROVED:
        checks["digests_match"] = UNPROVED
    else:
        try:
            digests = {k: _m3.digest_json(records[k]) for k in REQUIRED_RECORDS}
            body = {"record_digests": digests}
            ok = manifest["record_digests"] == digests and manifest["bundle_sha256"] == _m3.digest_json(body)
            checks["digests_match"] = PROVED if ok else FALSE
        except (_m3.ModelError, TypeError):
            checks["digests_match"] = FALSE

    if checks["records_present"] != PROVED:
        checks["signatures_valid"] = UNPROVED
        checks["checkpoint_binds_log"] = UNPROVED
        if expected_trust is not None:
            checks["trust_anchor_match"] = UNPROVED
        return finish()
    if not _trust_ok(records.get("trust")):
        checks["signatures_valid"] = FALSE
        checks["checkpoint_binds_log"] = FALSE
        checks["trust_anchor_match"] = FALSE if expected_trust is not None else FALSE
        return finish()
    if expected_trust is not None and records["trust"] != expected_trust:
        checks["trust_anchor_match"] = FALSE
    signatures_ok, checkpoint_ok = _contents_ok(records)
    checks["signatures_valid"] = PROVED if signatures_ok else FALSE
    checks["checkpoint_binds_log"] = PROVED if checkpoint_ok else FALSE
    return finish()


def _self_test() -> int:
    """Build one bundle from the v4.1 fixtures and confirm tamper paths fail closed."""
    sys.dont_write_bytecode = True
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import build_vectors_v4_1 as B

    params = B.P(40000, "bundle-self-test")
    approval = B.approval("ap-bundle", "staff-a", "req-bundle", params, 1, None, None)
    role = B.roles_for(B.T, ["staff-a"], vid="rv-bundle")
    log = B.witness_log([("approval", B.envelope_digest(approval), B.T, B.T)])
    checkpoint = B.checkpoint("cp-bundle", log, B.T)
    records = {
        "approvals": [approval],
        "rejections": [],
        "withdrawals": [],
        "emergency_revocations": [],
        "acting_delegations": [],
        "org_policy": B.POL_ACTING,
        "role_views": [role],
        "log": log,
        "witness_checkpoints": [checkpoint],
        "trust": B.bundle_trust(),
    }
    bundle = build_evidence_bundle(records)
    intact = verify_evidence_bundle(bundle, expected_trust=records["trust"])
    stripped = copy.deepcopy(bundle)
    del stripped["records"]["rejections"]
    stripped_result = verify_evidence_bundle(stripped)
    forged = copy.deepcopy(bundle)
    forged["manifest"] = dict(forged["manifest"])
    forged["manifest"]["bundle_sha256"] = "0" * 64
    forged_result = verify_evidence_bundle(forged, expected_trust=records["trust"])
    swapped = copy.deepcopy(bundle)
    swapped["records"]["trust"] = dict(swapped["records"]["trust"])
    swapped["records"]["trust"]["org"] = "org:other"
    # Manifest still describes the original trust, so the digest check fails closed.
    swapped_result = verify_evidence_bundle(swapped, expected_trust=records["trust"])
    bad_sig = copy.deepcopy(bundle)
    bad_sig["records"]["approvals"] = [dict(approval, signature="A" * 86)]
    # Rebuild would hide the forge; leave the manifest stale on purpose.
    bad_sig_result = verify_evidence_bundle(bad_sig)
    ok = intact["decision"] == "accept" and all(v == PROVED for v in intact["checks"].values())
    ok = ok and stripped_result["decision"] == "reject" and stripped_result["checks"]["records_present"] == UNPROVED
    ok = ok and forged_result["decision"] == "reject" and forged_result["checks"]["digests_match"] == FALSE
    ok = ok and swapped_result["decision"] == "reject" and swapped_result["checks"]["digests_match"] == FALSE
    ok = ok and bad_sig_result["decision"] == "reject" and bad_sig_result["checks"]["digests_match"] == FALSE
    print("intact", intact["decision"], "stripped", stripped_result["checks"]["records_present"],
          "forged-digest", forged_result["checks"]["digests_match"],
          "swapped-trust", swapped_result["checks"]["digests_match"],
          "stale-manifest", bad_sig_result["checks"]["digests_match"])
    print("evidence bundle self-test:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(_self_test())
