# SPDX-License-Identifier: Apache-2.0
"""hap_model.py - generic reference model for 'human approval of the final action' vectors.

Written by NF for CoSAI WS4 RFC #401 (action-bound one-time approval) as an extension to
RFC #410 (verifiable delegation evidence). Pure Python + 'cryptography'. No network, no I/O.
It is a TEST MODEL, not a product: the point is to pin down expected verdicts, per check.

Result states follow the #99 three-state idea: "proved" | "unproved" | "false".
  proved   = the property was established
  unproved = the fields needed to establish it were not carried (fail closed)
  false    = the fields were present and the check failed
A request is accepted only if every evaluated check is "proved".
"""
from __future__ import annotations
import base64, hashlib, json, re
from datetime import datetime

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PROVED, UNPROVED, FALSE = "proved", "unproved", "false"


class ModelError(ValueError):
    pass


# ---------- encoding helpers (own implementation) ----------
def canon(value) -> bytes:
    """Canonical JSON bytes. ASCII-only, integer-only test data, so sorted-key compact JSON
    equals RFC 8785 JCS for every value used here."""
    def chk(v):
        if isinstance(v, float):
            raise ModelError("floats are not allowed in test data")
        if isinstance(v, dict):
            for k, x in v.items():
                if not isinstance(k, str):
                    raise ModelError("non-string key")
                chk(x)
        elif isinstance(v, list):
            for x in v:
                chk(x)
    chk(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def digest_json(value) -> str:
    return sha256_hex(canon(value))


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64u(s: str, n: int) -> bytes:
    if not isinstance(s, str) or not s:
        raise ModelError("bad base64url")
    raw = base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))
    if b64u(raw) != s or len(raw) != n:
        raise ModelError("non-canonical base64url or wrong length")
    return raw


def test_key(label: str) -> Ed25519PrivateKey:
    """Deterministic TEST-ONLY key so vector files are reproducible. Never use for anything real."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"cosai-hap-test-key:" + label.encode()).digest())


def jwk(key: Ed25519PrivateKey, kid: str) -> dict:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64u(raw)}


def sign_envelope(payload: dict, key: Ed25519PrivateKey) -> dict:
    return {"payload": dict(payload), "signature": b64u(key.sign(canon(payload)))}


def envelope_digest(env: dict) -> str:
    """Digest of the complete signed envelope including its signature (as in adae-delegation/1)."""
    return digest_json(env)


def _pub(j) -> Ed25519PublicKey:
    if not isinstance(j, dict) or set(j) != {"kty", "crv", "kid", "x"}:
        raise ModelError("JWK field set must be exactly kty, crv, kid, x")
    if j["kty"] != "OKP" or j["crv"] != "Ed25519":
        raise ModelError("not an Ed25519 OKP key")
    return Ed25519PublicKey.from_public_bytes(unb64u(j["x"], 32))


def _verify_sig(j, env) -> None:
    try:
        _pub(j).verify(unb64u(env["signature"], 64), canon(env["payload"]))
    except ModelError:
        raise
    except Exception as e:
        raise ModelError("signature verification failed") from e


def epoch(iso: str) -> int:
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp())


# ---------- static delegation-chain check (adae-delegation/1 envelope), behaviours 1-7 of the #410 profile ----------
DEL_FIELDS = {"version", "id", "root_id", "parent_digest", "hop", "issuer", "issuer_key_id", "delegatee",
              "audience", "actions", "resources", "not_before", "expires_at", "max_hops", "max_calls",
              "max_spend_minor", "currency", "delegatee_signing_key"}


def _strset(v, name):
    if not isinstance(v, list) or not v or not all(isinstance(x, str) and x for x in v):
        raise ModelError(name + " must be a non-empty string array")
    if len(set(v)) != len(v):
        raise ModelError(name + " has duplicates")
    return set(v)


def _uint(v, name):
    if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 2 ** 53 - 1:
        raise ModelError(name + " must be a safe non-negative integer")
    return v


def verify_chain(chain, trusted_root_keys, expected_root_issuer, audience, action, resource, now_epoch,
                 max_chain_length=16):
    """Raise ModelError if the static chain is invalid. Returns the list of delegation payloads."""
    if not isinstance(chain, list) or not chain:
        raise ModelError("empty chain")
    if len(chain) > max_chain_length:
        raise ModelError("chain longer than configured maximum")
    prev = prev_digest = prev_key = None
    ids, principals, out = set(), set(), []
    for i, env in enumerate(chain):
        if not isinstance(env, dict) or set(env) != {"payload", "signature"}:
            raise ModelError("envelope must be exactly payload+signature")
        p = env["payload"]
        if not isinstance(p, dict) or set(p) != DEL_FIELDS:
            raise ModelError("payload field set is not exact")
        if p["version"] != "adae-delegation/1":
            raise ModelError("unsupported version")
        if p["hop"] != i or isinstance(p["hop"], bool):
            raise ModelError("hop index wrong")
        if not re.fullmatch(r"[A-Z]{3}", str(p["currency"])):
            raise ModelError("currency code")
        if i == 0:
            if p["parent_digest"] is not None:
                raise ModelError("root parent_digest must be null")
            if p["issuer"] != expected_root_issuer:
                raise ModelError("root issuer mismatch")
            signer = trusted_root_keys.get(p["issuer_key_id"])
            if signer is None or signer.get("kid") != p["issuer_key_id"]:
                raise ModelError("root key not trusted")
            principals.add(p["issuer"])
        else:
            if p["root_id"] != out[0]["root_id"] or p["parent_digest"] != prev_digest:
                raise ModelError("parent digest does not bind the exact parent envelope")
            if p["issuer"] != prev["delegatee"] or p["issuer_key_id"] != prev_key["kid"]:
                raise ModelError("child signer is not the key the parent delegated")
            signer = prev_key
        _verify_sig(signer, env)
        if p["id"] in ids:
            raise ModelError("repeated delegation id")
        ids.add(p["id"])
        if p["delegatee"] in principals or p["delegatee"] == p["issuer"]:
            raise ModelError("principal cycle")
        principals.add(p["delegatee"])
        aud, act, res = _strset(p["audience"], "audience"), _strset(p["actions"], "actions"), _strset(p["resources"], "resources")
        nbf, exp = _uint(p["not_before"], "nbf"), _uint(p["expires_at"], "exp")
        mh, mc, ms = _uint(p["max_hops"], "max_hops"), _uint(p["max_calls"], "max_calls"), _uint(p["max_spend_minor"], "max_spend")
        if not (nbf < exp and nbf <= now_epoch < exp):
            raise ModelError("outside validity interval")
        if i > mh:
            raise ModelError("hop exceeds max_hops")
        if audience not in aud or action not in act or resource not in res:
            raise ModelError("chain does not cover the requested audience/action/resource")
        child_key = p["delegatee_signing_key"]
        _pub(child_key)
        if prev is not None:
            if not (aud <= set(prev["audience"]) and act <= set(prev["actions"]) and res <= set(prev["resources"])):
                raise ModelError("child widens audience/actions/resources")
            if nbf < prev["not_before"] or exp > prev["expires_at"]:
                raise ModelError("child validity exceeds parent")
            if mh > prev["max_hops"] or mc > prev["max_calls"] or ms > prev["max_spend_minor"] or p["currency"] != prev["currency"]:
                raise ModelError("child widens a ceiling or changes currency")
        out.append(p)
        prev, prev_digest, prev_key = p, envelope_digest(env), child_key
    return out


# ---------- human approval envelope (hap/1) ----------
APPROVAL_FIELDS = {"version", "id", "approver", "approver_key_id", "delegation_ref", "tool", "params_digest",
                   "not_before", "expires_at", "nonce", "max_total_units"}


class Verifier:
    """Reference verifier for the extension vectors.

    Flags weaken it on purpose to build the 'known non-conforming' contrast used by the runner:
      require_approval, enforce_one_time, check_digest, count_total_itself, check_revocation
    All default to True (= conforming)."""

    def __init__(self, fixture, require_approval=True, enforce_one_time=True, check_digest=True,
                 count_total_itself=True, check_revocation=True):
        self.fx = fixture
        self.flags = dict(require_approval=require_approval, enforce_one_time=enforce_one_time,
                          check_digest=check_digest, count_total_itself=count_total_itself,
                          check_revocation=check_revocation)
        self.used = set()      # consumed approval ids
        self.spent = {}        # root_id -> committed units, counted by the verifier itself

    def evaluate(self, req: dict) -> dict:
        fx, fl = self.fx, self.flags
        checks = {}
        now = epoch(req["now"])
        chain = fx["chain"]
        # 1. chain_valid
        try:
            payloads = verify_chain(chain, fx["trusted_root_keys"], fx["expected_root_issuer"], req["audience"],
                                    req["tool"], req["resource"], now)
            checks["chain_valid"] = PROVED
        except (ModelError, KeyError, TypeError):
            checks["chain_valid"] = FALSE
            payloads = None
        root_id = chain[0]["payload"]["root_id"]
        # 2. chain_not_revoked  (needs a revocation view that is at least as fresh as the request)
        rv = req.get("revocation_view")
        if not fl["check_revocation"]:
            checks["chain_not_revoked"] = PROVED
        elif not isinstance(rv, dict) or "as_of" not in rv or epoch(rv["as_of"]) < now:
            checks["chain_not_revoked"] = UNPROVED
        else:
            ids = {e["payload"]["id"] for e in chain}
            hit = [r for r in rv.get("revoked", []) if r["delegation_id"] in ids and epoch(r["revoked_at"]) <= now]
            checks["chain_not_revoked"] = FALSE if hit else PROVED
        # 3-5. approval checks, only for high-impact tools
        high = req["tool"] in fx["policy"]["high_impact_tools"]
        appr = req.get("approval")
        cap_from_approval = None
        approval_ok = False
        if high and fl["require_approval"]:
            if appr is None:
                for k in ("approval_authentic", "approval_bound_to_action", "approval_unused"):
                    checks[k] = UNPROVED
            else:
                try:
                    if not isinstance(appr, dict) or set(appr) != {"payload", "signature"}:
                        raise ModelError("shape")
                    p = appr["payload"]
                    if not isinstance(p, dict) or set(p) != APPROVAL_FIELDS or p["version"] != "hap/1":
                        raise ModelError("fields")
                    jw = fx["trusted_approver_keys"].get(p["approver_key_id"])
                    if jw is None:
                        raise ModelError("approver key not enrolled")
                    _verify_sig(jw, appr)
                    if not (_uint(p["not_before"], "nbf") <= now < _uint(p["expires_at"], "exp")):
                        raise ModelError("approval outside validity window")
                    checks["approval_authentic"] = PROVED
                    approval_ok = True
                    cap_from_approval = _uint(p["max_total_units"], "max_total_units")
                except (ModelError, KeyError, TypeError):
                    checks["approval_authentic"] = FALSE
                if approval_ok:
                    p = appr["payload"]
                    bound = p["tool"] == req["tool"] and p["delegation_ref"] == envelope_digest(chain[-1])
                    if fl["check_digest"]:
                        bound = bound and p["params_digest"] == digest_json(req["params"])
                    checks["approval_bound_to_action"] = PROVED if bound else FALSE
                    if fl["enforce_one_time"]:
                        checks["approval_unused"] = FALSE if p["id"] in self.used else PROVED
                    else:
                        checks["approval_unused"] = PROVED
                else:
                    checks["approval_bound_to_action"] = UNPROVED
                    checks["approval_unused"] = UNPROVED
        # 6-7. spend checks (the verifier counts the running total itself)
        amount = (req.get("params") or {}).get(fx["policy"]["spend_param"])
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            checks["per_action_cap"] = UNPROVED
            checks["cumulative_cap"] = UNPROVED
        else:
            checks["per_action_cap"] = PROVED if amount <= fx["policy"]["per_action_cap_units"] else FALSE
            caps = [e["payload"]["max_spend_minor"] for e in chain]
            if cap_from_approval is not None:
                caps.append(cap_from_approval)
            cap = min(caps)
            if fl["count_total_itself"]:
                running = self.spent.get(root_id, 0)
            else:   # weak verifier: believes the number the caller reports
                running = int(req.get("caller_reported_spent_units", 0))
            checks["cumulative_cap"] = PROVED if running + amount <= cap else FALSE
        decision = "accept" if all(v == PROVED for v in checks.values()) else "reject"
        if decision == "accept":
            if appr is not None and approval_ok:
                self.used.add(appr["payload"]["id"])
            if isinstance(amount, int):
                self.spent[root_id] = self.spent.get(root_id, 0) + amount
        return {"decision": decision, "checks": checks}
