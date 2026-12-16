# SPDX-License-Identifier: Apache-2.0
"""hap_model_v3.py - v3 of the generic reference model for 'human approval of the final action' vectors.

Written by NF for CoSAI WS4 RFC #401 (action-bound one-time approval) as an extension to
RFC #410 (verifiable delegation evidence). Pure Python plus the same Ed25519 library as v2. No network, no I/O.
It is a TEST MODEL, not a product: the point is to pin down expected verdicts, per check.

v2 adds two checks, evaluated only for requests that carry the v2 field 'withdrawal_view'
(the v1 requests carry no such field, so v1 cases keep exactly the seven v1 checks):
  approval_not_expired   = the approval's own validity window still holds at 'now'
                           (in v1 the window is folded into approval_authentic)
  approval_not_withdrawn = no withdrawal of this approval id, signed by the approver key that
                           signed the approval, has taken effect at 'now'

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
WITHDRAWAL_FIELDS = {"version", "id", "approver", "approver_key_id", "approval_id", "withdrawn_at", "nonce"}

APPROVAL_FIELDS = {"version", "id", "approver", "approver_key_id", "delegation_ref", "tool", "params_digest",
                   "not_before", "expires_at", "nonce", "max_total_units"}


class Verifier:
    """Reference verifier for the extension vectors.

    Flags weaken it on purpose to build the 'known non-conforming' contrast used by the runner:
      require_approval, enforce_one_time, check_digest, count_total_itself, check_revocation
    v2 flags (used only for requests that carry 'withdrawal_view'):
      check_withdrawal        False = withdrawals are never looked at
      withdrawal_at_plan_start_only
                              True = the withdrawal view is read once, at the first v2 step of the
                              case, and reused for every later step (weak: misses a withdrawal
                              that arrives mid-sequence)
      tie_goes_to_withdrawal  False = a withdrawal whose withdrawn_at equals 'now' is not yet
                              effective (weak: execution wins the tie)
      separate_expiry         False = expiry is not evaluated as its own check
    All default to the conforming setting."""

    def __init__(self, fixture, require_approval=True, enforce_one_time=True, check_digest=True,
                 count_total_itself=True, check_revocation=True, check_withdrawal=True,
                 withdrawal_at_plan_start_only=False, tie_goes_to_withdrawal=True, separate_expiry=True):
        self.fx = fixture
        self.flags = dict(require_approval=require_approval, enforce_one_time=enforce_one_time,
                          check_digest=check_digest, count_total_itself=count_total_itself,
                          check_revocation=check_revocation, check_withdrawal=check_withdrawal,
                          withdrawal_at_plan_start_only=withdrawal_at_plan_start_only,
                          tie_goes_to_withdrawal=tie_goes_to_withdrawal, separate_expiry=separate_expiry)
        self.used = set()      # consumed approval ids
        self.spent = {}        # root_id -> committed units, counted by the verifier itself
        self.executed = []     # v2: one record per accepted step, in order (never removed by a later withdrawal)
        self.ignored_withdrawals = []   # v2: withdrawals that did not count, with the reason
        self._plan_start_views = {}     # weak variant only: plan_id -> withdrawal view at the plan's first step
        self._step_no = 0

    # ---- v2 helpers ----
    def _authentic_withdrawal(self, w, approval_payload):
        """Return (ok, reason). A withdrawal counts only if it is a well-formed hap-withdrawal/1
        envelope signed by the same enrolled approver key that signed the approval."""
        fx = self.fx
        try:
            if not isinstance(w, dict) or set(w) != {"payload", "signature"}:
                return False, "unsigned or malformed envelope"
            p = w["payload"]
            if not isinstance(p, dict) or set(p) != WITHDRAWAL_FIELDS or p["version"] != "hap-withdrawal/1":
                return False, "fields"
            if p["approver_key_id"] != approval_payload["approver_key_id"] or p["approver"] != approval_payload["approver"]:
                return False, "not the approver of this approval"
            jw = fx["trusted_approver_keys"].get(p["approver_key_id"])
            if jw is None:
                return False, "approver key not enrolled"
            _verify_sig(jw, w)
            _uint(p["withdrawn_at"], "withdrawn_at")
            return True, ""
        except (ModelError, KeyError, TypeError):
            return False, "signature or format not valid for the approver key"

    def evaluate(self, req: dict) -> dict:
        fx, fl = self.fx, self.flags
        checks = {}
        self._step_no += 1
        v2 = "withdrawal_view" in req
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
        sig_ok = False
        if high and fl["require_approval"]:
            if appr is None:
                for k in ("approval_authentic", "approval_bound_to_action", "approval_unused"):
                    checks[k] = UNPROVED
                if v2:
                    checks["approval_not_expired"] = UNPROVED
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
                    sig_ok = True
                    in_window = _uint(p["not_before"], "nbf") <= now < _uint(p["expires_at"], "exp")
                    if not in_window and not (v2 and fl["separate_expiry"]):
                        raise ModelError("approval outside validity window")
                    checks["approval_authentic"] = PROVED
                    approval_ok = True
                    cap_from_approval = _uint(p["max_total_units"], "max_total_units")
                    if v2:
                        checks["approval_not_expired"] = (PROVED if in_window else FALSE) if fl["separate_expiry"] else PROVED
                except (ModelError, KeyError, TypeError):
                    checks["approval_authentic"] = FALSE
                    if v2:
                        checks["approval_not_expired"] = UNPROVED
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
            # v2: approval_not_withdrawn
            if v2:
                checks["approval_not_withdrawn"] = self._withdrawal_check(req, appr, approval_ok, now)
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
            if v2:
                self.executed.append({"step": self._step_no, "approval_id": appr["payload"]["id"] if appr else None,
                                      "amount_units": amount, "status": "executed"})
        return {"decision": decision, "checks": checks}

    def _withdrawal_check(self, req, appr, approval_ok, now):
        fl = self.flags
        if not fl["check_withdrawal"]:
            return PROVED
        if not approval_ok:
            return UNPROVED   # cannot tie a withdrawal to an approval that is not itself authentic
        wv = req.get("withdrawal_view")
        cached = False
        if fl["withdrawal_at_plan_start_only"]:
            plan = req.get("plan_id")   # steps without a plan_id are standalone actions
            if plan is None:
                pass
            elif plan not in self._plan_start_views:
                self._plan_start_views[plan] = wv
            else:
                wv = self._plan_start_views[plan]
                cached = True   # the plan-start view is reused as-is, freshness included (that is the weakness)
        # The withdrawal view must be at least as fresh as the request (same rule as revocation_view).
        if not isinstance(wv, dict) or "as_of" not in wv or (not cached and epoch(wv["as_of"]) < now):
            return UNPROVED
        aid = appr["payload"]["id"]
        for w in wv.get("withdrawals", []) or []:
            ok, why = self._authentic_withdrawal(w, appr["payload"])
            if not ok:
                self.ignored_withdrawals.append({"step": self._step_no, "reason": why})
                continue
            p = w["payload"]
            if p["approval_id"] != aid:
                continue
            effective = p["withdrawn_at"] <= now if fl["tie_goes_to_withdrawal"] else p["withdrawn_at"] < now
            if effective:
                return FALSE
        return PROVED


# =====================================================================
# v3 extension: self-learning policy, device-bound owner key, hash-chained log,
# owner cut-off from the loss time with an offline recovery key.
# Evaluated only for requests that carry "owner_control" (v3 field). Requests without it
# (HAP-001..HAP-009) are evaluated by the unchanged v2 code above.
# =====================================================================
import copy as _copy

GENESIS_HASH = "0" * 64
KEY_RECORD_FIELDS = {"version", "id", "owner", "recovery_key_id", "device_key_id", "device_key", "account_key_id",
                     "account_key", "issued_at", "nonce"}
ACCOUNT_SESSION_FIELDS = {"version", "account_id", "account_key_id", "session_id", "issued_at", "expires_at"}
POLICY_UPDATE_FIELDS = {"version", "id", "proposed_by", "base_policy_digest", "proposed_policy", "proposed_at", "nonce"}
LOG_ENTRY_FIELDS = {"version", "seq", "prev_hash", "kind", "subject_digest", "signed_at", "recorded_at", "device_key_id"}
CUTOFF_FIELDS = {"version", "id", "owner", "signer_key_id", "device_key_id", "lost_at", "issued_at", "nonce"}
RESTORE_FIELDS = {"version", "id", "owner", "signer_key_id", "cutoff_id", "cutoff_digest", "issued_at", "nonce"}
LOG_KINDS = {"approval", "execution", "policy_update", "cutoff", "restore"}
V3_CHECKS = ["policy_update_authorized", "approval_by_owner_device_key", "approval_log_intact", "approval_not_cut_off"]

V3_DEFAULT_FLAGS = dict(
    learning_may_loosen=False,            # weak: applies any learned update, also loosening, without owner signature
    accept_account_credential=False,      # weak: a valid account session counts as the owner's approval
    check_log_chain=True,                 # weak False: the approval log is not checked at all
    check_log_signatures=True,            # weak False: links are checked but entries need not be device-signed
    check_cutoff=True,                    # weak False: cut-offs are ignored entirely
    vendor_list_only=False,               # weak True: only a vendor-hosted revocation list is consulted
    vendor_stale_fails_open=False,        # weak True (with vendor_list_only): unreachable/stale vendor list = not revoked
    accept_device_signed_cutoff=False,    # weak True: a cut-off signed by the (stolen) device key counts
    device_key_may_cancel_cutoff=False,   # weak True: a restore signed by the device key lifts a cut-off
    trust_claimed_signed_at=False,        # weak True: cut-off judged only by the approval's claimed signed_at
    cutoff_strict_time=False,             # weak True: lost_at == signed_at is not cut off
    ignore_cutoff_publication_position=False,  # weak True: position relative to the recorded cut-off is not compared
)


class Verifier(Verifier):  # noqa: F811  (v3 verifier; same name so the v2 runner style carries over)
    """v3 reference verifier. Subclasses the v2 verifier; for requests without 'owner_control'
    it is exactly the v2 verifier. v3 flags weaken it on purpose (see V3_DEFAULT_FLAGS)."""

    def __init__(self, fixture, **flags):
        v3 = dict(V3_DEFAULT_FLAGS)
        for k in list(flags):
            if k in v3:
                v3[k] = flags.pop(k)
        super().__init__(fixture, **flags)
        self.v3flags = v3
        self.key_record = fixture.get("owner_key_record")
        self.keys_ok = False
        self.device_jwk = self.recovery_jwk = self.account_jwk = None
        try:
            kc = self.key_record
            p = kc["payload"]
            if set(kc) == {"payload", "signature"} and set(p) == KEY_RECORD_FIELDS and p["version"] == "hap-key-record/1":
                rec = fixture["owner_recovery_keys"][p["recovery_key_id"]]   # pinned at setup
                if rec.get("kid") != p["recovery_key_id"]:
                    raise ModelError("recovery key id mismatch")
                _verify_sig(rec, kc)      # the record is certified by the recovery key
                for k in ("device_key", "account_key"):
                    _pub(p[k])
                self.device_jwk, self.recovery_jwk, self.account_jwk = p["device_key"], rec, p["account_key"]
                if self.device_jwk["kid"] != p["device_key_id"] or self.account_jwk["kid"] != p["account_key_id"]:
                    raise ModelError("kid mismatch")
                self.keys_ok = True
        except (ModelError, KeyError, TypeError):
            self.keys_ok = False
        self.policy_state = _copy.deepcopy(fixture.get("learned_policy", {}))
        self.committed_log = []          # log as last accepted by this verifier (its checkpoint)
        self.known_cutoffs = {}          # cutoff id -> (digest, payload) recorded in the committed log
        self.policy_updates_applied = []
        self.policy_updates_rejected = []
        self.ignored_cutoffs = []
        self.ignored_restores = []
        self._seen_ignored = set()

    # ---------------- helpers ----------------
    def _signed_by(self, env, jwk_, fields, version):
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

    @staticmethod
    def _is_tightening(base, prop):
        """True only if every limit is unchanged or lower and no required check or high-impact tool is removed."""
        try:
            if set(prop) != set(base):
                return False
            if _uint(prop["per_action_cap_units"], "cap") > base["per_action_cap_units"]:
                return False
            if _uint(prop["cumulative_cap_units"], "cap") > base["cumulative_cap_units"]:
                return False
            if not set(base["required_checks"]) <= set(prop["required_checks"]):
                return False
            if set(base["high_impact_tools"]) - set(prop["high_impact_tools"]):
                return False
            return True
        except (ModelError, KeyError, TypeError):
            return False

    def _policy_check(self, oc):
        upd = oc.get("policy_updates")
        if upd is None:
            return UNPROVED
        if not isinstance(upd, list):
            return FALSE
        state = PROVED
        weak = self.v3flags["learning_may_loosen"]
        for u in upd:
            try:
                p = u["payload"]
                if not isinstance(u, dict) or set(u) != {"payload", "signature"} or set(p) != POLICY_UPDATE_FIELDS \
                        or p["version"] != "hap-policy-update/1":
                    raise ModelError("shape")
            except (ModelError, KeyError, TypeError):
                self.policy_updates_rejected.append("malformed")
                state = FALSE
                continue
            owner_signed = self.keys_ok and self._signed_by(u, self.device_jwk, POLICY_UPDATE_FIELDS, "hap-policy-update/1")
            if p["base_policy_digest"] != digest_json(self.policy_state) and not weak:
                self.policy_updates_rejected.append(p["id"] + ": base policy mismatch")
                state = FALSE
                continue
            if self._is_tightening(self.policy_state, p["proposed_policy"]):
                self.policy_state = _copy.deepcopy(p["proposed_policy"])   # tightening is applied automatically
                self.policy_updates_applied.append(p["id"] + ": tighten")
            elif owner_signed:
                self.policy_state = _copy.deepcopy(p["proposed_policy"])   # loosening only with the owner device key
                self.policy_updates_applied.append(p["id"] + ": loosen, owner-signed")
            elif weak:
                self.policy_state = _copy.deepcopy(p["proposed_policy"])
                self.policy_updates_applied.append(p["id"] + ": loosen, learned (weak)")
            else:
                self.policy_updates_rejected.append(p["id"] + ": loosening without owner signature")
                state = FALSE
        return state

    def _log_check(self, log):
        fl = self.v3flags
        if not fl["check_log_chain"]:
            return PROVED
        if not isinstance(log, list) or not log:
            return UNPROVED
        prev, prev_time = GENESIS_HASH, None
        for i, e in enumerate(log):
            try:
                p = e["payload"]
                if not isinstance(e, dict) or set(e) != {"payload", "signature"} or set(p) != LOG_ENTRY_FIELDS \
                        or p["version"] != "hap-log-entry/1":
                    return FALSE
            except (KeyError, TypeError):
                return FALSE
            if fl["check_log_signatures"]:
                if not self.keys_ok or p["device_key_id"] != self.device_jwk["kid"]:
                    return FALSE
                try:
                    _verify_sig(self.device_jwk, e)
                except (ModelError, KeyError, TypeError):
                    return FALSE
            if p["seq"] != i or isinstance(p["seq"], bool) or p["prev_hash"] != prev:
                return FALSE
            if p["kind"] not in LOG_KINDS:
                return FALSE
            if prev_time is not None and p["recorded_at"] < prev_time:
                return FALSE
            prev, prev_time = envelope_digest(e), p["recorded_at"]
        # checkpoint: entries this verifier already accepted must still be present, unchanged
        if len(log) < len(self.committed_log):
            return FALSE
        for a, b in zip(self.committed_log, log):
            if envelope_digest(a) != envelope_digest(b):
                return FALSE
        return PROVED

    def _collect_cutoffs(self, view):
        """Authentic cut-offs are signed by the pre-registered recovery key. Returns {id: (digest, payload)}."""
        fl = self.v3flags
        found = {}
        if not isinstance(view, dict):
            return found
        for c in view.get("cutoffs", []) or []:
            if not isinstance(c, dict) or not isinstance(c.get("payload"), dict):
                continue
            p = c["payload"]
            if p.get("version") != "hap-cutoff/1":
                continue
            by_recovery = self.keys_ok and p.get("signer_key_id") == self.recovery_jwk["kid"] and \
                self._signed_by(c, self.recovery_jwk, CUTOFF_FIELDS, "hap-cutoff/1")
            by_device = self.keys_ok and p.get("signer_key_id") == self.device_jwk["kid"] and \
                self._signed_by(c, self.device_jwk, CUTOFF_FIELDS, "hap-cutoff/1")
            if (by_recovery or (by_device and fl["accept_device_signed_cutoff"])) and \
                    p.get("device_key_id") == self.device_jwk["kid"]:
                found[p["id"]] = (envelope_digest(c), p)
            else:
                key = (self._step_no, envelope_digest(c) if "signature" in c else id(c))
                if key not in self._seen_ignored:
                    self._seen_ignored.add(key)
                    self.ignored_cutoffs.append({"id": p.get("id"), "reason": "not signed by the recovery key"})
        return found

    def _cutoff_check(self, oc, appr, approval_ok, log, log_state, now):
        fl = self.v3flags
        if not fl["check_cutoff"]:
            return PROVED
        if not self.keys_ok:
            return UNPROVED
        view = oc.get("cutoff_view")
        if fl["vendor_list_only"]:
            vl = view.get("vendor_revocation_list") if isinstance(view, dict) else None
            if not isinstance(vl, dict) or not vl.get("reachable", False) or "as_of" not in vl \
                    or epoch(vl["as_of"]) < now:
                return PROVED if fl["vendor_stale_fails_open"] else UNPROVED
            hit = self.device_jwk["kid"] in (vl.get("revoked_device_keys", []) or [])
            return FALSE if hit else PROVED
        if not isinstance(view, dict):
            return UNPROVED
        cutoffs = self._collect_cutoffs(view)
        for cid, rec in self.known_cutoffs.items():
            cutoffs.setdefault(cid, rec)   # a recorded cut-off cannot be dropped from a later view
        lifted = set()
        for r in view.get("restores", []) or []:
            if not isinstance(r, dict) or not isinstance(r.get("payload"), dict):
                continue
            p = r["payload"]
            ok_rec = p.get("signer_key_id") == self.recovery_jwk["kid"] and \
                self._signed_by(r, self.recovery_jwk, RESTORE_FIELDS, "hap-cutoff-restore/1")
            ok_dev = fl["device_key_may_cancel_cutoff"] and \
                self._signed_by(r, self.device_jwk, RESTORE_FIELDS, "hap-cutoff-restore/1")
            tgt = cutoffs.get(p.get("cutoff_id"))
            if (ok_rec or ok_dev) and tgt is not None and tgt[0] == p.get("cutoff_digest"):
                lifted.add(p["cutoff_id"])
            else:
                key = ("r", self._step_no, envelope_digest(r) if "signature" in r else id(r))
                if key not in self._seen_ignored:
                    self._seen_ignored.add(key)
                    self.ignored_restores.append({"id": p.get("id"), "reason": "not signed by the recovery key, or names another cut-off"})
        active = {k: v for k, v in cutoffs.items() if k not in lifted}
        if not active:
            return PROVED
        if not approval_ok:
            return UNPROVED
        if log_state != PROVED or not isinstance(log, list):
            return UNPROVED   # without an intact log the chain position cannot be established
        ad = envelope_digest(appr)
        pos = [i for i, e in enumerate(log) if e["payload"]["kind"] == "approval" and e["payload"]["subject_digest"] == ad]
        if len(pos) != 1:
            return UNPROVED
        i = pos[0]
        signed_at = log[i]["payload"]["signed_at"]
        cutoff_digests_all = {dg for dg, _ in cutoffs.values()}
        for dg, c in active.values():
            lost = c["lost_at"]
            if (signed_at > lost) if fl["cutoff_strict_time"] else (signed_at >= lost):
                return FALSE
            if fl["trust_claimed_signed_at"]:
                continue
            # chain order: an approval appended after any entry recorded at/after lost_at is after the loss
            if any(log[j]["payload"]["recorded_at"] >= lost for j in range(i)):
                return FALSE
            # chain order: an approval appended after the cut-off record itself is after the cut-off
            if not fl["ignore_cutoff_publication_position"]:
                cpos = [j for j, e in enumerate(log) if e["payload"]["kind"] == "cutoff"
                        and e["payload"]["subject_digest"] == dg]
                if cpos and i > min(cpos):
                    return FALSE
        return PROVED

    # ---------------- evaluate ----------------
    def evaluate(self, req: dict) -> dict:
        if "owner_control" not in req:
            return super().evaluate(req)
        fx = self.fx
        fl3 = self.v3flags
        oc = req["owner_control"] if isinstance(req["owner_control"], dict) else {}
        pol_state = self._policy_check(oc)
        base_policy = fx["policy"]
        eff = dict(base_policy)
        if "per_action_cap_units" in self.policy_state:
            eff["per_action_cap_units"] = min(base_policy["per_action_cap_units"], self.policy_state["per_action_cap_units"])
        self.fx = dict(fx)
        self.fx["policy"] = eff
        n_ign_before = len(self.ignored_withdrawals)
        try:
            base = super().evaluate(req)
        finally:
            self.fx = fx
        checks = dict(base["checks"])
        now = epoch(req["now"])
        appr = req.get("approval")
        approval_ok = checks.get("approval_authentic") == PROVED
        high = req["tool"] in base_policy["high_impact_tools"]
        root_id = fx["chain"][0]["payload"]["root_id"]
        amount = (req.get("params") or {}).get(base_policy["spend_param"])

        if "cumulative_cap_units" in self.policy_state and checks.get("cumulative_cap") == PROVED \
                and isinstance(amount, int) and not isinstance(amount, bool):
            before = self.spent.get(root_id, 0) - (amount if base["decision"] == "accept" else 0)
            if before + amount > self.policy_state["cumulative_cap_units"]:
                checks["cumulative_cap"] = FALSE

        # R2: device-bound owner key, separate from the account credential
        if high:
            acct_ok = False
            acct = oc.get("account_session")
            if self.keys_ok and isinstance(acct, dict):
                try:
                    pa = acct["payload"]
                    acct_ok = self._signed_by(acct, self.account_jwk, ACCOUNT_SESSION_FIELDS, "hap-account-session/1") \
                        and pa["account_key_id"] == self.account_jwk["kid"] \
                        and _uint(pa["issued_at"], "i") <= now < _uint(pa["expires_at"], "e")
                except (ModelError, KeyError, TypeError):
                    acct_ok = False
            dev_ok = False
            if appr is not None and self.keys_ok:
                try:
                    dev_ok = appr["payload"].get("approver_key_id") == self.device_jwk["kid"] and \
                        self._signed_by(appr, self.device_jwk, APPROVAL_FIELDS, "hap/1")
                except (KeyError, TypeError, AttributeError):
                    dev_ok = False
            if dev_ok:
                dev_state = PROVED
            elif fl3["accept_account_credential"] and acct_ok:
                dev_state = PROVED      # weak: the account credential stands in for the device key
            elif appr is None and not acct_ok:
                dev_state = UNPROVED
            else:
                dev_state = FALSE
        else:
            dev_state = PROVED
        checks["approval_by_owner_device_key"] = dev_state
        checks["policy_update_authorized"] = pol_state

        log = oc.get("approval_log")
        log_state = self._log_check(log)
        checks["approval_log_intact"] = log_state
        checks["approval_not_cut_off"] = self._cutoff_check(oc, appr, approval_ok, log, log_state, now)

        decision = "accept" if all(v == PROVED for v in checks.values()) else "reject"
        if base["decision"] == "accept" and decision == "reject":
            # undo the v2 side effects of an acceptance that v3 rejects
            if isinstance(amount, int) and not isinstance(amount, bool):
                self.spent[root_id] = self.spent.get(root_id, 0) - amount
            if appr is not None and approval_ok:
                self.used.discard(appr["payload"]["id"])
            self.executed = [e for e in self.executed if e["step"] != self._step_no]
        if decision == "reject" and base["decision"] == "reject" and high and not approval_ok \
                and fl3["accept_account_credential"] and dev_state == PROVED:
            # weak variant only: a valid account session stands in for the approval
            rest = {k: v for k, v in checks.items() if k not in (
                "approval_authentic", "approval_bound_to_action", "approval_unused",
                "approval_not_expired", "approval_not_withdrawn", "approval_not_cut_off")}
            if all(v == PROVED for v in rest.values()):
                decision = "accept"
                for k in ("approval_authentic", "approval_bound_to_action", "approval_unused",
                          "approval_not_expired", "approval_not_withdrawn", "approval_not_cut_off"):
                    if k in checks:
                        checks[k] = PROVED
                if isinstance(amount, int) and not isinstance(amount, bool):
                    self.spent[root_id] = self.spent.get(root_id, 0) + amount
                self.executed.append({"step": self._step_no, "approval_id": None, "amount_units": amount,
                                      "status": "executed"})
        if decision == "accept" and log_state == PROVED and isinstance(log, list):
            self.committed_log = _copy.deepcopy(log)
        if log_state == PROVED and isinstance(log, list) and self.keys_ok:
            found = self._collect_cutoffs(oc.get("cutoff_view"))
            digs = {e["payload"]["subject_digest"] for e in log if e["payload"]["kind"] == "cutoff"}
            for cid, (dg, p) in found.items():
                if dg in digs:
                    self.known_cutoffs[cid] = (dg, p)
        return {"decision": decision, "checks": checks}
