# Human-approval conformance vectors v3: design note (draft for discussion)

Status: draft for discussion, written as an individual contributor. Not an official artifact of any body. Test-only deterministic keys. Reference model only, not a product.

Note (v3.1): the request-carried opt-in described below let a caller remove a check by removing a field; from v3.1 on the verifier configuration (profile) decides required checks. See ADVISORY_v2.md.

v3 extends v2 (HAP-001..HAP-009, copied unchanged). A request opts in to v3 by carrying the field `owner_control`. Requests without it are evaluated by the unchanged v2 code.

## Requirements

**R1 Learning only tightens.** A learned policy update (`hap-policy-update/1`) is tightening if no cap rises and no required check or high-impact tool is removed. Tightening applies automatically. Any loosening applies only if signed by the owner's device key. An update whose `base_policy_digest` is not the current policy is rejected. Check: `policy_update_authorized`. Vector: HAP-010.

**R2 Account theft alone is not enough.** At setup the owner registers a device-bound owner key, separate from the account login credential. A high-impact approval must be signed by that device key. A valid account session, or an approval signed with the account credential, is never enough. Check: `approval_by_owner_device_key`. Vector: HAP-011.

**R3 Hash-chained approval log.** Each log record (`hap-log-entry/1`) holds `seq`, `prev_hash` (digest of the previous signed record; genesis is 64 zeros), `kind`, `subject_digest`, `signed_at`, `recorded_at`, and is signed by the device key. `recorded_at` must not go backwards. Records the verifier already accepted must still be present unchanged (checkpoint). Check: `approval_log_intact`. Vectors: HAP-012 (delete), HAP-013 (insert, reorder), HAP-018 (delete with links recomputed).

**R4 Owner cuts off directly from the loss time.** At setup the owner registers an offline recovery key, separate from the device key, and pins its public key. The key record (`hap-key-record/1`) is signed by the recovery key. A cut-off (`hap-cutoff/1`) names the device key and `lost_at`, and counts only if signed by the recovery key. The owner's own verifier checks it locally; no vendor, supplier or other service is in the path. Effects: the device key is revoked from `lost_at`; an approval signed by it is invalid if `signed_at >= lost_at`, if its record follows a record with `recorded_at >= lost_at`, or if its record follows the cut-off record. Only a restore (`hap-cutoff-restore/1`) signed by the recovery key and bound to that cut-off's digest lifts it. A cut-off recorded in the verifier's log cannot be dropped from a later view. Check: `approval_not_cut_off`. Vectors: HAP-014 (a), HAP-015 (b), HAP-016 and HAP-019 (c), HAP-017 (restore).

**R5 Honest limits.** See the end of this note.

## Envelope formats (all Ed25519 over canonical JSON, as in v2)

| Envelope | Fields |
|---|---|
| hap-key-record/1 | version, id, owner, recovery_key_id, device_key_id, device_key, account_key_id, account_key, issued_at, nonce |
| hap-account-session/1 | version, account_id, account_key_id, session_id, issued_at, expires_at |
| hap-policy-update/1 | version, id, proposed_by, base_policy_digest, proposed_policy {per_action_cap_units, cumulative_cap_units, required_checks, high_impact_tools}, proposed_at, nonce |
| hap-log-entry/1 | version, seq, prev_hash, kind (approval, execution, policy_update, cutoff, restore), subject_digest, signed_at, recorded_at, device_key_id |
| hap-cutoff/1 | version, id, owner, signer_key_id, device_key_id, lost_at, issued_at, nonce |
| hap-cutoff-restore/1 | version, id, owner, signer_key_id, cutoff_id, cutoff_digest, issued_at, nonce |

`owner_control` = {policy_updates, account_session, approval_log, cutoff_view {cutoffs, restores, vendor_revocation_list (only read by the weak vendor variant)}}.

States are the v2 three: proved, unproved (fail closed), false. Accept only if every evaluated check is proved.

## Tie rules

- v2 kept: a withdrawal stamped at `now` wins.
- `signed_at == lost_at`: the cut-off wins (HAP-014 step 3).
- A record with `recorded_at == lost_at` counts as at or after the loss.
- A cut-off and an approval in the same second: the chain order decides; anything appended after the cut-off record is after the cut-off.

## Honest limits (R5)

- If the device (with its biometric unlock), the account and the recovery key are all taken, nothing here stops the attacker.
- Actions already executed before the cut-off are not undone. The cut-off only stops what has not yet executed (HAP-017).
- Clock trust: `lost_at` is chosen by the owner, but `signed_at` and `recorded_at` are written by the device key, which the thief may hold. Chain order limits backdating only while earlier records keep their original stamps. A thief who rewrites the whole log with the device key before the verifier has accepted any of it can hide the loss (tamper test T11). The checkpoint catches a rewrite only after the verifier has accepted the original records (T11b). An independent witness or an external timestamp would close this gap; v3 does not provide one.
- Delivery: "directly" means the verifier needs no vendor, but the cut-off must still reach the verifier. If the thief controls the machine that runs the verifier, a local check cannot help.
- If the recovery key is lost, the owner cannot cut off or restore.
- Loosening signed by the device key is allowed (R1). After the device is stolen, such loosening is caught only if it is signed at or after `lost_at` or after the cut-off.

Target sentence: "ID theft alone: 0 actions; device theft: owner cuts off from the loss time, directly."
