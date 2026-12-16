# Human-approval conformance vectors v3.1: design note (draft for discussion)

Status: draft for discussion, written as an individual contributor. Not an official artifact of any body. Test-only deterministic keys. Reference model only.

v3.1 keeps HAP-001..HAP-019 unchanged (run with profile "v3") and adds HAP-020..HAP-037 (profile "v3.1"). The full list of exception situations is in EXCEPTIONS_v3_1.md (47 items).

## What v3.1 adds

**W Independent witness.** At setup the recovery key signs an enrollment (`hap-enroll/1`) that registers a witness key held on the owner's recovery device, a duress key, `max_checkpoint_age_s` (600), `max_clock_skew_s` (60) and `auto_tighten_floor_units` (100000). All owner keys must be distinct. The witness periodically signs `hap-checkpoint/1` {log_index, head_hash, checked_at}; checkpoints are stored off the device and carried in `owner_control.witness_view`.
- `log_matches_witness`: false if any authentic checkpoint's index is missing from the presented log (rollback) or its head_hash differs (rewrite, rebuild, fork); unproved if there is no authentic checkpoint. This closes v3 tamper T11 (HAP-020) and the first-look case of HAP-018 step 3 (HAP-021).
- `witness_checkpoint_fresh` (high-impact only): unproved if the newest checkpoint is later than the verifier clock by more than 60 s (clock rolled back); false if older than 600 s (witness offline, records after it are unwitnessed).

**D Duress.** A duress PIN makes the device emit a normal approval plus `hap-duress/1` signed by the duress key. `approval_not_under_duress` is false from then on until `hap-duress-clear/1` signed by the recovery key names that signal (HAP-030).

**P Profiles.** The verifier's configuration, not the request, decides which checks run. Under profile v3.1 a request without `owner_control` or `withdrawal_view` is evaluated with those fields missing (fail closed). In v3 and v2, removing the field silently removed the check (HAP-037, tamper T21).

**Cut-off refinements.** Every active cut-off applies, so the earliest lost_at wins; moving lost_at later needs a recovery-signed restore (HAP-027). A restore lifts only the cut-off whose digest it names (HAP-028). An approval with not_before at/after lost_at is cut off even if signed earlier (HAP-031). A cut-off record in an intact log whose envelope is missing makes `approval_not_cut_off` unproved (HAP-036). Restores signed by agent keys are ignored (HAP-034).

**Learning refinement.** Unsigned automatic tightening below the floor is rejected and not applied (HAP-032). No tolerance for small loosening (HAP-033).

**Keys.** Approval authority cannot be delegated: keys delegated by the device key cannot approve (HAP-029). A new device key is enrolled only by `hap-device-rotation/1` signed by the recovery key; this starts a new log epoch and retires the old key (HAP-035).

## Envelopes added

| Envelope | Fields | Signed by |
|---|---|---|
| hap-enroll/1 | version, id, owner, recovery_key_id, witness_key_id, witness_key, duress_key_id, duress_key, max_checkpoint_age_s, max_clock_skew_s, auto_tighten_floor_units, issued_at, nonce | recovery key |
| hap-checkpoint/1 | version, id, witness_key_id, log_index, head_hash, checked_at, nonce | witness key |
| hap-duress/1 | version, id, owner, duress_key_id, signal_at, nonce | duress key |
| hap-duress-clear/1 | version, id, owner, signer_key_id, duress_digest, issued_at, nonce | recovery key |
| hap-subdelegation/1 | version, id, owner, device_key_id, delegate, delegate_key_id, delegate_key, issued_at, expires_at, nonce | device key (never grants approval) |
| hap-device-rotation/1 | version, id, owner, signer_key_id, old_device_key_id, new_device_key_id, new_device_key, rotated_at, nonce | recovery key |

## Tie and edge rules
- signed_at == lost_at: cut-off wins (v3). not_before == lost_at: cut off.
- Checkpoint age exactly 600 s is still fresh; 601 s is stale. Clock behind the newest checkpoint by exactly 60 s is tolerated.
- Two checkpoints with the same checked_at: the higher log_index is the newest.

## Honest limits
- Witness plus device compromised together: a rewritten history can be certified (tamper T4). Recovery key plus device: full takeover.
- Before the first checkpoint covers a record, rewrites of that record are not detectable by the witness.
- A clock rolled back to a time after the newest checkpoint is not detected (tamper T9). v3.2 narrows this with a high-water mark.
- After theft the owner cannot append to the device-signed log, so the withheld-envelope rule (HAP-036) only helps if the record got in. Publishing cut-offs through the same off-device channel as checkpoints would tie cut-off freshness to checkpoint freshness; not modeled.
- Policy updates signed by the stolen device key are not yet subject to the cut-off (E-17). Closed in v3.2.
- Low-impact actions and tools holding cached tokens are not stopped by the cut-off (E-33, E-34).
- Executed actions are never undone.

Target sentence: "ID theft alone: 0 actions; device theft: owner cuts off from the loss time, directly; a rewritten history is caught by the owner's own witness."
