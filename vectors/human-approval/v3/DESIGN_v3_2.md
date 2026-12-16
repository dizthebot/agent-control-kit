# Human-approval conformance vectors v3.2: design note (draft for discussion)

Status: draft for discussion, written as an individual contributor. Not an official artifact of any body. Test-only deterministic keys. Reference model only, not a product.

v3.2 keeps HAP-001..HAP-037 byte-identical (HAP-001..HAP-009 from the published v2 file, HAP-010..HAP-019 with profile "v3", HAP-020..HAP-037 with profile "v3.1") and adds HAP-038..HAP-041 with profile "v3.2". Profile v3.2 = profile v3.1 plus the two rules below. The exception catalog is EXCEPTIONS_v3_2.md (48 items); the v2 field-stripping finding is in ADVISORY_v2.md.

## Rule 1: policy updates are checked against the cut-off (closes E-17)

In v3.1 a policy update signed by the owner's device key was enough to loosen the learned policy. A thief holding the device could therefore raise limits until the device key was rotated, even after the owner had issued a cut-off.

Under profile v3.2, for every policy update signed by the device key, while at least one cut-off is active (not lifted by a recovery-signed restore):
- rejected (policy_update_authorized = false) if proposed_at >= lost_at (a tie goes to the cut-off);
- rejected if its log record (kind "policy_update", subject_digest = digest of the update) has signed_at >= lost_at;
- rejected if its log record comes after a record with recorded_at >= lost_at, or after the cut-off record (chain position, so backdating does not help);
- unproved if its log position cannot be established (no single matching record, or the log is not intact).

A rejected update is not applied. A policy update signed by the recovery key (proposed_by "owner-recovery", same envelope hap-policy-update/1) is authorized for tightening and loosening; it is how the owner loosens after a cut-off. The learner key still may only tighten, down to the floor.

Vectors: HAP-038 (thief's post-loss loosening rejected; owner's recovery-signed loosening accepted), HAP-039 (tie at lost_at, backdated update placed after a post-loss record, genuine pre-loss control accepted).

## Rule 2: time high-water mark (narrows v3.1 tamper T9)

The witness can only reveal a clock rolled back to a time before its newest checkpoint. Under profile v3.2 the verifier also keeps a high-water mark: the highest "now" it has evaluated at. For a high-impact request, if now + max_clock_skew_s < mark, witness_checkpoint_fresh is unproved (fail closed). The mark must be persisted by the deployment across restarts, on storage the verifier host's other software cannot reset. In the vectors the mark starts empty for each case; the reference model accepts a persisted value through Verifier(..., high_water_mark=...).

Vector: HAP-040. Tamper tests T7-T10 in tamper_tests_v3_2.py cover a fresh verifier, a restarted verifier with a persisted mark, and the 60 s skew boundary.

What stays open: a verifier with no mark at all (its first request after installation, or after its storage was reset) still cannot detect a rollback to a time after the newest checkpoint (tamper T7). Closing that fully needs an outside time source, such as a fresh witness-signed time in the request; not modeled.

## Required fields (asserted for v2 requests)

HAP-041 runs the HAP-007 and HAP-008 requests with withdrawal_view removed under profile v3.2: both are rejected because the missing field is missing evidence (approval_not_withdrawn unproved). The published v2 verifier accepts both (ADVISORY_v2.md); profile v3 also accepts both (tamper T11).

## Mutation matrix additions

| Weakened verifier flag | Caught by |
|---|---|
| policy_updates_ignore_cutoff | HAP-038, HAP-039 |
| policy_cutoff_by_claimed_time_only | HAP-039 |
| ignore_time_high_water_mark | HAP-040 |

fields_opt_in is now also caught by HAP-041.

## Honest limits (changes from v3.1)
- Device-signed policy updates made after the theft but before the owner's chosen lost_at still apply (same as approvals; set lost_at early).
- First-look clock rollback without any persisted mark remains (see Rule 2).
- All other v3.1 limits are unchanged: witness plus device compromise, recovery key plus device, verifier host compromise, executed actions not undone, low-impact actions and cached tool tokens.
