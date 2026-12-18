# Human-approval conformance vectors v4.1: design note (draft for discussion)

Status: draft for discussion, written as an individual contributor. Not an official artifact of any body. Test-only deterministic keys. Reference model only, not a product.

v4.1 does not change HAP-001..HAP-058 and does not change anything under `vectors/human-approval/` outside this folder. Profile `"v4.1"` subclasses the v4 verifier. The canonical JSON digest, the Ed25519 envelope, the three-state verdict, and every v4 rule stay in that code. A check is `proved`, `unproved`, or `false`. The request is accepted only when every evaluated check is `proved`. Stripping a profile-required field or view is `unproved`. Evidence that is present and fails is `false`.

Profile v4.1 does not honor `fields_opt_in`. Removing `org_view` stays `unproved`.

The amounts are abstract units. The delegation chain and its leaf digest come from the published v2 fixture, through the v4 builder. Spend is counted by the verifier, per root, inside the policy's `split_window_s`.

This model cannot close four gaps, and the vectors do not pretend to:

- HR entry lag. A role view and an emergency revocation exist only after a person records them.
- Rubber-stamp approval fatigue. A signature counts even when the approver did not read the batch.
- A compromised verifier host for the period a bundle covers. The bundle can be internally consistent and still be false.
- External compensation execution failure. The audit chain is not the payment rail.

## Rule 1. Role-view TTL and emergency revocation

`hap-risk-schedule/1`, signed by the org policy key, sets a role-view TTL per tier. The schedule used here is:

| Tier | Role-view TTL | Amount band | Stages required |
|---|---|---|---|
| low | 86400 s | up to 1000 | 0 (the policy signature is the authorization) |
| medium | 3600 s | up to 50000 | 1 |
| high | 300 s | up to 1000000000 | 2 |

`now - as_of > TTL` is `unproved`. `as_of` more than `max_clock_skew_s` (60 s in the fixture) ahead of `now` is `unproved`. A higher tier has the shorter TTL.

`hap-emergency-revocation/1`, signed by the org policy key or the org security key, applies at `revoked_at <= now` and beats a role view that still says `active`. A witness log entry whose envelope is missing is `unproved`. A revocation that was never logged and is not in the view is not detected.

Checks: `role_view_fresh_for_risk`, `emergency_revocation_clear`, `approver_role_current`.

Vectors: HAP-059 (fresh high-risk control), HAP-060 (301 s is stale for high and fresh for low), HAP-061 (revocation, then a stripped envelope).

## Rule 2. Partial execution and the compensation audit chain

An accepted step stays in `executed`. A later rejection or withdrawal does not delete it. A compensating action is a new `request_id` with its own approval. `hap-audit-chain/1`, signed by the org witness, links the original execution-record digest, the rejection or withdrawal digest, and the compensation `request_id`. Reusing the original `request_id` is `false`. A chain that does not name a terminal envelope in the view is `false`. A missing chain is `unproved`.

The chain does not prove that an external system performed the transfer.

Checks: `partial_execution_preserved`, `compensation_audit_chain`.

Vectors: HAP-062 (execute, reject, compensate), HAP-063 (same `request_id`, then a bad terminal digest).

## Rule 3. Batch binding and risk-tier relaxation

`hap-batch-approval/1` binds an ordered list of `{request_id, params_digest}`, the canonical digest of that list, and a binary Merkle root of the same order. An odd trailing leaf is duplicated. Executing a request that is not in the list, or whose `params_digest` differs, is `false`. A wrong Merkle root is `false`.

The schedule's floor tier is the lowest band whose `max_amount_units` covers the amount. Classifying the request below that floor is a relaxation: `relaxation` must be true and the org policy key must sign `hap-risk-classification/1`. The role key cannot. A high tier requires the stage count in the schedule even when the v4 staff ceiling would have stopped at stage 1. Inside the low band, with `relaxation` false, no human signature is required: the policy signature is the pre-authorization. That is not a fail-open path.

Checks: `batch_item_bound`, `risk_tier_authorized`, `approval_quorum_met`.

Vectors: HAP-064 (listed item), HAP-065 (unlisted, altered params, bad root), HAP-066 (low band, missing relaxation flag, policy-key relaxation, role-key relaxation).

## Rule 4. Deadline fail-closed, then a preconfigured acting fallback

`approval_deadline` is an epoch second. `now >= deadline` closes the request, including the tie at equal timestamps. A missing higher-stage approval does not become an approval.

After the deadline, the only remaining path is an acting approval whose `acting_ref` is listed in `hap-timeout-policy/1` (org policy key) and whose amount is within `max_fallback_units`. The acting window, both acting ceilings, the tool, and the no-redelegation rule still apply. An expired acting window, a third-party redelegation, and an amount over the fallback cap are `false`.

Checks: `approval_deadline_open`, `acting_delegation_valid`.

Vectors: HAP-067 (deadline at `now`, manager missing), HAP-068 (acting fallback inside the cap, then over the cap). Tamper T8 covers the expired window and redelegation.

## Rule 5. Break-glass on-call

`hap-oncall-registry/1`, signed by the org policy key, names one on-call key, a ceiling (5000 here), and a maximum window (900 s here). `hap-break-glass/1` is signed by that key. It authorizes only when the amount is within the ceiling and the envelope's own `max_units`, the window length is within the registry maximum, `now` is inside the window, `reason` is non-empty, and the witness log names the envelope. An unregistered key, a longer window, an empty reason, or a missing log entry does not authorize. The log miss is `unproved`. The others are `false`.

Check: `break_glass_authorized`.

Vectors: HAP-069 (control), HAP-070 (ceiling, window, unregistered key, empty reason).

## Rule 6. Session freeze

Two evaluations on the same `session_id` that strip a witnessed rejection, or that split a payment under the staff ceiling without the next stage, set `session_frozen`. Later requests on that session are rejected until `hap-session-unlock/1` is signed by the org recovery key or by an enrolled approver key. The requester's key does not unlock. A different `session_id` is a fresh counter. That is the same shape as a fresh verifier.

Check: `session_not_frozen`. The result also carries `session_frozen`.

Vectors: HAP-071 (two strips, then a recovery unlock), HAP-072 (two splits, a requester-signed unlock, then the recovery key).

## Rule 7. Duress cascade

A `hap-duress/1` signal puts that approver under duress for every later bundle that contains them, not only the `request_id` on the signal. The caller response is `request_refused`. It does not contain the word duress. `silent_alert` is raised beside that response for the operator. A bundle that does not contain the approver is not held. Only `hap-duress-clear/1` signed by the org recovery key lifts the cascade. v4's sticky lock, which would block every later request on the verifier, is narrowed to bundles that contain the approver.

Checks: `duress_cascade_clear`, `approval_not_under_duress`.

Vector: HAP-073 (named request, sibling, a bundle without that approver, recovery clear).

## Rule 8. External approvers

External anchors live in `external_trust`, not in the internal approver set. `hap-external-approval/1` verifies only under those anchors. External approval alone is `false`. Staff plus external, without an approver at the last stage, is `false`. An external key presented as an internal `hap/1` does not count, even if it is also copied into `trusted_approver_keys`. External plus the internal responsible approver is `proved`.

Check: `external_cosigned`.

Vectors: HAP-074 (partner and manager), HAP-075 (external only, then staff plus external).

## Rule 9. Recurring jobs

`recurrence` names a `job_id` and an iteration. The first accepted iteration stores the org-policy digest. A later iteration whose policy digest differs is `false` until `hap-job-reauthorization/1`, signed by the org policy key, names the new digest. A role view that says `left` pauses the next iteration and leaves the executed iteration in place.

Check: `recurrence_still_authorized`.

Vectors: HAP-076 (policy change, then reauthorization), HAP-077 (offboarding).

## Rule 10. Offline evidence bundle

`verify_evidence_bundle_v4_1.py` builds a bundle of approvals, rejections, withdrawals, emergency revocations, acting delegations, the org policy, role views, the org log, witness checkpoints, and the public trust anchors. The manifest is the canonical digest of each record and a SHA-256 over those digests. Verification uses no network.

A missing required record is `unproved`. A rewritten digest, a stale manifest, or a trust anchor that no longer matches the manifest is `false`. Passing `expected_trust` compares the embedded anchors with anchors the caller already holds. Omitting it checks internal consistency only. A bundle minted while the verifier host was compromised can be consistent and still be false.

Check, when a request carries a bundle: `evidence_bundle_intact`. `evidence_bundle: null` means this request is not an audit check.

Vector: HAP-078. The script self-test covers the same strip, hash, trust-swap, and stale-manifest paths.

## Envelopes added in v4.1

v4 envelopes are unchanged and still use their exact field sets. Stripping a field from a present envelope fails that set.

| Envelope | Signed by | Exact payload fields |
|---|---|---|
| `hap-risk-schedule/1` | org policy key | version, id, org, signer_key_id, tool, tiers, issued_at, nonce |
| `hap-risk-classification/1` | org policy key | version, id, org, signer_key_id, request_id, params_digest, tier, relaxation, floor_tier, issued_at, nonce |
| `hap-emergency-revocation/1` | org policy key or org security key | version, id, org, signer_key_id, approver, approver_key_id, revoked_at, reason, nonce |
| `hap-execution-record/1` | org witness key | version, id, request_id, step, params_digest, amount_units, executed_at, approval_ids, nonce |
| `hap-audit-chain/1` | org witness key | version, id, org, signer_key_id, original_request_id, original_execution_digest, terminal_digest, terminal_kind, compensation_request_id, nonce |
| `hap-batch-approval/1` | the approving key | version, id, approver, approver_key_id, delegation_ref, tool, entries, entries_digest, merkle_root, step, not_before, expires_at, nonce, max_total_units |
| `hap-timeout-policy/1` | org policy key | version, id, org, signer_key_id, fallback_acting_digests, max_fallback_units, nonce |
| `hap-oncall-registry/1` | org policy key | version, id, org, signer_key_id, oncall, oncall_key_id, ceiling_units, max_window_s, issued_at, nonce |
| `hap-break-glass/1` | the registered on-call key | version, id, oncall, oncall_key_id, request_id, params_digest, delegation_ref, tool, not_before, expires_at, max_units, reason, nonce |
| `hap-session-unlock/1` | org recovery key or an enrolled approver key | version, id, org, signer_key_id, session_id, issued_at, nonce |
| `hap-external-approval/1` | an external anchor | version, id, approver, approver_key_id, partner, request_id, params_digest, delegation_ref, tool, not_before, expires_at, nonce, step |
| `hap-job-reauthorization/1` | org policy key | version, id, org, signer_key_id, job_id, policy_digest, issued_at, nonce |
| `hap-witness-checkpoint/1` | org witness key | version, id, org, signer_key_id, log_head, seq, issued_at, nonce |
| `hap-evidence-bundle/1` | manifest, not a signature | version, profile, records, manifest |

## Mutation matrix

| Weakened flag | Caught by |
|---|---|
| ignore_role_ttl | HAP-060 |
| ignore_emergency_revocation | HAP-061 |
| drop_executed_history | HAP-062 (also HAP-063) |
| allow_compensation_same_request | HAP-063 |
| skip_compensation_audit_chain | HAP-063 |
| batch_allows_unlisted | HAP-065 |
| batch_ignores_params | HAP-065 |
| ignore_batch_merkle | HAP-065 |
| allow_tier_downgrade_without_policy_key | HAP-066 |
| fail_open_on_timeout | HAP-067 (also HAP-068) |
| timeout_skips_acting_rules | HAP-068 |
| break_glass_ignores_ceiling | HAP-070 |
| break_glass_ignores_window | HAP-070 |
| break_glass_accepts_unregistered | HAP-070 |
| break_glass_skips_reason | HAP-070 |
| ignore_session_freeze | HAP-071 (also HAP-072) |
| accept_unsigned_session_unlock | HAP-072 |
| duress_cascade_single_request_only | HAP-073 |
| external_approval_sufficient | HAP-075 |
| recurrence_ignores_policy_change | HAP-076 |
| recurrence_ignores_offboarding | HAP-077 |
| ignore_evidence_stripping | HAP-078 |
| ignore_evidence_digest | HAP-078 |

`allow_compensation_same_request` only ignores the reused `request_id`. A chain that names the wrong terminal digest still fails until `skip_compensation_audit_chain` is set. `batch_allows_unlisted` does not repair a wrong Merkle root. `break_glass_ignores_ceiling` does not accept an unregistered key, a long window, or an empty reason. `ignore_evidence_stripping` does not accept a rewritten hash.

Inherited v4 flags stay in force on the v4 checks this profile still runs. They are pinned by the v4 suite. This matrix is the v4.1 flag set.

## Honest limits

- HR entry lag remains. If the directory has not produced a revocation or a new role view, the verifier still sees the last signed view.
- An approver who signs a batch without reading it has approved every listed item. The Merkle root stops smuggling. It does not make the approver read.
- A colluding quorum is a valid approval. Same limit as v4 E-66.
- Theft of the org policy key can publish a lower tier, a higher ceiling, or a new on-call registry. The role key cannot.
- A compromised verifier host can skip every check. Same limit as v4 E-67. A bundle exported during that period is not repaired by a matching manifest.
- An executed step is not undone. The compensation chain does not make an external system pay it back.
- Split detection and session freeze are per root and per `session_id` on one verifier. Another root, another session id, or another verifier instance is a fresh counter.
- A coercer who knows about the duress key can force the ordinary signature and skip the signal. Same limit as v3 E-02.
- External HR changes are whatever the partner's anchor last signed.
- Two enrolled names for one human still defeat duplicate-signer and self-approval checks. Same limit as v4 E-50.
