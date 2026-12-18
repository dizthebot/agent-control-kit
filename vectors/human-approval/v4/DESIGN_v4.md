# Human-approval conformance vectors v4: design note (draft for discussion)

Status: draft for discussion, written as an individual contributor. Not an official artifact of any body. Test-only deterministic keys. Reference model only, not a product.

v4 does not change HAP-001..HAP-041 and does not change anything under `vectors/human-approval/` outside this folder. Those cases stay on profiles v2, v3, v3.1 and v3.2. Profile `"v4"` is a separate verifier profile for several enrolled approvers. It subclasses the v3.2 verifier so the canonical JSON digest, the Ed25519 envelope, the three-state verdict and the delegation-chain checks stay the same code. It does not re-impose the single-owner device key. v3 modeled one owner's keys; v3 exception E-07 already said per-person keys were not modeled.

A check is `proved`, `unproved` or `false`. `unproved` means the evidence needed to decide was not carried. `false` means the evidence was carried and the check failed. The request is accepted only when every evaluated check is `proved`. Under profile v4, `org_view` is required. Removing it makes the org checks `unproved`. The weakened `fields_opt_in` flag is the old behaviour: those checks are skipped when the view is absent.

The amounts are abstract units. The delegation chain and its leaf digest come from the published v2 fixture. Spend is counted by the verifier, per root, inside the policy's `split_window_s`. `caller_reported_spent_units` is ignored unless the weakened `trusts_caller_total` flag is set.

## Rule 1. M-of-N quorum

`hap-org-policy/1`, signed by the org policy key, names the enrolled approvers and the quorum M at each stage. M signatures count only when they come from distinct enrolled approvers and bind the same `request_id`, `params_digest` and `delegation_ref`. A second signature from the same person does not count. A key that verifies but is not on that stage does not count. `now` must lie in the intersection of the counted windows `[not_before, expires_at)`. An approval outside that intersection is dropped and the remainder is counted again.

Checks: `approval_quorum_met`, `approval_bound_to_action`, `approval_not_expired`.

Vectors: HAP-042 (positive 2-of-3), HAP-043 (duplicate signer, unregistered key), HAP-044 (other params digest, window ends at `now`).

## Rule 2. Any-one veto, including a tie

A `hap-withdrawal/1` signed by any enrolled approver, or by that approver's valid acting delegate, blocks the whole request. It is not limited to the approval id that signer produced. `withdrawn_at <= now` blocks. When `withdrawn_at == now` the withdrawal wins the tie. A withdrawal dated one second later has not taken effect.

A `hap-duress/1` signal signed by an enrolled approver's duress key blocks that request the same way. Only `hap-duress-clear/1` signed by the org recovery key lifts it. A clear that merely claims the recovery key id, and is signed by the approver, does not.

Already executed steps stay executed.

Some discussions of the same tie (AMEP) report it as unresolved ordering rather than as a failed check. This reference model reports `approval_not_withdrawn` = `false` and rejects. Either report refuses execution. The model does not emit the unresolved variant.

Checks: `approval_not_withdrawn`, `approval_not_under_duress`.

Vectors: HAP-045 (quorum, then a third approver withdraws), HAP-046 (duress), HAP-047 (tie at `now`, and a control one second before the withdrawal).

## Rule 3. Terminal rejection

`hap-rejection/1` is a signed close, not a missing approval. An approver enrolled at stage S may reject at stage S or below. A staff signature cannot reject at the manager stage. A manager can reject the staff stage. The rejection closes that `request_id` for this verifier. Later approvals do not reopen it. Dropping the envelope from a later view does not reopen it once this verifier has accepted the rejection. A resubmission needs a new `request_id` and a new `params_digest`. An approval id already consumed stays consumed.

If the org log contains a rejection record and the envelope is not in the view, `approval_not_rejected` is `unproved`. If the rejection was never in the log and this verifier never saw the envelope, the omission is not detected. That is the same shape as v3 E-45.

`rejected_at == now` closes the request. `rejected_at == now + 1` has not taken effect.

Same-stage conflict: if one approver at a stage rejects, other approvals at that stage do not override it.

Check: `approval_not_rejected`.

Vectors: HAP-048 (staff approval, then manager rejection, then another staff approval), HAP-049 (envelope missing while the log names it; `org_view` removed), HAP-050 (same `request_id` again, old approval reused), HAP-056 (A and C approve, B rejects).

## Rule 4. Stage order and the staff ceiling

Stage 1 carries `prev_approval_digest` null. Stage k carries the digest of a stage k-1 approval envelope for the same request. A missing link, an upward link, or a link to another request's envelope makes `approval_chain_ordered` false. The check applies to every presented usable approval, including a higher stage the ceiling did not require.

The staff ceiling is the first stage's `authority_limit_units`, which the policy must set equal to `staff_limit_units`. The verifier adds its own committed spend for that root inside `split_window_s`. When the running total plus this amount would exceed the stage's ceiling, the next stage's quorum is required. A total equal to the ceiling still fits. There is no further stage above the last ceiling: that request is rejected. Spend on another root, or on another verifier instance, is a separate counter. That is the same limit as v3 E-35.

Raising the ceiling is a new `hap-org-policy/1` signed by the org policy key. Editing the units in place breaks the signature and the policy is rejected.

Checks: `approval_chain_ordered`, `approval_quorum_met` (the higher stage is part of the quorum once the ceiling is crossed).

Vectors: HAP-051 (manager link missing, and a staff link that points upward), HAP-052 (three payments of 40000 against a ceiling of 100000).

## Rule 5. Acting delegation

`hap-acting-delegation/1` is signed by the enrolled principal. It names the delegate, the stage, the window, the per-action and total ceilings, and the tools. `redelegation_allowed` is fixed `false`. A delegation with that field set `true` is not a delegation. A delegate who signs a further delegation is ignored. The weakened `allow_acting_redelegation` flag honors one such hop, and still rejects a third hop.

At `now` the verifier checks the window, both ceilings, the tool and that the principal is still the enrolled seat. The approval's own window is not a substitute. The delegate counts as the principal, and only at that stage. The same person in person and by an acting signature counts once. A withdrawal or rejection by the principal beats the delegate.

Check: `acting_delegation_valid`.

Vectors: HAP-053 (window ends at `now`; amount one unit over the per-action ceiling), HAP-054 (delegate re-delegates), HAP-058 (positive staff-then-acting-manager chain).

## Rule 6. Separation of duties and the role view

The requester does not count toward the quorum. A presented requester signature makes `separation_of_duties` false. `requester_may_approve` on the org policy is fixed `false`. A policy that sets it `true` is rejected even when the org policy key signed it. The model cannot tell two enrolled names apart when they are the same human. That is an enrollment problem, not a signature problem.

`hap-role-view/1` is signed by the org role key and is read at `now`. `as_of < now` is `unproved`, even when the view still says `active`. `as_of` more than `max_clock_skew_s` ahead of `now` is `unproved`. `status` of `left`, `moved` or `suspended`, or an `effective_at` still in the future, is `false`. A missing view is `unproved`. An approval that was valid when it was signed is not valid at execution if the role view no longer shows that approver as active. The view can be stale relative to an outside HR system; the verifier only sees the signed view.

Checks: `separation_of_duties`, `approver_role_current`.

Vectors: HAP-055 (requester fills a seat), HAP-057 (`left`, then a view one second older than `now`).

## Envelopes

| Envelope | Signed by | Exact payload fields |
|---|---|---|
| `hap/1` | approver key, or the acting delegate's key | version, id, approver, approver_key_id, delegation_ref, tool, params_digest, not_before, expires_at, nonce, max_total_units, request_id, step, prev_approval_digest, acting_ref |
| `hap-org-policy/1` | org policy key | version, id, org, policy_key_id, steps, staff_limit_units, split_window_s, requester_may_approve, issued_at, base_policy_digest, nonce |
| `hap-rejection/1` | enrolled approver at that stage or above | version, id, request_id, params_digest, delegation_ref, rejector, rejector_key_id, step, rejected_at, reason, nonce |
| `hap-acting-delegation/1` | the principal's own key | version, id, principal, principal_key_id, acting, acting_key_id, step, not_before, expires_at, max_per_action_units, max_total_units, tools, redelegation_allowed, nonce |
| `hap-role-view/1` | org role key | version, id, org, as_of, roles, nonce |
| `hap-withdrawal/1` | enrolled approver, or a valid acting delegate | version, id, approver, approver_key_id, request_id, withdrawn_at, nonce |
| `hap-duress/1` | that approver's duress key | version, id, approver, duress_key_id, request_id, signal_at, nonce |
| `hap-duress-clear/1` | org recovery key | version, id, org, signer_key_id, duress_digest, issued_at, nonce |
| `hap-org-log-entry/1` | org witness key | version, seq, prev_hash, kind, subject_digest, signed_at, recorded_at, signer_key_id |

`prev_approval_digest` and `acting_ref` are null when they do not apply. Stripping a field from a present envelope makes it fail the exact field set (`approval_authentic` = `false` for an approval). Stripping a required view is `unproved`.

The v4 withdrawal names `request_id` rather than one `approval_id`, because the veto covers the bundle. It is not the v2 withdrawal field set. Profiles v2 through v3.2 are unchanged and still use the v2 field set.

## Mutation matrix

| Weakened flag | Caught by |
|---|---|
| quorum_counts_duplicate_signer | HAP-043 |
| accept_unregistered_approver | HAP-043 |
| quorum_ignores_binding | HAP-044 |
| quorum_ignores_window_intersection | HAP-044 |
| ignore_any_veto | HAP-045 (also HAP-047) |
| ignore_approver_duress_in_quorum | HAP-046 |
| tie_goes_to_execution | HAP-047 |
| rejection_not_terminal | HAP-048 (also HAP-050, HAP-056) |
| ignore_unresolved_rejection_records | HAP-049 |
| fields_opt_in | HAP-049 |
| allow_resubmit_same_request_id | HAP-050 |
| carry_prior_approvals_on_resubmit | HAP-050 |
| ignore_approval_order_chain | HAP-051 |
| trusts_caller_total | HAP-052 |
| no_staff_limit_cumulative | HAP-052 |
| ignore_acting_window | HAP-053 |
| ignore_acting_limit | HAP-053 |
| allow_acting_redelegation | HAP-054 |
| allow_self_approval | HAP-055 |
| peer_approval_overrides_rejection | HAP-056 |
| skip_role_recheck_at_execution | HAP-057 |
| ignore_role_view_age | HAP-057 |

`allow_resubmit_same_request_id` only forgets a request id this verifier has already closed. A rejection envelope that is still in the view still blocks. `carry_prior_approvals_on_resubmit` only treats a consumed approval id as unused. HAP-050 step 3 is accepted only when both are set. `rejection_not_terminal` is the stronger shortcut: a rejection envelope in the current view is ignored.

## Honest limits

- A quorum that all collude is a valid approval. The model checks signatures and the enrolled line.
- A compromised verifier host can skip every check. Same limit as v3 E-39.
- An executed step is not undone. Rejection, withdrawal, duress and a role change block steps that have not executed.
- If the signed role view lags the HR system, a departed approver still looks active. The verifier does not call an outside directory.
- A rejection that is in neither the org log nor a view this verifier has accepted is not detected.
- Split detection accumulates per root on one verifier. Another root, or another verifier instance, has its own counter.
- Within `max_clock_skew_s` (60 seconds in the fixture) the order of two events can be ambiguous. A tie at the exact second blocks.
- One human enrolled under two names can sign twice and can approve their own request under the other name. Uniqueness of a person is an enrollment rule.
- Approval fatigue, and theft of the org policy key, are outside the model. The policy key can issue a new line, including a higher ceiling. It cannot set `requester_may_approve` true; that field is fixed false and a policy that says true is rejected.
- Duress blocks only a request the signal names. A signal that is not carried in that request's view is not seen. A coercer who knows about the duress key can force the ordinary signature and skip the signal. Same limit as v3 E-02.

## Not in this version

The following were considered and are not rules, vectors or checks here.

- A shorter role-view TTL for higher-risk tools, and an emergency revocation that applies before the next role view. v4 only has the signed view and its `as_of`.
- A compensating action after a later stage rejects. The executed stage stays executed. A compensating action would be a new `request_id`. It is not modeled as its own envelope.
- Batch approval bound to a list or a Merkle root of request ids. Each v4 approval binds one `request_id` and one `params_digest`.
- A deadline that auto-closes a request when a higher approver does not answer. There is no fail-open path. There is also no separate timeout envelope; an approval simply expires, and a missing quorum stays a rejection.
- Break-glass, cross-org co-signature, and an evidence-bundle export. The vector file plus `SHA256SUMS.txt` is the offline check for this folder.
