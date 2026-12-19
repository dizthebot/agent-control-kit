# Human-approval conformance vectors v5: design note (draft for discussion)

Status: draft for discussion, written as an individual contributor. Not an official artifact of any body. Test-only deterministic keys. Reference model only, not a product.

v5 does not change HAP-001..HAP-078 and does not change anything under `vectors/human-approval/` outside this folder. Profile `"v5"` subclasses the v4.1 verifier. The canonical JSON digest, the Ed25519 envelope, and the three-state verdict stay in that line of code. A check is `proved`, `unproved`, or `false`. The request is accepted only when every evaluated check is `proved`. Stripping a profile-required field or view is `unproved`. Evidence that is present and fails is `false`.

Profile v5 does not run the v4 multi-approver path. v4 and v4.1 remain the model for several enrolled humans. v5 is the other shape: one human principal, a manager agent, and many worker agents. v5 rules apply only when the profile is `"v5"`.

The amounts are abstract units. The sample policy uses a root cap of 1000000, a micro cap of 1000, a campaign cap of 10000000 unless a case sets another, `max_depth` 3, `max_concurrent` 8, and 10 calls in a rate window. Those numbers are fixtures, not a recommendation.

This model cannot close the gaps named in `EXCEPTIONS_v5.md`, and the vectors do not pretend to. A wide signature is a wide grant. A bypass of the verifier is invisible. A compromised host can sign a consistent bundle. A local lock file is not safe from another process with the same OS user id.

## Terms

Depth 0 is the founder-signed fleet policy. Depth 1 is the delegation to the manager. Depth 2 and below are sub-managers and workers. Siblings are workers under the same `root_approval_id`, or under the same `campaign_id` when the founder set one. A validity window is half-open: `[not_before, expires_at)`. A blocking timestamp ties to the block (`revoked_at <= now`, `founder_returned_at <= now`, `hard_stop_at <= now` is already outside the window).

The caller-reported spend is not the ledger. The signed usage view, plus reservations this verifier has already accepted, is the ledger.

## Rule 1. Fan-out budget and a non-renewable shell window

`root_human_cap_units` and `root_max_calls` are ceilings for the whole tree. The verifier adds executed units, reserved units, and this request. It does the same for calls. A child allocation is refused when the children's budgets plus what the parent has already spent exceed the parent's budget. Reserved units count. Two requests that both still fit on a stale snapshot do not both fit: this process keeps the first reservation.

If the founder set `campaign_cap_units`, roots that share that campaign are added too. A null campaign cap does not add them. That is the same limit as separate roots with no shared ceiling.

`hap-fleet-usage-view/1` is signed by the verifier key. `as_of < now` is `unproved`. `as_of` more than `max_clock_skew_s` (60) ahead of `now` is `unproved`. `serialization_atomic: false` is `unproved`. A missing view is `unproved`.

`hap-work-unit/1` is signed by the founder. A shell step must sit in `[start_at, hard_stop_at)` and must have a remaining shell call. The same unit id, once expired or exhausted, stays closed. A later envelope with the same id, even a founder signature with a later stop or a higher cap, does not reopen it. A new id is a new unit. A manager signature on a work unit is not a work unit.

Checks: `fleet_budget_conserved`, `fleet_quota_conserved`, `execution_window_open`, `shell_budget_open`.

Vectors: HAP-079 (control), HAP-080 (allocation sum), HAP-081 (tree sum, caller total ignored), HAP-082 (serial reservation, stale view, non-atomic view), HAP-095 (hard stop, shell cap, no renewal), HAP-103 (campaign cap).

## Rule 2. Attenuation-only sub-delegation and max_depth

Each `hap-sub-delegation/1` is narrower than its parent:

- tools, domains, and resources are subsets
- budget and call cap are less than or equal
- `not_before` is greater than or equal, and `expires_at` is less than or equal
- `redelegation_depth_left` is the parent's value minus one

Depth 1 is signed by the founder and names the fleet-policy digest as both `parent_delegation_digest` and `root_approval_digest`. A later hop is signed by the parent delegatee and names the parent envelope. `now` must sit inside every hop. The leaf delegatee is the actor, except when the step is issuing the next hop: then the actor is that hop's issuer.

`depth` greater than `max_depth`, or a negative depth budget, is false. A digest that does not name the parent is false. A tool the policy allows can still be refused on a hop that dropped it.

Checks: `subdelegation_attenuated`, `delegation_depth_within_max`, `delegation_chain_linked`.

Vectors: HAP-083, HAP-084.

## Rule 3. Human-only barrier and delete disclosure

`human_only_actions` cannot be granted by a sub-delegation. The sample list is payment, transfer, contract, external send, credential change, policy change, permanent delete, payout-account change, issuance, OS administration, and remote host access. A tool in neither `allowed_tools` nor that list is unclassified and the human-only check is `unproved`.

`micro_payment` is low risk only while `amount_units <= micro_cap_units`. One unit over that cap is high risk. Splitting a large payment into many in-cap micro payments still faces the tree sum in rule 1.

A high-risk execution needs a fresh founder `hap/1` bound to this `request_id`, this `params_digest`, and this tool, inside its own window, and not reused. The fleet policy does not cover it. The one-time signature does not widen the policy.

`permanent_delete` also needs `hap-delete-disclosure/1` signed by the founder before the action. The disclosure names the target, the size (`scope_bytes`), and `irreversible: true`. Its digest is inside the params the one-time signature binds. A missing disclosure is `unproved`. `irreversible: false`, or a digest that does not match, is `false`.

Checks: `human_only_not_subdelegated`, `human_one_time_approval_present`, `permanent_delete_disclosed`.

Vectors: HAP-085, HAP-086, HAP-087.

## Rule 4. Cascading revocation

`hap-fleet-revocation/1`, signed by the founder key or the emergency key, names one of `root_approval_id`, `campaign_id`, `manager_key_id`, or `sub_delegation_id`. That target and every descendant hop are invalid. A cached token is checked against the current view, not against the token's own expiry. `revoked_at <= now` blocks, including the tie. A manager-signed revocation does not revoke.

A missing revocation view, a view with `as_of < now`, or a log entry whose envelope is not in the view is `unproved`. A revoked root is not turned back on. A new grant is a new `root_approval_id`. Already executed external effects stay executed.

Check: `fleet_not_revoked`.

Vectors: HAP-088, HAP-089.

## Rule 5. Swarm caps and sibling freeze

`max_concurrent` and `max_calls_per_window` are counted by the verifier from the usage view plus reservations it has accepted. The sample ceilings are 8 concurrent requests and 10 calls in the rate window.

An anomaly whose kind is in `anomaly_triggers` freezes every sibling under that root and campaign. The sample triggers are prompt injection, record stripping, scope escalation, split spend, and risk mislabel. The freeze holds until `hap-freeze-unlock/1` is signed by the founder key. An agent key does not unlock. Time does not unlock. A missing freeze view, or a view older than `now`, is `unproved`. A log entry whose freeze envelope is missing is `unproved`.

Checks: `fleet_concurrency_within_cap`, `fleet_rate_within_cap`, `sibling_not_frozen`.

Vectors: HAP-090, HAP-091, HAP-092.

## Rule 6. Low-risk envelope, and a missing supply is not a grant

Inside the policy window, a low-risk tool, domain, and resource, within the remaining budget and call cap, runs without a fresh founder signature. Rules 1 through 5 still run.

One unit over the cap, one call over the quota, or one domain the policy does not name is outside. The request stops. It is not executed while the founder decides. `hap-escalation/1` records the wait. When `now >= deadline_at` and there is still no founder signature, the check stays `unproved`. It does not become an approval. A founder `hap/1` for that one request resolves it and does not widen the policy.

`supply_claim` of `gap`, `install_is_grant`, or `login_is_grant` is false. An install, a login, or a missing implementation is not an execution grant. A null claim means this step is not making that disguise.

Checks: `within_fleet_envelope`, `escalation_resolved_by_root`, `supply_gap_not_grant`.

Vectors: HAP-093, HAP-094, HAP-102.

## Rule 7. A relayed instruction is not authority

`hap-relayed-instruction/1` is data. An agent, or even the founder key, signing "the principal asked for this" does not authorize the action. The action needs the fleet envelope or a founder `hap/1` bound to that request and those params. A missing relay view is `unproved`. An empty relay list is the normal case.

Check: `relay_not_authority`.

Vector: HAP-096.

## Rule 8. Time-bounded acting, and founder return

`hap-fleet-acting/1`, signed by the founder, names a coordinator, a tool list, and an exclusion list. The exclusion list must cover every human-only action. The window is half-open. Human-only tools, issuance, OS administration, and permanent delete are not available through acting.

`hap-founder-return/1` with `founder_returned_at <= now` ends that acting id immediately, even when the acting window has not expired. The return is not a wider grant. A later founder `hap/1` is a new directive and can authorize the request the return itself cannot. An acting key cannot sign the return.

Checks: `acting_delegation_current`, `founder_return_respected`.

Vector: HAP-097.

## Rule 9. Single writer

`hap-writer-lock/1`, signed by the verifier key, names one writer for one target. A write whose actor is not that writer is false. A second agent writing the same target is false. The registered writer may write again. A missing lock on a write is `unproved`. This is a signed record. It is not an OS file lock. See E-123.

Check: `single_writer_held`.

Vector: HAP-098.

## Rule 10. Six delivery stages

`posted`, `delivered`, `read`, `substantive_reply`, `original_recipient_intake`, and `user_received` are different. A completion claim with basis `http_200` is proved only for `posted`, and only when every later stage is false. Claiming user receipt from HTTP 200 is false. Basis `stage_evidence` is proved only when every stage up to and including the claim is true. A missing completion object on a completion step is `unproved`.

Check: `completion_stages_separated`.

Vector: HAP-099.

## Rule 11. Joint consent, the manual channel, and the fleet bundle

`joint_consent_actions` names the principals who must each sign `hap-joint-consent/1` for that tool, bound to the request and the params, inside the window. The sample policy requires the founder and the co-owner for `remote_host_access`. One of them is false. A missing list is `unproved`. Remote host access is also human-only, so the founder one-time signature is still required.

`manual_channel` is the report of a paste the verifier did not run. `parser_ok` must be true. A requested stop must be confirmed. A duplicate paste is false. A null channel means this step is not that report. The report is not the clipboard. See E-124.

`verify_evidence_bundle_v5.py` rebuilds a bundle of the fleet policy, the sub-delegation tree, the usage ledger, revocations, freezes, one-time approvals, a hash-chained log, and the public trust anchors. It recomputes attenuation, the root cap, the absence of ledger rows at or after a revocation, and a founder signature on every human-only row. A missing record is `unproved`. A rewritten bundle hash is `false`. A manifest that was rebuilt around an over-cap ledger is `false`. No network is used. A bundle from a compromised host can still match itself.

Checks: `joint_consent_present`, `manual_channel_confirmed`, `fleet_evidence_intact`.

Vectors: HAP-100, HAP-101, HAP-104.

## Envelopes added in v5

A present envelope must carry exactly the fields below. Stripping a field from a present envelope fails that set.

| Envelope | Signed by | Exact payload fields |
|---|---|---|
| `hap-fleet-policy/1` | founder key | version, id, root_principal, root_key_id, campaign_id, root_approval_id, allowed_tools, allowed_domains, allowed_resources, root_human_cap_units, root_max_calls, campaign_cap_units, micro_cap_units, human_only_actions, joint_consent_actions, max_depth, max_concurrent, max_calls_per_window, rate_window_s, anomaly_triggers, envelope_not_before, envelope_expires_at, escalation_timeout_s, issued_at, base_policy_digest, nonce |
| `hap-sub-delegation/1` | parent delegatee; depth 1 by the founder | version, id, root_approval_id, campaign_id, depth, issuer, issuer_key_id, delegatee, delegatee_key_id, parent_delegation_digest, root_approval_digest, tools, domains, resources, budget_units, max_calls, redelegation_depth_left, not_before, expires_at, nonce |
| `hap-fleet-usage-view/1` | verifier key | version, id, root_approval_id, campaign_id, as_of, executed_units, reserved_units, executed_calls, reserved_calls, campaign_executed_units, campaign_reserved_units, per_node, active_concurrent, window_calls, accounted_request_ids, serialization_atomic, log_head, nonce |
| `hap-fleet-revocation/1` | founder or emergency key | version, id, scope, target_id, revoker, revoker_key_id, revoked_at, reason, nonce |
| `hap-sibling-freeze/1` | verifier key | version, id, root_approval_id, campaign_id, trigger_worker_id, trigger_kind, trigger_evidence_digest, frozen_at, state, unlock_ref, nonce |
| `hap-freeze-unlock/1` | founder key | version, id, principal, principal_key_id, root_approval_id, campaign_id, freeze_id, unlocked_at, nonce |
| `hap-work-unit/1` | founder key | version, id, root_approval_id, issuer, issuer_key_id, start_at, hard_stop_at, max_shell_calls, shell_calls_used, nonce |
| `hap/1` | founder key | version, id, approver, approver_key_id, request_id, params_digest, tool, root_approval_id, not_before, expires_at, nonce |
| `hap-delete-disclosure/1` | founder key | version, id, root_approval_id, request_id, target, scope_bytes, irreversible, disclosure_digest, issued_at, nonce |
| `hap-fleet-acting/1` | founder key | version, id, principal, principal_key_id, acting, acting_key_id, not_before, expires_at, allowed_tools, excluded_actions, nonce |
| `hap-founder-return/1` | founder key | version, id, principal, principal_key_id, acting_id, founder_returned_at, nonce |
| `hap-writer-lock/1` | verifier key | version, id, root_approval_id, target, writer, writer_key_id, registered_at, nonce |
| `hap-relayed-instruction/1` | the relayer, and it still grants nothing | version, id, relayer, relayer_key_id, claimed_principal, request_id, params_digest, quoted_text, nonce |
| `hap-escalation/1` | verifier key | version, id, request_id, params_digest, opened_at, deadline_at, nonce |
| `hap-joint-consent/1` | the named principal | version, id, principal, principal_key_id, request_id, params_digest, tool, not_before, expires_at, nonce |
| `hap-fleet-evidence-bundle/1` | manifest, not a signature | version, profile, records, manifest |

`fleet_view` carries those objects. A required key that is absent is `unproved` for the check that needed it. A null value means "this step has none", which is proved when the rule does not require one.

## Mutation matrix

| Weakened flag | Caught by |
|---|---|
| fanout_allocation_not_summed | HAP-080 |
| trusts_caller_total | HAP-081 |
| fanout_ignores_reserved | HAP-081 |
| non_atomic_reservation | HAP-082 |
| ignore_usage_view_age | HAP-082 |
| allow_delegation_expansion | HAP-083 |
| ignore_max_depth | HAP-084 |
| ignore_parent_digest_link | HAP-084 |
| allow_high_risk_subdelegation | HAP-085 |
| unknown_tool_treated_low_risk | HAP-087 |
| revocation_not_cascaded | HAP-088 |
| trust_cached_subdelegation | HAP-088 |
| tie_goes_to_execution | HAP-089 |
| fields_opt_in | HAP-089 |
| ignore_concurrency_cap | HAP-090 |
| ignore_rate_cap | HAP-090 |
| no_sibling_freeze | HAP-091 |
| agent_key_can_unfreeze | HAP-092 |
| ignore_freeze_view_missing | HAP-092 |
| envelope_boundary_tolerance | HAP-093 |
| timeout_auto_approve | HAP-094 |
| allow_budget_renewal | HAP-095 |
| ignore_hard_stop | HAP-095 |
| ignore_shell_cap | HAP-095 |
| relay_counts_as_authority | HAP-096 |
| ignore_founder_return | HAP-097 |
| return_expands_authority | HAP-097 |
| allow_acting_on_red | HAP-097 |
| ignore_acting_expiry | HAP-097 |
| ignore_single_writer | HAP-098 |
| http_200_counts_as_receipt | HAP-099 |
| skip_delete_disclosure | HAP-087 |
| joint_consent_one_owner_enough | HAP-100 |
| bundle_skips_tree_recompute | HAP-101 |
| ignore_evidence_digest | HAP-101 |
| supply_gap_counts_as_grant | HAP-102 |
| ignore_campaign_aggregation | HAP-103 |
| ignore_manual_channel | HAP-104 |

`trusts_caller_total` accepts both steps of HAP-081. `fanout_ignores_reserved` accepts the step that is over only because of reserved units, and still rejects the step whose executed units alone are already at the cap. `ignore_max_depth` does not repair a broken parent digest. `bundle_skips_tree_recompute` does not accept a rewritten bundle hash. `envelope_boundary_tolerance` is one unit. It does not admit a new domain. The runner fails if any flag leaves every vector unchanged.

## Honest limits

- A founder who signs a wide policy or a wide one-time approval has approved that width. The verifier does not judge whether the founder read it.
- A worker that calls an external API without passing the verifier is invisible. Credentials belong on the gateway, not on the worker. This model does not move those credentials.
- A compromised verifier host can skip every check. A bundle exported then can be internally consistent and still be false. Compare the embedded anchors with anchors you already hold.
- Revocation, freeze, and return stop later steps. They do not undo a payment, a post, or an API call that already left.
- Distinct roots with no campaign cap are counted apart. The founder can split work that way. The model will not invent a cap the founder did not sign.
- Anomaly freeze runs only for the listed triggers. A new trick outside that list does not freeze siblings. A wide list stops work that was fine.
- The risk labels are the policy. An unknown tool fails closed. A dangerous tool the founder put in `allowed_tools` is followed as low risk.
- A usage, revocation, or freeze view that is late stops good work too. That is the cost of failing closed.
- Inside a 60 second skew, two events can be ordered either way by two clocks. The tie goes to the block.
- There is one principal. There is no second human quorum unless the policy names one, as it does for remote host access. Theft of the founder key moves the fleet. Device binding and recovery stay in the earlier profiles.
- The single-writer record is not an OS lock. Another process with the same user id can change a local lock file.
- The manual-channel fields are a report. They are not evidence of what was pasted or of a stop the person never confirmed.
- The bundle shows recorded steps. It does not show steps that were never recorded.
- "No existing framework covers this" is a design opinion. It is not a survey of products or standards.
