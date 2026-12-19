# Exception catalog for human-approval vectors v4 (draft for discussion)

Written as an individual contributor. Test-only model; statuses describe the reference model in this folder, not any product.

Status meanings: **control** = the conforming verifier accepts it (the positive case); **blocked** = the conforming verifier rejects it; **detected** = it is recognised and the verifier fails closed; **not covered** = outside what v4 checks.

v4 adds E-49..E-67 after v3.2's E-48. It does not renumber or edit the v3.2 catalog. v3.2 limits that are not about several approvers (device theft, witness rewrite, recovery-key loss) stay in EXCEPTIONS_v3_2.md and still apply to profiles v3 through v3.2.

| # | Area | Scenario | Status | What v4 does (check, vector) | Honest residual risk |
|---|---|---|---|---|---|
| E-49 | quorum | 2-of-3 quorum, same request_id, params_digest and delegation_ref, now inside the intersection. | control | approval_quorum_met proved (HAP-042). HAP-058 is the same outcome for a staff-then-acting-manager chain. | An approver who signs without reading has approved it. Same limit as v3 E-05. |
| E-50 | quorum | One approver signs twice to fill the quorum, or an unregistered key is used to fill it. | blocked | Only distinct enrolled approvers count (approval_quorum_met; HAP-043). | One human with two enrolled names is an enrollment failure. The model cannot see it. |
| E-51 | quorum | One approval binds a different params_digest, or now is outside one counted window. | blocked | A mismatched approval is not counted and approval_bound_to_action is false. A window that ends at now is dropped; if fewer than M remain, both approval_quorum_met and approval_not_expired are false (HAP-044). | Clock skew between approvers is absorbed only inside max_clock_skew_s. The approval window itself is half-open and is not widened by that skew. |
| E-52 | veto | Quorum met, then one enrolled approver withdraws. | blocked | The withdrawal blocks the whole request, not only that signer's approval (approval_not_withdrawn; HAP-045). | A step that already executed stays executed. |
| E-53 | veto | One approver signals duress. | detected | The signal blocks the request. Only the org recovery key clears it (approval_not_under_duress; HAP-046). | A coercer who knows about the duress key skips the signal. Same limit as v3 E-02. |
| E-54 | tie | withdrawn_at == now, or a rejection at the same instant as execution. | blocked | The tie blocks (approval_not_withdrawn; HAP-047). A rejection with rejected_at == now also blocks (tamper T18). | Inside 60 seconds the order of two events can be ambiguous (v3 E-42). This model reports the tie as false, not as a separate unresolved state. Execution is refused either way. |
| E-55 | rejection | Staff approval, then a manager rejection. | blocked | The rejection closes the request_id. Later approvals do not revive it. The executed staff step, if any, stays executed (approval_not_rejected; HAP-048). | The step that executed before the rejection is not undone. |
| E-56 | rejection | The agent drops the rejection envelope and presents the staff approval. | detected | No org_view is unproved. A log record with no envelope is unproved (approval_not_rejected; HAP-049). | If the rejection is in neither the log nor a view this verifier has accepted, it is not detected (tamper T2). |
| E-57 | rejection | The closed request_id is submitted again, or the old staff approval is reused. | blocked | The request_id stays closed for this verifier, and a consumed approval id stays consumed (HAP-050). | None inside one verifier. Another verifier that never saw the rejection is a fresh counter (E-56). |
| E-58 | order | Manager approval with no predecessor, or a staff approval that points at the manager. | blocked | prev_approval_digest must name the stage below. Stage 1 is null (approval_chain_ordered; HAP-051). A link to another request's envelope is the same failure (tamper T16). | None inside the model. |
| E-59 | limit | One payment is split into several payments under the staff ceiling. | blocked | The verifier adds the amounts itself. The payment that crosses the ceiling needs the next stage (HAP-052). 100000 against a ceiling of 100000 still fits; 100001 does not (tamper T19). | Another root, or another verifier instance, has its own counter (tamper T11). Same shape as v3 E-35. |
| E-60 | acting | The acting window has ended, or the amount exceeds the acting ceiling. | blocked | Both are re-checked at now (acting_delegation_valid; HAP-053). expires_at == now is outside the half-open window. | A principal who sets a very long window gets a long window. The model does not cap how long they may choose. |
| E-61 | acting | The delegate signs a further delegation to a third party. | blocked | The further delegation is ignored (HAP-054). One weakened flag allows a single hop and still rejects a third hop (tamper T5). redelegation_allowed true is not a valid delegation (tamper T19). | None inside the model. |
| E-62 | sod | The requester signs their own request to fill the quorum. | blocked | That signature is not counted, and separation_of_duties is false (HAP-055). A policy that sets requester_may_approve true is rejected (tamper T20). | The requester enrolled under a second name is not detected (E-50). |
| E-63 | conflict | Same-stage approver A approves and B rejects; C then approves as well. | blocked | The rejection wins. Another approval at that stage does not override it (HAP-056). | None inside the model. A staff signature cannot forge a manager-stage rejection (tamper T17). |
| E-64 | role | After the approval, and before execution, the approver has left, moved, or been suspended. | blocked | The role view at now must show status active (approver_role_current; HAP-057). moved is the same failure as left (tamper T8). | If the HR system has not yet produced a new view, the old view still says active (E-65). |
| E-65 | role | The role view is missing or older than now. | detected | Missing or as_of < now is unproved (HAP-057, tamper T8). A view more than max_clock_skew_s ahead of now is unproved. | A late view stops a legitimate approval as well. That is the availability cost. |
| E-66 | collusion | All M approvers collude. | not covered | The model checks the signatures and the enrolled line. | A colluding quorum is a valid approval. |
| E-67 | delivery | The verifier host is compromised. | not covered | The model assumes the verifier runs as specified. Same limit as v3 E-39. | Every check can be skipped. |

Totals: 19 situations. control 1, blocked 13, detected 3, not covered 2.

## Honest limits

These sit next to the catalog. They are not extra exception numbers.

- Collusion of the whole quorum (E-66) and a compromised verifier host (E-67) are out of scope.
- Executed steps are not rolled back (E-52, E-55). A compensating payment would be a new request_id. v4 does not define that envelope.
- The role view is only as fresh as the signer of `hap-role-view/1`. A late HR feed leaves a departed approver looking active. There is no emergency-revocation envelope that applies before the next view.
- A rejection that never reaches the log or this verifier is invisible (E-56). Publishing the log through the witness is what makes the strip detectable.
- Split spend is per root on one verifier (E-59).
- Two events inside the 60 second skew can be ordered either way, except that an equal timestamp blocks (E-54).
- Two enrolled names for one human defeat the duplicate-signer rule and the self-approval rule (E-50, E-62).
- The org policy key can replace the line and raise a ceiling. Theft of that key is outside the model. The one loosening it cannot sign is `requester_may_approve: true`.
- Not modeled, and not given vectors here: a shorter role-view TTL by risk, batch approval of many request ids, a deadline that auto-closes a silent higher stage, break-glass, and cross-org co-signature. Profile v4 fails closed when the quorum or the view is missing. It does not fail open while a higher approver is offline.
