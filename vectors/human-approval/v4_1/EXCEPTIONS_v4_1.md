# Exception catalog for human-approval vectors v4.1 (draft for discussion)

Status: draft for discussion, written as an individual contributor. Not an official artifact of any body. Test-only deterministic keys. Reference model only, not a product.

Status meanings: **control** = the conforming verifier accepts it (the positive case); **blocked** = the conforming verifier rejects it; **detected** = it is recognised and the verifier fails closed; **not covered** = outside what v4.1 checks.

v4.1 adds E-68..E-92 after v4's E-67. It does not renumber or edit the v4 catalog. v4 limits that are not about these ten rules stay in `EXCEPTIONS_v4.md` and still apply.

| # | Area | Scenario | Status | What v4.1 does (check, vector) | Honest residual risk |
|---|---|---|---|---|---|
| E-68 | ttl | High-risk payment, role view 100 s old, TTL 300 s, staff and manager both sign. | control | role_view_fresh_for_risk proved (HAP-059). | An approver who signs without reading has approved it. Same limit as v4 E-49. |
| E-69 | ttl | The same view is 301 s old. High tier is unproved. Low tier, inside the 86400 s TTL, is proved. | detected | HAP-060. The low step is the control for the longer TTL. | The low TTL is still a window. Until HR records a new view, the old one stands. A late view also stops a legitimate approval. |
| E-70 | revoke | Security key revokes an approver. The role view is fresh and still says active. | blocked | emergency_revocation_clear false and approver_role_current false (HAP-061). A record signed by the approver, claiming the security key, does not revoke (tamper T2). | If nobody has issued the revocation, there is nothing to apply. That is the HR lag. |
| E-71 | revoke | The witness log names the revocation and the envelope is removed. | detected | emergency_revocation_clear unproved (HAP-061). Removing the key entirely is also unproved (tamper T3). | A revocation that is in neither the log nor the view is not detected. Same shape as v4 E-56. |
| E-72 | compensation | Stage 1 executed, follow-up rejected, compensation uses a new request_id and a chain that links all three. | control | compensation_audit_chain proved (HAP-062). | The chain does not make the external payment rail succeed. |
| E-73 | compensation | Compensation reuses the original request_id, or the chain names a terminal digest that is not in the view. | blocked | compensation_audit_chain false (HAP-063). A missing chain is unproved (tamper T18). | None inside one verifier. Another verifier that never saw the execution cannot confirm the link. |
| E-74 | partial | The follow-up is rejected after stage 1 executed. | blocked | The follow-up is rejected. The executed record stays (HAP-062). A weakened verifier that erases it fails the compensation link. | The external side effect of stage 1 is not undone. |
| E-75 | batch | The executed item is in the signed list, with the same params digest and Merkle root. | control | batch_item_bound proved (HAP-064). | The approver may have signed the list without reading it. |
| E-76 | batch | The item is unlisted, the params digest changed, or the Merkle root is wrong. | blocked | batch_item_bound false (HAP-065, tamper T4, T5). | None inside the model. An unread but correctly listed item is E-75. |
| E-77 | tier | A high floor is classified medium without the relaxation flag, or the relaxation is signed by the role key. | blocked | risk_tier_authorized false (HAP-066). The in-band low payment and the policy-key relaxation on the same vector are the controls. | Theft of the org policy key can sign the relaxation. The role key cannot. |
| E-78 | timeout | The deadline equals now and the higher stage has not signed. | blocked | approval_deadline_open false (HAP-067). A future deadline on an otherwise valid approval accepts (tamper T7). | The request has to be resubmitted, or sent down a preconfigured acting path. There is no fail-open. |
| E-79 | timeout | The deadline has passed and a listed acting approval is within the fallback cap. | control | approval_deadline_open proved (HAP-068). | A principal who sets a long acting window gets a long window. Same limit as v4 E-60. |
| E-80 | timeout | The fallback amount exceeds the timeout cap, the acting window has ended, or the delegate redelegates. | blocked | The over-cap step is false (HAP-068). Expired window and redelegation stay false (tamper T8). | None inside the model. |
| E-81 | break-glass | Registered on-call key, amount 4000 under a 5000 ceiling, 600 s window under a 900 s maximum, reason logged. | control | break_glass_authorized proved (HAP-069). | Reviewing the use the next working day is an operational step. This check does not do that review. |
| E-82 | break-glass | Over the ceiling, window longer than the registry maximum, unregistered key, or empty reason. | blocked | break_glass_authorized false (HAP-070). A missing witness log entry is unproved (tamper T9). | None inside the model once a log entry exists. A use that was never logged is the unproved case, not a silent accept. |
| E-83 | freeze | Two rejection-strips, or two staff-ceiling splits, on one session_id. | detected | session_not_frozen false until a recovery or enrolled-approver unlock (HAP-071, HAP-072). A requester-signed unlock does not lift it. | A new session_id is a fresh counter (tamper T10). Same shape as a fresh verifier. |
| E-84 | duress | One approver signals. A sibling bundle that contains that approver is blocked. The caller sees request_refused. silent_alert names the approver. | detected | duress_cascade_clear false (HAP-073, tamper T11). A bundle that does not contain the approver proceeds. Only the recovery key clears it. | A coercer who knows about the duress key skips the signal. Same limit as v3 E-02. |
| E-85 | external | The partner signs and the internal manager co-signs. | control | external_cosigned proved (HAP-074). | The partner's own staffing changes are whatever the partner's anchor last signed. |
| E-86 | external | External signature alone, staff plus external without the manager, or the external key presented as an internal hap/1. | blocked | external_cosigned false (HAP-075, tamper T13, T14). | None inside the model. Collusion of the internal responsible approver with the partner is a valid approval. |
| E-87 | recurrence | The next iteration sees a new org policy, or the approver's role view says left. | blocked | recurrence_still_authorized false (HAP-076, HAP-077, tamper T19). A policy-key reauthorization resumes the job. The executed iteration stays. | Another verifier that did not see iteration 1 has an empty job history. |
| E-88 | evidence | The bundle's records, digests, signatures, and checkpoint match. | control | evidence_bundle_intact proved (HAP-078). The script self-test accepts the same bundle with no network. | The check is internal consistency against the embedded anchors, plus expected_trust when the caller passes one. |
| E-89 | evidence | A required record is removed, or bundle_sha256 is rewritten. | detected | Stripping is unproved. A rewritten hash is false (HAP-078, tamper T15). Swapping the embedded trust without updating the manifest is false. | A bundle rebuilt under a replaced trust anchor matches itself. Compare the anchors with ones you already hold. |
| E-90 | host | The bundle was minted while the verifier host was compromised. | not covered | The manifest can match. | An internally consistent bundle from that period is not evidence the host was honest. |
| E-91 | fatigue | The approver signs a batch without reading the list. | not covered | The model checks the signature and the list. | A correctly bound unread batch is a valid approval. Same limit as v4 E-49. |
| E-92 | delivery | The verifier host is compromised at decision time. | not covered | The model assumes the verifier runs as specified. Same limit as v4 E-67. | Every check can be skipped. |

Totals: 25 situations (E-68..E-92). control 7, blocked 10, detected 5, not covered 3.

## Honest limits

These sit next to the catalog. They are not extra exception numbers.

- HR entry lag (E-69, E-70). The verifier does not call a directory. It sees the last signed role view and the last emergency revocation a key it trusts has signed.
- Rubber-stamp approval fatigue (E-75, E-91). Binding a batch to a list stops an unlisted item. It does not make the approver read.
- A compromised verifier host during the bundle's period (E-90, E-92). Checksums do not recover a host that was already signing false records.
- External compensation execution failure (E-72, E-74). The audit chain is the decision. The payment rail can still fail, and an executed stage is not rolled back.
- A colluding quorum remains a valid approval (v4 E-66). Theft of the org policy key can lower a tier, raise a ceiling, or register an on-call key.
- Session freeze and split detection are local to one verifier, one root, and one session_id (E-83).
- A coercer who knows the duress key can avoid the cascade (E-84).
- Two enrolled names for one human still defeat the duplicate-signer and self-approval rules (v4 E-50, E-62).
