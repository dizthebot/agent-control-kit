# Exception catalog for human-approval vectors v5 (draft for discussion)

Status: draft for discussion, written as an individual contributor. Not an official artifact of any body. Test-only deterministic keys. Reference model only, not a product.

Status meanings: **control** = the conforming verifier accepts it; **blocked** = the conforming verifier rejects it; **detected** = it is recognised and the verifier fails closed (`unproved`, or a freeze); **limited** = handled only inside a stated gap; **not covered** = outside what v5 checks.

v5 adds E-93..E-128 after v4.1's E-92. It does not renumber or edit the earlier catalogs. Limits that are not about this fleet stay in those catalogs and still apply.

| # | Area | Scenario | Status | What v5 does (check, vector) | Honest residual risk |
|---|---|---|---|---|---|
| E-93 | envelope | Low-risk draft, depth 2, budget, quota, concurrency, and shell window all open. No revocation or freeze. | control | Every v5 check proved (HAP-079). | A founder who signed a wide envelope gets that width. |
| E-94 | budget | Parent budget already has 980000 allocated. 10000 more fits. 20000 more does not. | blocked | fleet_budget_conserved false on the overage (HAP-080). | None inside one verifier. |
| E-95 | budget | Each worker is inside its own budget. Executed plus reserved exceeds the root cap. The caller reports zero. | blocked | The verifier's sum is false (HAP-081). | Roots with no shared campaign cap are not added (E-119). |
| E-96 | budget | Two requests race for the last 10000. A usage view is older than now, or not atomic, or missing. | blocked / detected | The second request is false. A stale, non-atomic, or missing view is unproved (HAP-082). | A store that cannot serialize stays unproved. Good work stops until a fresh view exists. |
| E-97 | attenuation | The child adds a tool, extends the window, or raises the budget. | blocked | subdelegation_attenuated false (HAP-083). | None inside the model. |
| E-98 | depth | The hop passes max_depth, or the parent digest names a different envelope. | blocked | delegation_depth_within_max false, or delegation_chain_linked false (HAP-084). | A large max_depth allows a deep tree. The founder chose it. |
| E-99 | high-risk | The chain lists a transfer and the worker runs it with no founder signature. | blocked | human_only_not_subdelegated false (HAP-085). | A tool the policy marks low risk is followed as low risk. |
| E-100 | high-risk | The transfer has a new founder hap/1 on that request and those params. The delete names target, size, and irreversibility. | control | human_one_time_approval_present and permanent_delete_disclosed proved (HAP-086). | A signature the founder did not read still counts. |
| E-101 | high-risk | The tool is in neither list. Or the delete has a founder signature and no disclosure. | detected | The unknown tool is unproved. The missing disclosure is unproved (HAP-087). | More unknown tools means more founder checks. |
| E-102 | revocation | The founder revokes the campaign, or the manager key. The worker presents a cached token. | blocked | fleet_not_revoked false for every descendant (HAP-088). | An external call that already left is not undone (E-125). |
| E-103 | revocation | revoked_at equals now. Or the revocation view is removed. A log entry whose envelope is gone is the same shape (tamper T11). | blocked / detected | The tie is false. The missing view is unproved (HAP-089). | Two clocks inside the skew can still order the events either way (E-127). |
| E-104 | swarm | Concurrent requests sit at the cap, or the rate window is full. | blocked | fleet_concurrency_within_cap false, or fleet_rate_within_cap false (HAP-090). | Calls that skip the gateway are not counted (E-120). |
| E-105 | isolation | One worker carries a listed anomaly. A sibling then sends an in-policy request. | detected | sibling_not_frozen false for both (HAP-091). | An attack outside the trigger list does not freeze anyone (E-126). A wide list stops good workers too. |
| E-106 | isolation | An agent key signs the unlock. The freeze view is removed. The founder key unlocks. | blocked / detected | The agent unlock is false. The missing view is unproved. The founder unlock is the control (HAP-092). | The freeze stays until the founder acts, including a false positive. |
| E-107 | envelope | One unit over the cap, one call over the quota, or one new domain. | blocked | within_fleet_envelope false (HAP-093). | The founder is asked again. That is the fatigue the envelope was meant to limit. |
| E-108 | envelope | The escalation deadline equals now and the founder has not signed. | detected | escalation_resolved_by_root unproved (HAP-094). | The request dies while the founder is away. It is not approved by the clock. |
| E-109 | budget | The shell window's hard stop equals now. The shell cap is used up. The same unit id is signed again with a later stop. | blocked | execution_window_open false, or shell_budget_open false (HAP-095). A new unit id is the control. | A manager-signed unit is not a unit (tamper T5). |
| E-110 | relay | An agent, or the founder key on a relay envelope, says the principal asked for an out-of-envelope action. | blocked | relay_not_authority false (HAP-096, tamper T1). A founder hap/1 on those params is the control. | A real signature on the real params still counts, read or not. |
| E-111 | acting | Acting is inside its window. It has expired. The founder returned at now, before the window ended. The return is treated as a new domain. Acting lists a transfer. A later hap/1 is a new directive. | blocked / detected | Expiry, return, widening, and the transfer are false. The open window and the later signature are the controls (HAP-097, tamper T2, T3). | The return ends acting. It does not end a founder hap/1 bound to the request. |
| E-112 | writer | The registered writer writes. Another worker writes the same target. The lock is removed. | blocked | single_writer_held false for the other writer. A missing lock is unproved (HAP-098, tamper T4). | The same OS user can rewrite a local lock file (E-123). |
| E-113 | completion | HTTP 200 is claimed as user receipt. All six stages are evidenced. Delivered is claimed with only posted true. The claim object is removed. | blocked | completion_stages_separated false, or unproved when the object is gone (HAP-099, tamper T7). | The stage booleans are the evidence the verifier was given. |
| E-114 | consent | Remote host access has both owners, only the founder, or no consent list. | blocked / detected | Both signatures are the control. One owner is false. A missing list is unproved (HAP-100, tamper T14). | The action is also human-only. The co-owner's own process is outside this verifier. |
| E-115 | evidence | The bundle matches. The ledger is raised over the cap and the manifest is rebuilt. The bundle hash is replaced. | blocked / detected | fleet_evidence_intact proved, then false (HAP-101, tamper T17). A missing record is unproved. | A bundle minted on a compromised host can match itself (E-121). |
| E-116 | envelope | A supply gap, an install, or a login is presented as the execution grant. | blocked | supply_gap_not_grant false (HAP-102, tamper T15). A null claim is the control. | The claim has to be in the request. A silent substitution is not this check. |
| E-117 | budget | Two roots would each fit. The campaign sum does not. | blocked | fleet_budget_conserved false (HAP-103). | Without a campaign cap the roots are separate (E-119). |
| E-118 | channel | The paste report says the parser failed, the stop was not confirmed, or the paste is a duplicate. | blocked | manual_channel_confirmed false (HAP-104, tamper T19). A confirmed report is the control. | The report is not the clipboard (E-124). |
| E-119 | roots | The manager takes several root approvals and the founder sets no campaign cap. | limited | Each root is counted alone. | The split is real. The model will not invent a cap. |
| E-120 | delivery | A worker calls an external API, or another worker, without the verifier. | not covered | Only requests that reach the verifier are checked. | Put external credentials on the gateway. A worker that holds them can spend anyway. |
| E-121 | host | The verifier host is compromised, at decision time or while the bundle is minted. | not covered | The model assumes the verifier runs as specified. Same limit as v4 E-67 and v4.1 E-92. | Every check can be skipped. A consistent bundle from that period is not evidence the host was honest. |
| E-122 | human | The founder signs a fleet policy, or a one-time approval, without reading it. | not covered | The model checks the signature and the bound fields. | A wide signed range is a valid grant. |
| E-123 | writer | Another process with the same OS user id rewrites the local lock file or deletes the lock state. | not covered | The model trusts the signed lock it was given. | A same-UID writer is outside a user-space check. |
| E-124 | channel | The manual paste is the only path, and the person types a partial result or never confirms the stop. | limited | The verifier judges the report fields it received. | It cannot see the clipboard, the shell session, or a stop that was not written down. |
| E-125 | revocation | The kill switch runs after an external payment, post, or API call has already been accepted. | not covered | Later steps are blocked. The earlier effect is recorded. | The record is not a refund and not an unsend. |
| E-126 | isolation | The worker is compromised by a trick that is not in anomaly_triggers. | limited | No freeze is raised. | The list is the founder's. Widen it and good workers stop too. |
| E-127 | time | Two events fall inside the 60 second skew and two clocks order them differently. | limited | A tie at the same timestamp blocks. | The model does not recover an order the clocks did not fix. |
| E-128 | evidence | A step never entered the ledger, or the host was compromised for the period the bundle covers. | limited | The bundle recomputes what it contains. | Missing rows are not discovered by a checksum over the rows that exist. |

Totals: 36 situations (E-93..E-128). control 2, blocked 15, detected 3, blocked / detected 6, limited 5, not covered 5.

## Honest limits

These sit next to the catalog. They are not extra exception numbers.

- A signature is not a reading (E-100, E-122). Binding a request stops a swapped payload. It does not make the founder read.
- The gateway is the boundary (E-120). This suite does not place credentials, and it does not see a call that never arrived.
- A compromised host remains a compromised host (E-121, E-128). Checksums do not repair records signed during that period.
- Revocation is forward only (E-102, E-125). The external side effect of an accepted step is not rolled back.
- Separate roots stay separate until the founder signs a campaign cap (E-95, E-117, E-119).
- Freeze and fail-closed views cost availability (E-96, E-105, E-106, E-126). A late view stops a good request. A wide anomaly list stops a good worker.
- One principal has no second human in the loop unless the policy names one (E-114). Theft of the founder key is theft of the fleet. Earlier profiles still hold the device-binding and recovery limits.
- The writer lock and the paste report are records, not the operating system and not the person's keyboard (E-112, E-118, E-123, E-124).
- The risk labels are the policy (E-99, E-101). Unknown fails closed. Mislabelled does not.
