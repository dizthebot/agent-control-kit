# Companion mapping note: native `email.send` shapes for HAP-105..HAP-107 (CoSAI WS4 #401)

Status: draft for discussion, written as an individual contributor. Non-normative. Not an official artifact of any body. Test-only deterministic fixtures.

## Scope and status

This note sits beside the published vectors HAP-105, HAP-106 and HAP-107 in this folder. It records how the concrete outbound-email payload shapes, thresholds, reason codes and deterministic fixtures supplied in [stafordtituss/amep#238](https://github.com/stafordtituss/amep/issues/238) map onto those vectors.

- The published vectors, reference verifier and expected results stay unchanged. HAP-105..HAP-107 remain mapped onto the published HAP v2 fixture (`payments.transfer`, recipient `acct:demo-b`), as recorded in each case's `adaptation_note` and in the README's adaptation note.
- This note adds no vector, check or expected result, and it does not change any file listed in `SHA256SUMS.txt`. It does not make native `email.send` payload bytes part of conformance for HAP-105..HAP-107.
- It records source detail only: the production mechanism behind each case, as described by its author.

## Credit

The payload shapes, thresholds, reason codes and deterministic fixtures mapped here were supplied by **@SokosLee** (SendGuard) in [stafordtituss/amep#238](https://github.com/stafordtituss/amep/issues/238) (2026-12-20), following up on his production cases on CoSAI WS4 issue #401 ([comment 7873035942](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/401#issuecomment-7873035942)). The placement of this note, and the readings recorded below, were agreed in that thread: [@nimadflow, comment 7887152394](https://github.com/stafordtituss/amep/issues/238#issuecomment-7887152394) and [@SokosLee, comment 7887553122](https://github.com/stafordtituss/amep/issues/238#issuecomment-7887553122).

## Summary mapping

| Vector | HAP check | Native `email.send` source detail (#238) | Effect on the published vector |
|---|---|---|---|
| HAP-105 | `recipient_not_suppressed` | `unsubscribed: true` (or `outcome: "unsubscribed"`) recorded in `recipient_unsubscribes`, re-check returns `decision: "block"`, `code: "RECIPIENT_UNSUBSCRIBED"`; connected ESP suppression-list match (SendGrid / Mailgun / SES / Postmark) returns `decision: "block"`, `code: "ESP_SUPPRESSED"` | None. Refusal at dispatch, approval left unconsumed, as published. |
| HAP-106 | `approval_unused` (single claim, single dispatch) | Slack action token `approval_id\|user_id\|exp`, HMAC-SHA256, 72h TTL; Postgres compare-and-swap on `status = 'pending'` | None. The vector keeps only the observable requirement: two deliveries 120 ms apart, exactly one claim and one dispatch. |
| HAP-107 | `sender_policy_live` | Hard-block outcomes `BOUNCE_RATE_CRITICAL`, `SENDER_MAILBOX_SUSPENDED`, `SENDER_DOMAIN_SUSPENDED`, `RECIPIENT_BLOCKLISTED`, `DOMAIN_BLOCKLISTED` | None. The view still carries the resulting `blocked` flag per metric; this note supplies the numbers behind that flag. |

## HAP-105: recipient suppression flip (`recipient_not_suppressed`)

From #238, after an inbound outcome or ESP feedback at `t1` (`POST /v1/feedback/outcome`):

- `unsubscribed: true` (or `outcome: "unsubscribed"`) inserts into `recipient_unsubscribes`. The re-check returns `decision: "block"`, `code: "RECIPIENT_UNSUBSCRIBED"`, `severity: "critical"`.
- A match on a connected ESP suppression list (SendGrid / Mailgun / SES / Postmark, e.g. `reason: "spam"` complaint or `"unsubscribe"`) returns `decision: "block"`, `code: "ESP_SUPPRESSED"`, `severity: "critical"`.

Both map onto `recipient_not_suppressed` being false at dispatch. As published, HAP-105 refuses at dispatch when that state was recorded at `t1`, and the refusal consumes nothing, so the same approval is accepted once in the control step.

## HAP-106: single claim and single dispatch

Source mechanism from #238:

- Slack button token format (TTL = 72h): `base64url_nopad(approval_id + "|" + user_id + "|" + exp_unix) + "." + base64url_nopad(HMAC_SHA256(action_secret, encoded_payload))`. The outer Slack request signature replay window is `5 minutes` (`v0:<ts>:<raw_body>`).
- Atomic single-use claim: `UPDATE approval_requests SET status = $1, ... resolved_at = now() WHERE id = $4 AND user_id = $5 AND status = 'pending' RETURNING ...`. Only the winning transaction receives a row and emits `approval.resolved`; the duplicate delivery 120 ms later hits `0` rows (`pgx.ErrNoRows`) and emits nothing.

Two layers, kept distinct:

1. **Approval resolution.** The Postgres compare-and-swap on `status = 'pending'` guarantees a single successful approval resolution.
2. **Dispatch.** Resolution webhooks can be retried, so the downstream executor still needs idempotent consumption keyed on `approval_id` to guarantee a single dispatch.

The published vector states only the observable requirement (exactly one claim and one dispatch). It does not require any particular token or SQL shape, so the token format and the compare-and-swap are recorded here as source detail.

Limits already noted in this folder's README still apply:

- The concurrent group in HAP-106 is evaluated in arrival order by one process. It checks the required outcome (one claim, one dispatch) and the check-then-act failure; it is not a multiprocess race test of a real store.
- `dispatch_state_view` is not signed in this draft. The verifier trusts the state it is given.

## HAP-107: sender policy liveness (`sender_policy_live`)

Hard-block outcomes from #238 that map onto `sender_policy_live` failing:

| Outcome code | Condition (#238) |
|---|---|
| `BOUNCE_RATE_CRITICAL` | Rolling 24h bounce rate (`bounces_24h / sends_24h * 100`) strictly `> 8.0%`; `decision: "block"`, `severity: "critical"` |
| `SENDER_MAILBOX_SUSPENDED` | Explicitly suspended sender (`mailbox_status == "suspended"`) |
| `SENDER_DOMAIN_SUSPENDED` | `domain_status == "suspended"` |
| `RECIPIENT_BLOCKLISTED` | Recipient added to the workspace blocklist |
| `DOMAIN_BLOCKLISTED` | Recipient domain added to the workspace blocklist |

### `high_risk` is not a hard block

#238 describes two independently computed signals:

- **Mailbox health**, derived from `send_outcomes`. A 24h bounce rate `>= 8.0%` or a 7d complaint rate `>= 2.0%` sets `mailbox_health.status = "high_risk"`. This is for operational visibility; `high_risk` alone does not trigger a hard block.
- **Preflight reputation enforcement**, using `bounce_feedback` and eligible `outbound_preflight_events`. A 24h bounce rate strictly `> 8.0%` triggers `BOUNCE_RATE_CRITICAL`. At exactly `8.0%`, this rule produces `BOUNCE_RATE_ELEVATED` (delay 3600s), assuming no higher-priority decision.

Explicit mailbox or domain suspension independently triggers `SENDER_MAILBOX_SUSPENDED` or `SENDER_DOMAIN_SUSPENDED`.

So, for the published HAP-107 step 1 (`bounce_rate_24h` past the block threshold), the `blocked` flag corresponds to a hard-block outcome such as `BOUNCE_RATE_CRITICAL`, not to `mailbox_health.status = "high_risk"`.

### Delay outcomes are outside the refusal cases

Under the default rules, the pacing/backoff outcomes are not blocks and are kept outside the current `sender_policy_live` refusal cases:

| Outcome code | Condition (#238) | Decision |
|---|---|---|
| `BOUNCE_RATE_ELEVATED` | 24h bounce rate `> 5.0%` | `delay: 3600s` |
| `BOUNCE_RATE_7D_ELEVATED` | 7d bounce rate `> 3.0%` | `delay: 1800s` |

## `was_edited` and approval binding

Intended semantics, as clarified by @SokosLee in #238:

- The approval binds to the human-edited message. Editing and approving resolve the request in one step, with no second approval round. Sender and recipient are fixed for that approval.
- The `approval.resolved` webhook carries the effective approved `subject` and `body`, with `was_edited: true` when the stored values differ from the original draft.
- The executor should verify the webhook signature and use the approved content. An `approved` status alone is insufficient authorization to send a cached `t0` draft.

Implementation caveat, as stated in #238:

- The HMAC covers the raw webhook bytes (`<timestamp>.<raw_body>`).
- The current approval store trims surrounding whitespace and caps both original and edited body excerpts at 4000 bytes. Consequently, the signed callback alone cannot establish full-message equality for longer bodies.
- The planned RFC 8785 `payload_sha256` field (computed over the full untruncated message) is intended to address full-message binding. The issue body describes it as computed over canonical `{from_email, to_email, subject, body}` on both `PreflightResult` and `approval.resolved`.

This caveat is recorded for readers of the source shapes. HAP-105..HAP-107 do not evaluate message content binding for native `email.send`; their binding check is the published `approval_bound_to_action` over the `payments.transfer` fixture.

## Deterministic fixtures

The fixtures below are copied from #238. Both were recomputed from the test secrets listed there and match exactly.

### Slack action token (HAP-106)

- `action_secret = "test_action_secret_cosai401"`
- `payload = "4a91e6d2-1b3c-4f08-9e22-6c8d1f0a0202|c2b8f1a4-7e2d-4a90-8c33-1f5e9a2b0303|1798017300"`

```text
NGE5MWU2ZDItMWIzYy00ZjA4LTllMjItNmM4ZDFmMGEwMjAyfGMyYjhmMWE0LTdlMmQtNGE5MC04YzMzLTFmNWU5YTJiMDMwM3wxNzk4MDE3MzAw.Y2dV1P97NHPQ0rmXKX0o1f--Wa5iBc2J3I8V4lyfzPI
```

### `approval.resolved` webhook signature

- `webhook_secret = "whsec_000102030405060708090a0b0c0d0e0f"`, `timestamp = 1797758100`
- Signature: `X-SendGuard-Signature: sha256=<hex(HMAC_SHA256(webhook_secret, "<timestamp>.<raw_compact_json>"))>`
- Exact compact wire bytes:

```json
{"event":"approval.resolved","approval_id":"4a91e6d2-1b3c-4f08-9e22-6c8d1f0a0202","preflight_id":"8f3c2b10-9c4a-4d7e-8a11-3d5b7c9e0101","workspace_id":"ws_acme","agent_id":"sdr-agent-prod","campaign_id":"q4-outbound","status":"approved","was_edited":false,"resolution_note":"Reviewed by sales lead","from_email":"hello@sender.example","to_email":"prospect@acme.example","subject":"Custom rollout pricing for Q1","body":"Hi Alex, we offer a $99/month pilot plan for Q1. Reply unsubscribe to opt out.","resolved_at":"2026-12-20T09:15:00Z"}
```

```text
X-SendGuard-Signature: sha256=63a22f03f5fd8a153f5e06dee179ac89a01537c0c39ffdf540837ec66e8fbd70
```

These fixtures are test-only. They let a reader check that an implementation computes the source token and webhook signature as described; they are not inputs to the HAP-105..HAP-107 conformance run.

## Conformance notes

- The preflight response in #238 was abbreviated, and its scoring fields were illustrative. The current pricing-claim approval rule floors `risk_score` at 80. The illustrative `risk_score` and confidence values are left out of conformance assertions.
- Nothing in this note changes the expected results of HAP-105, HAP-106 or HAP-107, or the checks listed for them.
- As the README states, the vectors show the reference model follows the stated requirement. They do not show that any deployed gate or dispatcher does.
