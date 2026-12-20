# Human-approval conformance vectors: CoSAI WS4 #401 production cases (HAP-105..HAP-107)

Status: draft for discussion, written as an individual contributor. Not an official artifact of any body. Test-only deterministic keys. Reference model only, not a product.

## Credit

The three production edge cases in this folder were reported by **@SokosLee** (SendGuard) on CoSAI WS4 issue #401, in [comment 7873035942](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/401#issuecomment-7873035942) (2026-12-19). He first raised the state-drift and duplicate-click cases in [comment 7872062402](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/401#issuecomment-7872062402), and shared the three compact cases after @stafordtituss asked for them in [comment 7872265803](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/401#issuecomment-7872265803). The cases are credited to @SokosLee; this folder only maps them onto the HAP vector format.

This folder does not modify v1, v2, v3, v4, v4.1 or v5. IDs continue after the highest published id, HAP-104.

| Case | Source | What it checks |
|---|---|---|
| HAP-105 | #401 case 1, R2.7.6 | Recipient unsubscribed or complained after the approval was requested and before dispatch: refused at dispatch on `recipient_not_suppressed` |
| HAP-106 | #401 case 2, R2.1, R5.1 | Duplicate chat-button click or webhook retry, 120 ms apart, citing one approval: exactly one delivery claimed and dispatched |
| HAP-107 | #401 case 3 | Sender `mailbox_health` past the block threshold, or recipient domain on the workspace blocklist, while approvals sit queued: refused before dispatch on `sender_policy_live` |

## Adaptation note

The source cases are outbound agent email. They are mapped onto the published HAP v2 fixture (`payments.transfer`, recipient `acct:demo-b`), because that fixture's delegation chain allows only `payments.transfer`, `payments.read` and `files.delete`. The source gives no payload bytes, thresholds or token values, and none are invented. Each case records this in `adaptation_note` and quotes the source's expected result verbatim in `source.source_expected`.

Profile `cosai401-dispatch` subclasses the v2 verifier (`../hap_model_v2.py`, unchanged). It evaluates every v2 check and adds `recipient_not_suppressed` and `sender_policy_live` for requests that carry `dispatch_state_view`. Under this profile a request without that view is `unproved` (fail closed). A refusal on dispatch-time state is a no-dispatch refusal and consumes nothing. Published v2 requests carry no such view and give exactly the v2 results.

## Files

- `hap_vectors_cosai401.json`: the three cases, canonical JSON with sorted keys.
- `hap_model_cosai401.py`: reference verifier.
- `build_vectors_cosai401.py`: regenerates the JSON deterministically; refuses to run if `../hap_vectors_v2.json` differs from its pinned sha256.
- `run_vectors_cosai401.py`: conformance run, documented fail-open behaviours, published v2 vectors through the new verifier, mutation matrix. Exit 0 only if everything holds.
- `tamper_tests_cosai401.py`: tampers with in-memory copies of the requests.
- `SHA256SUMS.txt`: checksums of the files in this folder.

## Run

From this folder, with Python 3 and `cryptography`:

    python3 build_vectors_cosai401.py
    python3 run_vectors_cosai401.py
    python3 tamper_tests_cosai401.py
    sha256sum -c SHA256SUMS.txt

## Scope limits

- The concurrent group in HAP-106 is evaluated in arrival order by one process. It checks the required outcome (one claim, one dispatch) and the check-then-act failure; it is not a multiprocess race test of a real store.
- `dispatch_state_view` is not signed in this draft. The verifier trusts the state it is given.

The vectors show the reference model follows the stated requirement. They do not show that any deployed gate or dispatcher does.
