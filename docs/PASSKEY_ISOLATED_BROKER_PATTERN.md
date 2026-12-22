# Reference Pattern: Passkey Approval with an Isolated Key Broker

This note describes a design pattern, not a product and not a security proof. It explains **how a human approval can reach a protected action without the API key ever being handed to the AI agent or shown in plain text**. It stays at the level of concepts, flow and interfaces. It does not include implementation code.

---

## 1. The problem

Many agent systems keep long-lived API keys where the agent, a plugin, or a prompt can reach them. Once a key is readable by software that also reads untrusted text, a tricked agent can use it directly, and any approval step becomes optional.

Two things have to be true at the same time:

1. A person approves **one exact action**.
2. The secret that makes the action possible is **never available to the agent**.

---

## 2. The idea in one picture

```mermaid
sequenceDiagram
  participant Ag as AI agent
  participant G as Approval gate
  participant H as Human (passkey)
  participant B as Isolated key broker<br/>(OS-encrypted storage)
  participant X as Executor / signer
  participant S as External service

  Ag->>G: Request an irreversible action
  G->>H: Show fixed summary (action, target, amount, expiry)
  H-->>G: WebAuthn passkey approval (fingerprint, device PIN)
  G->>G: Issue action-bound single-use request (HMAC, 90 s TTL)
  G->>B: Approved session + bound request
  B->>B: Verify approval, HMAC, TTL, one-time use
  B->>X: Open signer for this session only
  X->>S: Signed request (per-request token)
  X->>X: Drop key material right after use
  B-->>G: Result (never the key)
```

As plain text:

```text
Agent request
   -> Gate shows the exact action to a person
   -> Person approves with a passkey (WebAuthn)
   -> Gate issues a request bound to that action: HMAC-protected, single use, 90-second lifetime
   -> Isolated key broker checks everything, then unlocks the OS-encrypted key for this session only
   -> Executor signs each outgoing request; key material is dropped right after
   -> Any missing link, timeout or mismatch: nothing runs (fail closed)
```

---

## 3. The five parts

### 3.1 WebAuthn passkey approval

The person approves with a passkey, for example a fingerprint or device PIN. The approval is made by the person's own authenticator, so software on its own cannot produce it. The person approves what is on the summary screen, not a vague "go ahead".

### 3.2 Action-bound single-use request (HMAC, 90-second lifetime)

After approval, the gate creates a request that is tied to **that one action**:

- It carries a digest of the exact action that was shown (tool, target, arguments, amount).
- It is protected by an HMAC, so it cannot be changed on the way.
- It can be used **once**.
- It expires after **90 seconds**.

If the action changes after approval, the digest no longer matches and the request is refused.

### 3.3 Isolated key broker with OS-encrypted storage

The API key lives in storage encrypted by the operating system for the current user, such as Windows DPAPI, macOS Keychain, or a Linux secret service / TPM-backed store.

- The key is never stored in plain text.
- The key is never written to logs, errors or reports.
- Only the broker unlocks it, and only for a session that passed every check in 3.1 and 3.2.

### 3.4 Per-request token and immediate zeroization

The application logic does not hold the raw key. For each outgoing call, an isolated signer produces the authentication material for that one request. After use, references to key material are dropped so they do not stay in memory.

### 3.5 Fail closed on disconnect or tampering

If the approval is missing, the HMAC is wrong, the lifetime has passed, the request was already used, the broker cannot be reached, or anything looks altered, the action **does not run**. A failure never falls back to running without approval.

---

## 4. Standard interfaces (shapes only)

These are interface descriptions, not code. Names and fields are illustrative.

```text
ApprovalGate
  propose(action)                  -> Proposal { proposal_id, action_digest, summary, expires_at }
  approve(proposal_id, webauthn)   -> Approval  { approval_id, action_digest, approved_at }
  issue(approval_id)               -> BoundRequest { request_id, action_digest, nonce,
                                                     expires_at (issued + 90 s), hmac, single_use: true }

KeyBroker
  register(credentials)            -> status only           (stored OS-encrypted; never returned)
  openSession(bound_request)       -> Session | Refusal     (checks approval, HMAC, TTL, single use, action digest)
  closeSession(session_id)         -> status

Signer (inside the broker boundary)
  sign(session_id, request_bytes)  -> auth headers for this one request
  zeroize(session_id)              -> status

Refusal reasons
  NO_APPROVAL | HMAC_INVALID | EXPIRED | ALREADY_USED | ACTION_MISMATCH
  | BROKER_UNAVAILABLE | TAMPER_DETECTED
```

Rules that go with the interfaces:

- No interface returns the key itself.
- `openSession` succeeds only for a bound request that matches the approved action digest.
- Every refusal is recorded, without secrets.
- The agent can call `propose`. It cannot call `approve`, `openSession` or `sign`.

---

## 5. How this relates to CoSAI WS4 Pattern 2

CoSAI WS4 pull request [#414](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/pull/414) proposes **"Pattern 2: Action-bound one-time approval"** for the MCP secure tool design guide. It says that for an irreversible or high-impact tool call, the human approval should be bound to the exact invocation the person was shown, used once, consumed when the call is dispatched, and kept in a durable record.

This reference pattern is one way to carry that idea through to the credentials:

| Pattern 2 asks for | This pattern adds |
|---|---|
| Approval bound to the exact action shown | The person approves with a passkey; the bound request carries the action digest |
| Used once, consumed at dispatch | Single-use bound request with a 90-second lifetime |
| The agent should not hold the side-effect credential | The key stays in OS-encrypted storage, unlocked only by the isolated broker for an approved session |
| Durable record of approval and use | Refusals and outcomes recorded without secrets |

Pattern 2 is a proposed contribution under review, not an adopted standard. This note is an illustration, not a claim of conformance.

---

## 6. What this pattern does not cover

- It does not protect a system where the agent can reach the service without going through the broker.
- It does not decide *whether* an action is wise. It makes sure the action that runs is the one a person approved.
- OS-encrypted storage protects against other users and casual file reading. It does not protect against malware already running as the same user.
- It is a pattern description. Any implementation needs its own testing and review.

## License

MIT.
