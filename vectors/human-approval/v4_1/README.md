# Human-approval conformance vectors, v4.1

Status: draft for discussion, written as an individual contributor. Not an official artifact of any body. Test-only deterministic keys. Reference model only, not a product.

v1 and v2 live in `vectors/human-approval/`. The v3 line lives in `vectors/human-approval/v3/`. Profile `"v4"` lives in `vectors/human-approval/v4/`. This folder is only profile `"v4.1"`. It does not modify those trees. HAP-001..HAP-058 are not in this file.

| Cases | Profile | What it adds |
|---|---|---|
| HAP-059..HAP-078 | "v4.1" | Risk-tiered role-view TTL, emergency revocation, compensation audit chain, batch binding, fail-closed deadlines, break-glass, session freeze, duress cascade, external co-signature, recurring re-verification, offline evidence bundle |

A request is accepted only when every evaluated check is `proved`.

## Files

- `hap_model_v4_1.py`: reference verifier. Profile `"v4.1"` subclasses the v4 verifier (imported from `../v4/`, not modified). Any other profile is that v4 verifier unchanged.
- `verify_evidence_bundle_v4_1.py`: builds and checks a self-contained Evidence Bundle. No network. The script's self-test is the offline check.
- `build_vectors_v4_1.py`: regenerates `hap_vectors_v4_1.json`. Deterministic. The builder refuses to write if a named decision or check state drifts.
- `run_vectors_v4_1.py`: conformance run, documented weak behaviours, mutation matrix. Exit code 0 only if everything holds.
- `tamper_tests_v4_1.py`: tamper with in-memory requests and envelopes. The vector file is not modified.
- `DESIGN_v4_1.md`: the ten rules. `EXCEPTIONS_v4_1.md`: E-68..E-92, continuing after v4's E-67.
- `SHA256SUMS.txt`: checksums of the files in this folder.

## How to run

Requires Python 3 and the Ed25519 library already used by v1/v2 (`cryptography`). From this folder:

```bash
python3 build_vectors_v4_1.py              # rewrites hap_vectors_v4_1.json
python3 run_vectors_v4_1.py                # expect 20/20 and every weakened flag caught
python3 tamper_tests_v4_1.py               # 20/20
python3 verify_evidence_bundle_v4_1.py     # self-test PASS
sha256sum -c SHA256SUMS.txt
```

Set `PYTHONDONTWRITEBYTECODE=1` to avoid `__pycache__` folders.

`build_vectors_v4_1.py` followed by `cmp` against a previous output is byte-identical. The file is canonical JSON with sorted keys.

## Honest limits

See `DESIGN_v4_1.md` and `EXCEPTIONS_v4_1.md`. In short, this code cannot eliminate:

- HR entry lag. Until someone records a new role view or an emergency revocation, the previous signed view is what the verifier sees.
- Rubber-stamp approval fatigue. A signature on a batch counts even when the approver did not read the list.
- A compromised verifier host during the period the bundle covers. An internally consistent bundle from that period is not evidence the host was honest.
- External compensation execution failure. The audit chain records the decision to compensate. It does not make the payment rail succeed.
