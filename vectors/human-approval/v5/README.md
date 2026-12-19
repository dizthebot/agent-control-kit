# Human-approval conformance vectors, v5

Status: draft for discussion, written as an individual contributor. Not an official artifact of any body. Test-only deterministic keys. Reference model only, not a product.

v1 and v2 live in `vectors/human-approval/`. The v3 line lives in `vectors/human-approval/v3/`. Profile `"v4"` lives in `vectors/human-approval/v4/`. Profile `"v4.1"` lives in `vectors/human-approval/v4_1/`. This folder is only profile `"v5"`. It does not modify those trees. HAP-001..HAP-078 and E-01..E-92 are not in this file.

| Cases | Profile | What it adds |
|---|---|---|
| HAP-079..HAP-104 | "v5" | Solo-founder fleet control: fan-out budgets, non-renewable shell windows, attenuation-only sub-delegation, the human-only barrier, cascading revocation, swarm caps and sibling freeze, the low-risk envelope, relayed instructions, acting with founder return, the single-writer lock, six delivery stages, joint consent, and an offline fleet bundle |

A request is accepted only when every evaluated check is `proved`.

## Files

- `hap_model_v5.py`: reference verifier. Profile `"v5"` subclasses the v4.1 verifier (imported from `../v4_1/`, not modified). Any other profile is that v4.1 verifier unchanged.
- `verify_evidence_bundle_v5.py`: builds and checks a self-contained fleet Evidence Bundle. No network. The script's self-test is the offline check.
- `build_vectors_v5.py`: regenerates `hap_vectors_v5.json`. Deterministic. The builder refuses to write if a named decision or check state drifts.
- `run_vectors_v5.py`: conformance run, documented weak behaviours, mutation matrix. Exit code 0 only if everything holds.
- `tamper_tests_v5.py`: tamper with in-memory requests and envelopes. The vector file is not modified.
- `DESIGN_v5.md`: the fleet rules. `EXCEPTIONS_v5.md`: E-93..E-128, continuing after v4.1's E-92.
- `SHA256SUMS.txt`: checksums of the files in this folder.

## How to run

Requires Python 3 and the Ed25519 library already used by v1/v2 (`cryptography`). From this folder:

```bash
python3 build_vectors_v5.py              # rewrites hap_vectors_v5.json
python3 run_vectors_v5.py                # expect 26/26 and every weakened flag caught
python3 tamper_tests_v5.py               # 20/20
python3 verify_evidence_bundle_v5.py     # self-test PASS
sha256sum -c SHA256SUMS.txt
```

Set `PYTHONDONTWRITEBYTECODE=1` to avoid `__pycache__` folders.

`build_vectors_v5.py` followed by `cmp` against a previous output is byte-identical. The file is canonical JSON with sorted keys.

## Honest limits

See `DESIGN_v5.md` and `EXCEPTIONS_v5.md`. In short, this code cannot eliminate:

- A founder signature on a policy or approval the founder did not read. The signature is the authority. The width is whatever was signed.
- A call that never reaches the verifier. Workers that hold their own external credentials can spend outside this gate.
- A compromised verifier host. It can skip every check and emit a consistent bundle for that period.
- An external effect that already happened. Revocation stops later steps. It does not unsend a payment, a post, or an API call.
- A same-UID process that rewrites a local lock file. The model sees the signed lock it was given.
- A manual paste channel beyond the report it was given. The verifier cannot see the clipboard or the keystrokes.
