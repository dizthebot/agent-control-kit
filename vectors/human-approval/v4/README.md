# Human-approval conformance vectors, v4

Contributed by an individual contributor. This is test material with deterministic test-only keys and a reference model. It is not a product and not an official artifact of any body.

v1 and v2 live in `vectors/human-approval/`. The v3 line lives in `vectors/human-approval/v3/`. This folder is only profile `"v4"`: several enrolled approvers, a quorum, a one-person veto, a terminal rejection, stage order, a staff spending ceiling, acting delegation, and separation of duties. HAP-001..HAP-041 are not in this file and are not modified.

| Cases | Profile | What it adds |
|---|---|---|
| HAP-042..HAP-058 | "v4" | M-of-N quorum, any-one withdrawal and duress veto, terminal rejection, prev_approval_digest, verifier-counted staff ceiling, acting delegation, separation of duties, role view at execution |

The amounts are abstract units. A request is accepted only when every evaluated check is `proved`.

## Files

- `hap_model_v4.py`: reference verifier. Profile `"v4"` subclasses the v3.2 verifier (imported from `../v3/`, not modified). Any other profile is that v3.2 verifier unchanged.
- `build_vectors_v4.py`: regenerates `hap_vectors_v4.json` from the published v2 fixture (sha256 pinned, read from this folder or the parent). Deterministic. The builder refuses to write if a case's decision or the check states named in `DESIGN_v4.md` drift.
- `run_vectors_v4.py`: conformance run, documented weak behaviours, mutation matrix. Exit code 0 only if everything holds.
- `tamper_tests_v4.py`: tamper with in-memory requests and envelopes. The vector file is not modified.
- `DESIGN_v4.md`: the six rules. `EXCEPTIONS_v4.md`: E-49..E-67, continuing after v3.2's E-48.
- `SHA256SUMS.txt`: checksums of the files in this folder.

## How to run

Requires Python 3 and the Ed25519 library already used by v1/v2 (`cryptography`). From this folder:

    python3 build_vectors_v4.py       # rewrites hap_vectors_v4.json; compare with SHA256SUMS.txt
    python3 run_vectors_v4.py         # expect 17/17 and every weakened verifier caught
    python3 tamper_tests_v4.py        # 20/20
    sha256sum -c SHA256SUMS.txt

Set `PYTHONDONTWRITEBYTECODE=1` to avoid `__pycache__` folders.

`build_vectors_v4.py` followed by `cmp` against a previous output is byte-identical. The file is canonical JSON with sorted keys.

## Honest limits

See `DESIGN_v4.md` and `EXCEPTIONS_v4.md`. In short: a colluding quorum is a valid approval; a compromised verifier host can skip checks; an executed step is not undone; a role view only knows what its signer last said; a rejection that is nowhere in the log or in a view this verifier has seen is not detected; spend on another root is a separate counter.
