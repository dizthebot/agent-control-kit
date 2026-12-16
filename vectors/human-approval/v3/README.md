# Human-approval conformance vectors, v3 line (v3.0 -> v3.1 -> v3.2)

Contributed by an individual contributor. Related to discussions in CoSAI WS4 RFC #401/#410. This is test material with deterministic test-only keys and a reference model; it is not a product and not an official artifact of any body.

The v1 and v2 files live one level up in vectors/human-approval/. This folder holds the v3 line. The vector file hap_vectors_v3_2.json contains every case so far:

| Cases | Version | Verifier profile | What it adds |
|---|---|---|---|
| HAP-001..HAP-009 | v2 (copied unchanged) | v2 code path | approval required, one-time use, parameter binding, caps, revocation, withdrawal, expiry |
| HAP-010..HAP-019 | v3.0 | "v3" | learning may only tighten; device-bound owner key (never the account credential); hash-chained, device-signed approval log; owner cut-off from the loss time signed with an offline recovery key |
| HAP-020..HAP-037 | v3.1 | "v3.1" | independent witness checkpoints, duress signal, verifier-side profiles (missing fields fail closed), cut-off and learning refinements, recovery-only device rotation |
| HAP-038..HAP-041 | v3.2 | "v3.2" | policy updates checked against the cut-off; time high-water mark; stripped v2 fields fail closed |

Each case states verifier_profile; cases without it run under the v3/v2 path. The amounts are abstract "units".

## Files

- hap_model_v3.py, hap_model_v3_1.py, hap_model_v3_2.py: reference model; hap_model_v3.py is self-contained (it includes the v2 logic) and each later version subclasses the previous one.
- build_vectors_v3_2.py: regenerates hap_vectors_v3_2.json from ../hap_vectors_v2.json (sha256 pinned). Deterministic.
- run_vectors_v3_2.py: conformance run, documented weak behaviours, mutation matrix. Exit code 0 only if everything holds.
- tamper_tests_v3.py, tamper_tests_v3_1.py, tamper_tests_v3_2.py: tamper with in-memory copies of the vectors or the verifier configuration and check the outcome changes as stated.
- repro_v2_withdrawal_strip.py and ADVISORY_v2.md: the v2 field-stripping finding.
- DESIGN_v3.md, DESIGN_v3_1.md, DESIGN_v3_2.md: design notes per version. EXCEPTIONS_v3_2.md: 48 exception situations with status and residual risk.
- SHA256SUMS.txt: checksums of the files in this folder.

## How to run

Requires Python 3 and the Ed25519 library already used by v1/v2 (pip package cryptography). From this folder:

    python3 build_vectors_v3_2.py      # rewrites hap_vectors_v3_2.json; compare with SHA256SUMS.txt
    python3 run_vectors_v3_2.py        # expect 41/41 and every weakened verifier caught
    python3 tamper_tests_v3.py         # 16/16
    python3 tamper_tests_v3_1.py       # 21/21
    python3 tamper_tests_v3_2.py       # 13/13
    python3 repro_v2_withdrawal_strip.py
    sha256sum -c SHA256SUMS.txt

Set PYTHONDONTWRITEBYTECODE=1 to avoid __pycache__ folders.

## Honest limits

See the "Honest limits" sections of the design notes and EXCEPTIONS_v3_2.md. In short: recovery key plus device compromise is a full takeover; witness plus device compromise can certify a rewritten history; a compromised verifier host can skip checks; a verifier with no persisted time mark cannot detect a clock rolled back past the newest checkpoint; executed actions are not undone.
