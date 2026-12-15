# Human-approval conformance vectors

A small set of test vectors. Next to a delegation chain, they ask whether a human approved this exact final action.

This folder is offered for review. It makes no claim of CoSAI membership, standardization, or adoption.

The delegation-chain side follows [CoSAI WS4 RFC #410](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/410). The approval side follows [RFC #401](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/401). `hap/1` is our own approval envelope and not a CoSAI schema.

Every check reports `proved`, `unproved`, or `false`. Only an all-proved result is accepted. Those states follow the discussion on [RFC #99](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/99). The key names are provisional because #99's format is not settled.

The keys are test-only. `build_vectors.py` derives them from fixed labels and a fixed clock so the JSON can be rebuilt.

## What the vectors test

- HAP-001: a valid chain with no approval
- HAP-002: a positive control
- HAP-003: replay
- HAP-004: parameters changed after approval
- HAP-005: a split that a verifier trusting the caller's total lets through at 2.70x the ceiling. A verifier that counts the total itself stops after 1 of 5 steps.
- HAP-006: revocation after approval

`hap_model.py` is a generic reference model for these verdicts. `run_vectors.py` checks the six vectors against it, then runs a mutation matrix. Each weakened verifier should be caught by at least one vector.

## Run

From this folder, with Python 3 and the `cryptography` package:

```sh
python3 run_vectors.py
```

A passing run prints `conforming: 6/6 vectors match`, then the mutation matrix, and exits 0.

## Regenerate

`build_vectors.py` writes `hap_vectors_v1.json` again from the same test-only keys and the fixed clock `2026-12-15T09:00:00Z`.

```sh
python3 build_vectors.py
```

The new file should be byte-identical to the committed JSON.

## Integrity

```sh
sha256sum -c SHA256SUMS
```
