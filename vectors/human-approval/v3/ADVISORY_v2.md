# Advisory: published v2 human-approval vectors - stripping withdrawal_view removes the withdrawal check

Written as an individual contributor. Applies to the reference model and vectors published as v2 in vectors/human-approval/ (hap_model_v2.py, hap_vectors_v2.json).

## What happens

The v2 reference verifier runs the checks approval_not_expired and approval_not_withdrawn only when the request carries the field withdrawal_view. A caller that removes the field gets a request evaluated as a v1 request, so a withdrawn approval is accepted. The v2 vectors only show requests that carry the field, so a verifier with this behaviour passes all v2 vectors.

Expiry is not affected in the same way, because v1 already checks the approval's validity window as part of approval_authentic (HAP-009 still rejects when the field is removed).

## Reproduction

From the v3 folder of the repository (the v1/v2 files are in the parent folder):

    python3 repro_v2_withdrawal_strip.py

or with an explicit path to a folder holding hap_model.py, hap_model_v2.py and hap_vectors_v2.json:

    python3 repro_v2_withdrawal_strip.py /path/to/vectors/human-approval

## Result (published v2 verifier, unmodified)

    HAP-007 as published               decisions=['reject', 'accept'] expected=['reject', 'accept']
    HAP-007 withdrawal_view stripped   decisions=['accept', 'reject'] expected=['reject', 'accept']
    HAP-008 as published               decisions=['accept', 'reject', 'reject'] expected=['accept', 'reject', 'reject']
    HAP-008 withdrawal_view stripped   decisions=['accept', 'accept', 'accept'] expected=['accept', 'reject', 'reject']

HAP-007 step 1 (approval withdrawn by the owner) is accepted once the field is removed; step 2 is then rejected only because the approval was already used. In HAP-008 the withdrawn plan's steps 2 and 3 are accepted.

## Fix

The verifier's configuration decides which checks are required. A request missing a required field fails closed; it is never evaluated as an older request type.

## Status

The v3 line addresses this from v3.1 on: under profiles v3.1 and v3.2 a missing withdrawal_view or owner_control means that check is unproved, so the request is rejected (HAP-037; HAP-041 asserts it for the HAP-007 and HAP-008 requests). Profile v3.0 had the same class of gap for owner_control (v3.1 tamper T21) and also accepts the stripped v2 requests (v3.2 tamper T11). Verifiers built against v2 or v3.0 should adopt the fix above.
