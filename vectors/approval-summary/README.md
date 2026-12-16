# Approval-summary vectors, profile approval-summary/1

Test vectors for the approval summary and its expiry. Another implementation can read `approval_summary_vectors.json` and check that it produces the same summary text, the same SHA-256, and the same allow or deny.

The summary is nine lines. The hash is SHA-256 over the UTF-8 bytes, including the final newline. The lines are the fixed sentence `Approve one call.`, the tool name, the tool hash, the target, the arguments, the amount, the count, the issued time, and the expiry. The rules and the limits are in [docs/APPROVAL_SUMMARY.md](../../docs/APPROVAL_SUMMARY.md).

The file holds 25 accepted summaries, 24 rejected inputs, and 13 check verdicts. 25+24+13 = 62.

## Run

From the repository root, Python 3.8+ standard library only:

```sh
python3 -I -S vectors/approval-summary/run_vectors.py
python3 -I -S vectors/approval-summary/build_vectors.py
```

From this folder:

```sh
sha256sum -c SHA256SUMS.txt
```

A passing runner prints `approval-summary vectors: 62/62` and `RESULT=PASS`. `build_vectors.py` rewrites `approval_summary_vectors.json`. The new file should be byte-identical to the committed one.

`run_approval_summary.py` at the repository root is the 22 behavioral checks. These vectors are the compatibility set. They do not show that a deployed assistant is safe.

## What a match means

For an accepted case, rendering the fields yields `summary`, and SHA-256 of those UTF-8 bytes is `sha256`. `expires_at` is `issued_at` plus `ttl_seconds`. `equal_to` names a case with the same text. `differs_from` names a case with a different hash.

For a rejected case, the fields are refused with `reason`. They are not hashed. A float, a missing field, a value 33 levels down, an argument object over 2048 bytes, and a summary over 8192 bytes are in that set.

For a check, `verdict` is `allow` or `deny`. A deny names `reason`. `now` equal to `expires_at` is allowed. `now` one second later is `APPROVAL_EXPIRED`. A missing `expires_at` is `APPROVAL_EXPIRY_MISSING`.

AS-001 is the worked example. Its text and SHA-256 are also in the doc linked above. Its tool hash is the tool-pin/1 example TP-001.
