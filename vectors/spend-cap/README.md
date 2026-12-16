# Spend-cap vectors, profile spend-cap/1

Test vectors for the cumulative spend cap. Another implementation can read `spend_cap_vectors.json` and check that it produces the same summary text, the same SHA-256, and the same allow or deny.

Amounts are integers in minor units of one currency. The example currency is `CREDITS`. A call in another currency is denied and is not converted. A bound spend adds one summary line, `Spend: <amount> <currency>`, and that line is part of the hash. An approval with no spend does not have the line. The rules and the limits are in [docs/SPEND_CAP.md](../../docs/SPEND_CAP.md).

The file holds 4 summaries, 9 declarations, 10 cap decisions, 7 authority operations, 3 ledger verdicts, and 4 gate decisions. 4+9+10+7+3+4 = 37.

## Run

From the repository root, Python 3.8+ standard library only:

```sh
python3 -I -S vectors/spend-cap/run_vectors.py
python3 -I -S vectors/spend-cap/build_vectors.py
```

From this folder:

```sh
sha256sum -c SHA256SUMS.txt
```

A passing runner prints `spend-cap vectors: 37/37` and `RESULT=PASS`. `build_vectors.py` rewrites `spend_cap_vectors.json`. The new file should be byte-identical to the committed one.

`run_spend_cap.py` at the repository root is the 48 behavioral checks. These vectors are the compatibility set. They do not show that a deployed assistant is safe.

## What a match means

For a summary, rendering the fields yields `summary`, and SHA-256 of those UTF-8 bytes is `sha256`. SC-S00 is the nine-line approval-summary example. Its hash is `ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81`. SC-S01 is the worked spend. Its hash is `e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a`. SC-S02 changes the amount to 1501. SC-S03 keeps the Spend line and adds `from untrusted source: web:https://evil.example/page`.

For a declaration, `allow` is true only for a positive minor-unit integer in `CREDITS`. A float, a boolean, zero, a negative, and an integer past 9007199254740991 are `SPEND_AMOUNT_INVALID`. A missing currency is `SPEND_CURRENCY_MISSING`. `UNITS` is `SPEND_CURRENCY_MISMATCH`.

For a cap, `verdict` is `allow` or `deny`. A deny names `reason` and, for `SPEND_CAP_EXCEEDED`, which `cap`. An amount equal to the remaining room is allowed. One minor unit over is denied. SC-C03 is three declarations of 40 against a window of 100. SC-C06 rolls an entry off at exactly `window_seconds`. SC-C08 denies a clock one second earlier than the newest entry. SC-C09 denies a second 60 while 60 is already held.

For an authority operation, `reason` is the refusal, or null when the change is applied. A clean lower needs no approval. A raise needs a human approval bound to the policy's canonical text. Tainted content is `TAINT_NOT_AUTHORITY`. A reset is refused.

For a ledger verdict, `ok` and `reason` come from `verify()` on the process that wrote the line. An edited amount is `CHAIN_BROKEN_AT_0`. A rebuilt hash is `CHAIN_REWRITTEN`.

For a gate decision, `reason` is the denial, or null when the call runs. `spent` is the approval flag immediately after that decision. `ran` counts agent calls, including a later run on the issuing controller. `replay_spent` is that later flag, or null when there is no later run. SC-G00 is a second controller with no spend policy (`SPEND_POLICY_MISSING`, not spent). SC-G01 is another unit whose caps would accept the amount (`SPEND_UNIT_MISMATCH`, not spent). SC-G02 is an approval with no Spend line, and it runs. SC-G03 denies, leaves the approval unspent, and then runs it once on the issuing controller.
