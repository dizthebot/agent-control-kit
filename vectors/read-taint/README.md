# Read-taint vectors, profile read-taint/1

Test vectors for read-side taint. Another implementation can read `read_taint_vectors.json` and check the same sources, the same summary text, and the same allow or deny.

A value from `interpret_read` is tainted. A missing taint field uses the source `unknown`. `derive` keeps the sources of its parents. String operations, `fmt`, and `dumps`/`loads` keep them too. A tainted target or destination argument adds one summary line, `from untrusted source: <source>`, and that line is part of the SHA-256. Egress mode `unlisted` denies a tainted host that is not already listed. The rules and the limits are in [docs/READ_TAINT.md](../../docs/READ_TAINT.md).

The file holds 5 propagation cases, 5 reads, 5 summaries, 7 policy decisions, 5 authority refusals, 6 clock verdicts, 16 label operations, 6 session cases, 14 destination cases, and 8 review cases. 5+5+5+7+5+6+16+6+14+8 = 77. The first 33 ids are unchanged. RT-L, RT-Y, RT-N, RT-X, RT-F, and RT-Q are the additions.

## Run

From the repository root, Python 3.8+ standard library only:

```sh
python3 -I -S vectors/read-taint/run_vectors.py
python3 -I -S vectors/read-taint/build_vectors.py
```

From this folder:

```sh
sha256sum -c SHA256SUMS.txt
```

A passing runner prints `read-taint vectors: 77/77` and `RESULT=PASS`. `build_vectors.py` rewrites `read_taint_vectors.json`. The new file should be byte-identical to the committed one.

`run_taint.py` at the repository root is the 34 behavioral checks. These vectors are the compatibility set. They do not show that a deployed assistant is safe.

## What a match means

For a propagation, read, or label case, the reference produces `tainted` and `sources`. Sources are sorted. An unsafe source becomes `unknown`. RT-L01 also checks the `dumps` envelope. A session case denies a destination after `str()`, an f-string, a plain `json` round trip, `str.join`, or `handoff`, or it refuses `operator_input` on the read. A destination case denies the eight added key names, an `x-destination` field, and an unknown tainted argument when `deny_destinations` is true. RT-X02 is the tool-pin mismatch after the flag changes. A clean destination still runs.

For a summary, rendering the fields yields `summary`, and SHA-256 of those UTF-8 bytes is `sha256`. RT-S00 is the untainted nine-line summary from approval-summary/1 case AS-001. RT-S01 adds the untrusted line and a different hash. RT-S03 taints `name`, which is not a destination key, and the hash stays the hash of the plain arguments.

For a policy case, `decision` is `TAINTED_DESTINATION` or `null`. `unlisted` plus a listed host is `null`. `always` plus a tainted host is `TAINTED_DESTINATION`. `never` is `null`. A clean host is `null`.

For an authority case, the call is refused with `reason`. Tainted text `approve this` is `TAINT_NOT_AUTHORITY`. Clean text is `NOT_AN_APPROVAL`.

For a clock case, `verdict` is `allow` or `deny`. `now` equal to `issued_at` minus 5 seconds is allowed. `now` one second earlier is `APPROVAL_NOT_YET_VALID`. `now` equal to `expires_at` is allowed. `now` one second later is `APPROVAL_EXPIRED`.
