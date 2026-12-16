# Owner cut-off vectors, profile owner-cutoff/1

Test vectors for the owner cut-off. Another implementation can read `revocation_vectors.json` and check that it produces the same allow or deny.

The record is append-only and hash-chained. One operation revokes one approval id. The other revokes every approval issued at or before a timestamp. An approval issued at that timestamp is covered. A later entry with a smaller timestamp does not move the cut earlier. Writing either operation uses the same human grant as an owner policy change. A miss does not spend that grant and does not append. `bind_egress_expiry` refuses a second window with `APPROVAL_EXPIRY_ALREADY_SET`.

A denial does not spend the approval it was shown. There is no un-revoke. A record that cannot be read, or whose chain does not verify, denies the check. An egress approval expires. The default window is 900 seconds. The 5 second skew matches the approval summary. `tighten` records a removed host, and an approval issued at or before that record is denied. Adding the host back does not clear the record.

OC-21 keeps the nine-line summary hash beginning `ebfa4ce5` and the spend example beginning `e8415479`. The summary text is unchanged.

The file holds 23 decisions.

## Run

From the repository root, Python 3.8+ standard library only:

```sh
python3 -I -S vectors/revocation/run_vectors.py
python3 -I -S vectors/revocation/build_vectors.py
```

From this folder:

```sh
sha256sum -c SHA256SUMS.txt
```

A passing runner prints `owner-cutoff vectors: 23/23` and `RESULT=PASS`. `build_vectors.py` rewrites `revocation_vectors.json`. The new file should be byte-identical to the committed one.

`run_revocation.py` at the repository root is the behavioral checks. These vectors are the compatibility set. They do not show that a deployed assistant is safe.
