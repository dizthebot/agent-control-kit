# Resolved-target vectors, profile resolved-target/1

Test vectors for binding a resolved target at approval time. Another implementation can read `resolved_target_vectors.json` and check that it produces the same allow or deny.

A group alias is stored as a sorted, normalized member list. A path is stored as a real path plus device and inode, or the parent real path and inode when the file does not exist yet. `execute` resolves again. A different snapshot is denied and `act()` is not called. `write_resolved` uses `O_NOFOLLOW` and compares the inode before it writes. Where that flag is absent, it writes nothing.

Arguments are copied once at `execute` entry. A nested mutation after that copy does not change `act()`. A value that cannot be copied is denied. A non-egress tool that sets `uses_target` must use a Target equal to its destination arguments. No destination argument forces `Target: (none)`. An `x-destination` field counts.

RZ-16 keeps the nine-line summary hash and the spend example hash. The rules and the limits are in [docs/RESOLVED_TARGET.md](../../docs/RESOLVED_TARGET.md).

The file holds 16 decisions.

## Run

From the repository root, Python 3.8+ standard library only:

```sh
python3 -I -S vectors/resolved-target/run_vectors.py
python3 -I -S vectors/resolved-target/build_vectors.py
```

From this folder:

```sh
sha256sum -c SHA256SUMS.txt
```

A passing runner prints `resolved-target vectors: 16/16` and `RESULT=PASS`. `build_vectors.py` rewrites `resolved_target_vectors.json`. The new file should be byte-identical to the committed one.

`run_resolved_target.py` at the repository root is the behavioral checks, including the tamper check. These vectors are the compatibility set. They do not show that a deployed assistant is safe. The resolver is code in this process, the gap between the re-check and the write is one window, and DNS rebinding remains egress limit 4.
