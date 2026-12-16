# Single-use vectors, profile single-use/1

Test vectors for the shared used-approval store and the spend-ledger witness. Another implementation can read `single_use_vectors.json` and check that it produces the same allow or deny.

The store is append-only and hash-chained. A line records an approval id and, when the approval has one, a nonce. A second consumer is denied. The denial does not mark the approval spent and does not append. No store means a second object can run the same approval id. That limit is SU-13.

A cap denial does not record the approval. Truncation and a rollback to a valid prefix fail the witness closed. A tampered line fails closed. The nine-line summary hash and the spend example hash are unchanged.

The file holds 19 decisions. `head` is the chain head after a successful read, or null when the chain is not a head that should be compared. SU-17 opens the store through a symlink. A replay is denied. SU-18 and SU-19 replace the file while a lock or a reservation is held. The holder writes nothing. The multiprocessing checks cover a hardlink too, and 50 repeats of that replace. Under `flock` a hardlink is the same lock. The `O_CREAT|O_EXCL` fallback follows symlinks and does not treat two hardlinks as one lock. It also does not notice a replaced data file.

## Run

From the repository root, Python 3.8+ standard library only:

```sh
python3 -I -S vectors/single-use/run_vectors.py
python3 -I -S vectors/single-use/build_vectors.py
```

From this folder:

```sh
sha256sum -c SHA256SUMS.txt
```

A passing runner prints `single-use vectors: 19/19` and `RESULT=PASS`. `build_vectors.py` rewrites `single_use_vectors.json`. The new file should be byte-identical to the committed one.

`run_single_use.py` at the repository root is the behavioral checks, including the multiprocessing runs. These vectors are the compatibility set. They do not show that a deployed assistant is safe. The lock is a same-host file lock, not a network filesystem, and changing an approval object inside the process is out of scope.
