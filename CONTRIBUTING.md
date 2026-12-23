# Contributing

Thanks for helping improve the Agent Control Test Kit. Issues and pull requests are welcome.
For security problems, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Local checks

Python 3.11 or newer. The human-approval suites also need `cryptography`:

```sh
python3 -m pip install cryptography
python3 -I -S scripts/self_check.py
```

The self-check runs every built-in check and exits 0 only when all of them pass. The same
commands are listed one by one in [`.github/workflows/ci.yml`](.github/workflows/ci.yml),
which runs on every pull request.

If you change a file listed in the root `SHA256SUMS`, update that entry:

```sh
sha256sum README.md README_KO.md   # example: replace the matching lines in SHA256SUMS
sha256sum -c SHA256SUMS
```

## Proposing a new test vector

1. Open an issue that describes the case: the setup, the action, what a conforming
   implementation must decide, and why. A link to a public discussion is helpful. Credit the
   person who reported the case.
2. Pick the suite the case belongs to. Human-approval cases go under
   `vectors/human-approval/`. Give each new case the next unused ID; do not renumber or edit
   published vectors.
3. Add the case through that suite's `build_vectors*.py` so the published JSON is regenerated
   deterministically, and keep the output canonical (sorted keys).
4. Extend the suite's reference verifier only if the case needs a new check, and keep earlier
   vectors giving exactly their published results.
5. Add tamper tests that show the new check matters, and document any deliberately weak
   comparison model.
6. Update the suite's `SHA256SUMS` file and, if counts change, the tables in `README.md` and
   `README_KO.md`.
7. Run `python3 -I -S scripts/self_check.py` and confirm `RESULT=PASS` before opening the pull
   request.

Use only test keys and synthetic data. Do not include real credentials, personal data, or
private logs.

## Style

Keep changes small and focused. State plainly what a check shows and what it does not show.

## License

By contributing, you agree that your contributions are licensed under the MIT License.
