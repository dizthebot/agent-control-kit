# Summary character vectors, profile summary-chars/1

Test vectors for the characters that may appear in an approval summary field. The rule is `text_rules.py`. Another implementation can read `summary_chars_vectors.json` and refuse the same code points.

A character whose Unicode category is Cc, Cf, Zl, Zp, Co, Cs, or Cn is rejected, and so are U+FEFF and U+00AD. The denial code is `SUMMARY_FORBIDDEN_CHAR` and the message names the code point. A value that is not already NFC is rejected with `SUMMARY_NOT_NFC` and is not rewritten. Spaces in category Zs other than U+0020, including U+00A0 and U+3000, are rejected in every summary field, including a target, a host, and a path. They are not folded to U+0020. A normal space and letters outside ASCII, including Hangul, are accepted when the text is already NFC.

U+0085 inside a target is rejected. The case splits that value on U+0085 and expects a second line beginning with `Target:`. The summary is not produced.

A Cyrillic letter that looks like a Latin letter in a host is accepted. The check does not compare scripts. That case records the limit.

The nine-line summary with no spend keeps the hash beginning `ebfa4ce5`. The spend worked example keeps the hash beginning `e8415479`.

The rules and the limit are in [docs/APPROVAL_SUMMARY.md](../../docs/APPROVAL_SUMMARY.md).

## Run

From the repository root, Python 3.8+ standard library only:

```sh
python3 -I -S run_summary_chars.py
python3 -I -S vectors/summary-chars/run_vectors.py
python3 -I -S vectors/summary-chars/build_vectors.py
```

From this folder:

```sh
sha256sum -c SHA256SUMS.txt
```

A passing runner prints `summary-chars vectors:` with equal counts and `RESULT=PASS`. `build_vectors.py` rewrites `summary_chars_vectors.json`. The new file should be byte-identical to the committed one.

These checks do not show that a deployed assistant is safe.
