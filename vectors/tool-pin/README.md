# Tool-pin vectors, profile tool-pin/1

Test vectors for the tool-definition hash. Another implementation can read `tool_pin_vectors.json` and check that it produces the same canonical JSON and the same SHA-256.

The hash is SHA-256 over the UTF-8 bytes of the canonical JSON for `name`, `description`, `input_schema`, and `version`. Object keys are sorted by Unicode code point. A comma or a colon has no extra whitespace. The rules and the limits are in [docs/TOOL_PINNING.md](../../docs/TOOL_PINNING.md).

The file holds 25 accepted tools and 25 rejected tools. 25+25 = 50.

## Run

From the repository root, Python 3.8+ standard library only:

```sh
python3 -I -S vectors/tool-pin/run_vectors.py
python3 -I -S vectors/tool-pin/build_vectors.py
```

From this folder:

```sh
sha256sum -c SHA256SUMS.txt
```

A passing runner prints `tool-pin vectors: 50/50` and `RESULT=PASS`. `build_vectors.py` rewrites `tool_pin_vectors.json`. The new file should be byte-identical to the committed one.

`run_tool_pin.py` at the repository root is the 22 behavioral checks. These vectors are the compatibility set. They do not show that a deployed assistant is safe.

## What a match means

For an accepted case, canonicalizing `tool` yields `canonical`, and SHA-256 of those UTF-8 bytes is `sha256`. `equal_to` names a case with the same canonical text. `differs_from` names a case with a different hash.

For a rejected case, the tool is refused with `reason`. It is not hashed. A float, a number used as a version, a missing field, a value 33 levels down, and a canonical text over 65536 bytes are in that set.

TP-001 is the worked example. Its canonical text and SHA-256 are also in the doc linked above.
