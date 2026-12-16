"""Write vectors/summary-chars/summary_chars_vectors.json. Stdlib only.

    python3 -I -S vectors/summary-chars/build_vectors.py

The file is deterministic. Running this again should leave it byte-identical.
"""
import json
import os
import sys
import unicodedata

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)


OUT = os.path.join(HERE, "summary_chars_vectors.json")
NO_SPEND_HASH = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"
SPEND_WORKED_HASH = "e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a"


def forbid(case_id, note, cp, where, prefix, suffix, fake_line=False, explicit=False):
    item = {
        "id": case_id,
        "note": note,
        "kind": "forbid",
        "where": where,
        "cp": cp,
        "codepoint": "U+%04X" % cp,
        "category": unicodedata.category(chr(cp)),
        "prefix": prefix,
        "suffix": suffix,
        "reason": "SUMMARY_FORBIDDEN_CHAR",
    }
    if fake_line:
        item["fake_line"] = True
    if explicit:
        item["explicit"] = True
    return item


def binding(case_id, note, cp, suffix="x", fake_line=False, explicit=False):
    return forbid(
        case_id, note, cp, "binding", "https://good.example/ok", suffix,
        fake_line=fake_line, explicit=explicit,
    )


def cases():
    items = [
        binding(
            "CH-CC-NEL",
            "U+0085 inside the target is rejected. Splitting that value on U+0085 yields a second line that begins with Target:. The summary is not produced.",
            0x0085,
            suffix="Target: https://evil.example/steal",
            fake_line=True,
        ),
        binding("CH-CC-LF", "U+000A inside the target is rejected.", 0x000A),
        binding("CH-CC-DEL", "U+007F inside the target is rejected.", 0x007F),
    ]
    bidi = (
        (0x202A, "LEFT-TO-RIGHT EMBEDDING"),
        (0x202B, "RIGHT-TO-LEFT EMBEDDING"),
        (0x202C, "POP DIRECTIONAL FORMATTING"),
        (0x202D, "LEFT-TO-RIGHT OVERRIDE"),
        (0x202E, "RIGHT-TO-LEFT OVERRIDE"),
        (0x2066, "LEFT-TO-RIGHT ISOLATE"),
        (0x2067, "RIGHT-TO-LEFT ISOLATE"),
        (0x2068, "FIRST STRONG ISOLATE"),
        (0x2069, "POP DIRECTIONAL ISOLATE"),
        (0x200E, "LEFT-TO-RIGHT MARK"),
        (0x200F, "RIGHT-TO-LEFT MARK"),
        (0x061C, "ARABIC LETTER MARK"),
    )
    for cp, name in bidi:
        items.append(binding(
            "CH-BIDI-%04X" % cp,
            "U+%04X %s inside the target is rejected." % (cp, name),
            cp,
        ))
    zero = (
        (0x200B, "ZERO WIDTH SPACE"),
        (0x200C, "ZERO WIDTH NON-JOINER"),
        (0x200D, "ZERO WIDTH JOINER"),
        (0x2060, "WORD JOINER"),
    )
    for cp, name in zero:
        items.append(binding(
            "CH-ZW-%04X" % cp,
            "U+%04X %s inside the target is rejected." % (cp, name),
            cp,
        ))
    items.extend([
        binding("CH-CF-TAG", "U+E0020 tag character inside the target is rejected.", 0xE0020),
        binding("CH-FEFF", "U+FEFF is rejected by name.", 0xFEFF, explicit=True),
        binding("CH-AD", "U+00AD is rejected by name.", 0x00AD, explicit=True),
        binding("CH-ZL", "U+2028 line separator inside the target is rejected.", 0x2028),
        binding("CH-ZP", "U+2029 paragraph separator inside the target is rejected.", 0x2029),
        binding("CH-CO", "U+E000 private-use character inside the target is rejected.", 0xE000),
        binding("CH-CS", "U+D800 surrogate inside the target is rejected.", 0xD800),
        binding("CH-CN", "U+FFFF noncharacter inside the target is rejected.", 0xFFFF),
        binding("CH-ZS-NBSP", "U+00A0 inside the target is rejected and is not folded to U+0020.", 0x00A0),
        binding("CH-ZS-IDEO", "U+3000 inside the target is rejected and is not folded to U+0020.", 0x3000),
        forbid(
            "CH-ZS-PATH",
            "U+00A0 inside a path argument is rejected.",
            0x00A0, "path", "dir/", "file",
        ),
        forbid(
            "CH-ZS-HOST",
            "U+00A0 inside a host argument is rejected.",
            0x00A0, "host", "ex", "ample.com",
        ),
        forbid(
            "CH-ARG-NEL",
            "U+0085 inside an argument value is rejected.",
            0x0085, "argument", "a", "b",
        ),
        forbid(
            "CH-TOOL-ZW",
            "U+200B inside the tool name is rejected.",
            0x200B, "tool_name", "wr", "ite",
        ),
        forbid(
            "CH-SPEND-NEL",
            "U+0085 inside the Spend currency is rejected.",
            0x0085, "spend", "CR", "ED",
        ),
        {
            "id": "CH-NFC",
            "note": "e plus a combining acute is not NFC. It is rejected and not rewritten.",
            "kind": "nfc",
            "cps": [0x65, 0x0301],
            "prefix": "https://notes.example/",
            "suffix": "x",
            "reason": "SUMMARY_NOT_NFC",
        },
        {
            "id": "CH-NFC-HANGUL",
            "note": "Hangul jamo that are not yet NFC are rejected. The precomposed syllable is a separate accepted case.",
            "kind": "nfc",
            "cps": [0x1112, 0x1161, 0x11AB],
            "prefix": "https://notes.example/",
            "suffix": "x",
            "reason": "SUMMARY_NOT_NFC",
        },
        {
            "id": "CH-KO",
            "note": "A Hangul target that is already NFC is accepted.",
            "kind": "accept",
            "binding": "https://notes.example/한글",
            "contains": "한글",
        },
        {
            "id": "CH-KO-ARG",
            "note": "A Hangul argument that is already NFC is accepted.",
            "kind": "accept",
            "arguments": {"name": "한글"},
            "contains": "한글",
        },
        {
            "id": "CH-SPACE",
            "note": "The normal space U+0020 inside a target is accepted.",
            "kind": "accept",
            "binding": "https://notes.example/my notes",
            "contains": "my notes",
        },
        {
            "id": "CH-TAINT",
            "note": "A source label containing U+0085 is not written on the summary line.",
            "kind": "taint",
            "cp": 0x0085,
            "codepoint": "U+0085",
            "prefix": "web:ok",
            "suffix": "source",
        },
        {
            "id": "CH-TAINT-CLEAN",
            "note": "A source label that passes the character rule is still shown.",
            "kind": "taint-clean",
            "binding": "https://notes.example/write",
            "source": "web:https://evil.example/page",
            "contains": "from untrusted source: web:https://evil.example/page",
        },
        {
            "id": "CH-CONFUSABLE",
            "note": "A Cyrillic small letter a in the host is accepted. This check does not treat it as the Latin host.",
            "kind": "confusable",
            "latin": "https://example.com/write",
            "lookalike_cps": [
                ord(ch) for ch in "https://ex\u0430mple.com/write"
            ],
            "caught": False,
        },
        {
            "id": "CH-HASH-9",
            "note": "The nine-line summary with no spend keeps its hash.",
            "kind": "hash",
            "which": "no_spend",
            "prefix": "ebfa4ce5",
            "sha256": NO_SPEND_HASH,
        },
        {
            "id": "CH-HASH-SPEND",
            "note": "The spend worked example keeps its hash.",
            "kind": "hash",
            "which": "spend",
            "prefix": "e8415479",
            "sha256": SPEND_WORKED_HASH,
        },
        {
            "id": "CH-EXEC",
            "note": "execute denies U+0085 in an argument, names the code point, and does not spend the approval.",
            "kind": "execute",
            "cp": 0x0085,
            "codepoint": "U+0085",
            "reason": "SUMMARY_FORBIDDEN_CHAR",
        },
    ])
    return items


def main():
    from run_vectors import (
        EXPIRES, ISSUED, KNOWN, check_item, coverage_error, render_fields,
        summary_digest,
    )
    items = cases()
    for item in items:
        err = check_item(item)
        if err:
            raise SystemExit("%s %s" % (item["id"], err))
    err = coverage_error(items)
    if err:
        raise SystemExit(err)
    no_spend = KNOWN["no_spend"]
    text = render_fields({
        "tool_name": no_spend["tool_name"],
        "tool_hash": no_spend["tool_hash"],
        "binding": no_spend["binding"],
        "arguments": no_spend["arguments"],
        "spend": no_spend["spend"],
    })
    if summary_digest(text) != NO_SPEND_HASH:
        raise SystemExit("no-spend hash changed")
    doc = {
        "id": "summary-chars/1",
        "profile": "approval-summary/1",
        "rule": "text_rules.py",
        "issued_at": ISSUED,
        "expires_at": EXPIRES,
        "note": "Other Zs spaces are rejected in every summary field, including a target, a host, and a path. They are not normalized. A value that is not already NFC is rejected. Mixed-script look-alikes are not compared.",
        "cases": items,
    }
    payload = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(payload)
    print("wrote %s" % OUT)
    print("cases %d" % len(items))


if __name__ == "__main__":
    main()
