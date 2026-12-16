"""Recompute tool-pin/1 vectors. Stdlib only.

    python3 -I -S vectors/tool-pin/run_vectors.py

Another implementation can read tool_pin_vectors.json and check the same
canonical text and SHA-256. This runner checks the reference against that file.
"""
import hashlib
import json
import os
import sys

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from tool_pin import ToolPinError, canonical_text, tool_digest


HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(HERE, "tool_pin_vectors.json")


def fail(message):
    print("FAIL " + message)
    return False


def check_case(item, by_id):
    case_id = item["id"]
    try:
        text = canonical_text(item["tool"])
        digest = tool_digest(item["tool"])
    except ToolPinError as exc:
        return fail("%s raised %s" % (case_id, exc.reason))
    if text != item["canonical"]:
        return fail("%s canonical mismatch" % case_id)
    hashed = hashlib.sha256(item["canonical"].encode("utf-8")).hexdigest()
    if hashed != item["sha256"] or digest != item["sha256"]:
        return fail("%s sha256 mismatch" % case_id)
    if len(item["sha256"]) != 64 or item["sha256"] != item["sha256"].lower():
        return fail("%s hash is not 64 lowercase hex characters" % case_id)
    again = json.dumps(
        json.loads(text),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    if again != text:
        return fail("%s canonical text is not compact sorted JSON" % case_id)
    loaded = json.loads(text)
    if set(loaded) != {"description", "input_schema", "name", "version"}:
        return fail("%s canonical object does not have the four fields" % case_id)
    if "equal_to" in item and by_id[item["equal_to"]]["sha256"] != item["sha256"]:
        return fail("%s does not match %s" % (case_id, item["equal_to"]))
    if "equal_to" in item and by_id[item["equal_to"]]["canonical"] != item["canonical"]:
        return fail("%s canonical does not match %s" % (case_id, item["equal_to"]))
    if "differs_from" in item and by_id[item["differs_from"]]["sha256"] == item["sha256"]:
        return fail("%s unexpectedly matches %s" % (case_id, item["differs_from"]))
    if not structural(case_id, text, loaded):
        return False
    print("PASS " + case_id)
    return True


def structural(case_id, text, loaded):
    if case_id == "TP-007":
        if "é" not in text or "\\u00e9" in text:
            return fail("TP-007 escaped café")
    if case_id == "TP-008":
        props = list(loaded["input_schema"]["properties"])
        if props != ["10", "2"]:
            return fail("TP-008 sorted digit keys numerically: %s" % props)
    if case_id == "TP-010":
        if loaded["input_schema"]["required"] != ["text", "name"]:
            return fail("TP-010 array sequence was rewritten")
    if case_id == "TP-011":
        schema = loaded["input_schema"]
        if schema.get("additionalProperties") is not False or schema.get("maxLength") != 80:
            return fail("TP-011 changed a boolean or an integer")
        if "false" not in text or "80" not in text:
            return fail("TP-011 canonical lost false or 80")
    if case_id == "TP-012":
        if "\\/" in text or "^a/b$" not in text:
            return fail("TP-012 escaped a solidus")
    if case_id == "TP-013":
        if loaded["description"] != 'say "hi"' or '\\"' not in text:
            return fail("TP-013 quotation mark was not escaped")
    if case_id == "TP-015":
        if loaded["description"] != "line1\nline2" or "line1\\nline2" not in text:
            return fail("TP-015 newline was not escaped")
    if case_id == "TP-016":
        if text.index("\uffff") > text.index("\U0001F4A1"):
            return fail("TP-016 sorted keys by UTF-16 code units")
    return True


def check_rejected(item):
    case_id = item["id"]
    try:
        tool_digest(item["tool"])
    except ToolPinError as exc:
        if exc.reason != item["reason"]:
            return fail("%s reason %s" % (case_id, exc.reason))
        print("PASS " + case_id)
        return True
    return fail("%s was accepted" % case_id)


def main():
    with open(PATH, encoding="utf-8") as handle:
        doc = json.load(handle)
    if doc.get("id") != "tool-pin/1":
        print("FAIL profile id")
        return 1
    by_id = {item["id"]: item for item in doc["cases"]}
    passed = 0
    total = 0
    for item in doc["cases"]:
        total += 1
        passed += int(check_case(item, by_id))
    for item in doc["rejected"]:
        total += 1
        passed += int(check_rejected(item))
    print("tool-pin vectors: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
