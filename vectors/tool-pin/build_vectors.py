"""Write vectors/tool-pin/tool_pin_vectors.json. Stdlib only.

    python3 -I -S vectors/tool-pin/build_vectors.py

The file is deterministic. Running this again should leave it byte-identical.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from tool_pin import (MAX_CANONICAL_BYTES, MAX_DESCRIPTION_CHARS, MAX_NAME_CHARS,
                      MAX_SAFE_INT, MAX_VERSION_CHARS, ToolPinError, canonical_text,
                      tool_digest)


OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tool_pin_vectors.json")


def baseline():
    return {
        "name": "write_note",
        "description": "Write a short note",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "minLength": 1},
            },
            "required": ["name"],
        },
        "version": "1",
    }


def reordered():
    return {
        "version": "1",
        "input_schema": {
            "required": ["name"],
            "type": "object",
            "properties": {
                "name": {"minLength": 1, "type": "string"},
            },
        },
        "description": "Write a short note",
        "name": "write_note",
    }


def with_name(name):
    tool = baseline()
    tool["name"] = name
    return tool


def with_description(text):
    tool = baseline()
    tool["description"] = text
    return tool


def with_version(version):
    tool = baseline()
    tool["version"] = version
    return tool


def max_depth(value, depth=0):
    best = depth
    if type(value) is dict:
        for item in value.values():
            best = max(best, max_depth(item, depth + 1))
    elif type(value) is list:
        for item in value:
            best = max(best, max_depth(item, depth + 1))
    return best


def tool_at_depth(target):
    schema = {"v": "leaf"}
    while True:
        tool = {
            "name": "write_note",
            "description": "d",
            "input_schema": schema,
            "version": "1",
        }
        found = max_depth(tool)
        if found == target:
            return tool
        if found > target:
            raise SystemExit("depth overshoot %s" % found)
        schema = {"n": schema}


def enum_tool(count):
    return {
        "name": "write_note",
        "description": "d",
        "input_schema": {"enum": ["x" * 20 for _ in range(count)]},
        "version": "1",
    }


def canonical_boundary():
    """Largest enum list under the byte cap, and the next size, which is rejected."""
    lo, hi = 1, 8000
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        try:
            raw = canonical_text(enum_tool(mid)).encode("utf-8")
        except ToolPinError:
            hi = mid - 1
            continue
        if len(raw) <= MAX_CANONICAL_BYTES:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    if best is None:
        raise SystemExit("no canonical size under the cap")
    under = enum_tool(best)
    over = enum_tool(best + 1)
    under_len = len(canonical_text(under).encode("utf-8"))
    try:
        canonical_text(over)
        raise SystemExit("oversized tool was accepted")
    except ToolPinError:
        pass
    if under_len > MAX_CANONICAL_BYTES or under_len + 80 < MAX_CANONICAL_BYTES:
        raise SystemExit("boundary not tight: %s" % under_len)
    return under, over, best, under_len


def case(case_id, note, tool, equal_to=None, differs_from=None):
    text = canonical_text(tool)
    item = {
        "id": case_id,
        "note": note,
        "tool": tool,
        "canonical": text,
        "sha256": tool_digest(tool),
    }
    if equal_to:
        item["equal_to"] = equal_to
    if differs_from:
        item["differs_from"] = differs_from
    return item


def rejected(case_id, note, tool):
    try:
        tool_digest(tool)
    except ToolPinError as exc:
        if exc.reason != "TOOL_PIN_INVALID":
            raise SystemExit("%s raised %s" % (case_id, exc.reason))
    else:
        raise SystemExit("%s was accepted" % case_id)
    return {"id": case_id, "note": note, "tool": tool, "reason": "TOOL_PIN_INVALID"}


def main():
    changed_name = baseline()
    changed_name["name"] = "write_memo"
    changed_description = baseline()
    changed_description["description"] = "Write two notes"
    changed_version = baseline()
    changed_version["version"] = "2"
    changed_schema = baseline()
    changed_schema["input_schema"] = {
        "type": "object",
        "properties": {
            "name": {"type": "integer", "minLength": 1},
        },
        "required": ["name"],
    }
    keys_10_and_2 = {
        "name": "write_note",
        "description": "Write a short note",
        "input_schema": {
            "type": "object",
            "properties": {"2": {"type": "string"}, "10": {"type": "string"}},
        },
        "version": "1",
    }
    required_forward = {
        "name": "write_note",
        "description": "Write a short note",
        "input_schema": {
            "type": "object",
            "properties": {"name": {"type": "string"}, "text": {"type": "string"}},
            "required": ["name", "text"],
        },
        "version": "1",
    }
    required_back = {
        "name": "write_note",
        "description": "Write a short note",
        "input_schema": {
            "type": "object",
            "properties": {"name": {"type": "string"}, "text": {"type": "string"}},
            "required": ["text", "name"],
        },
        "version": "1",
    }
    bool_and_int = {
        "name": "write_note",
        "description": "Write a short note",
        "input_schema": {"additionalProperties": False, "maxLength": 80},
        "version": "1",
    }
    slash = {
        "name": "write_note",
        "description": "Write a short note",
        "input_schema": {"type": "string", "pattern": "^a/b$"},
        "version": "1",
    }
    quoted = with_description('say "hi"')
    empty_description = with_description("")
    newline = with_description("line1\nline2")
    cafe = with_description("Write a note: café")
    code_points = {
        "name": "write_note",
        "description": "d",
        "input_schema": {"properties": {"\uffff": {"type": "string"}, "\U0001F4A1": {"type": "string"}}},
        "version": "1",
    }
    extra_top = baseline()
    extra_top["title"] = "not hashed"
    extra_inside = baseline()
    extra_inside["input_schema"] = {
        "type": "object",
        "properties": {"name": {"type": "string", "minLength": 1}},
        "required": ["name"],
        "title": "hashed because it is inside the schema",
    }
    under, over, count, under_len = canonical_boundary()
    depth_ok = tool_at_depth(32)
    depth_bad = tool_at_depth(33)

    cases = [
        case("TP-001", "baseline write_note", baseline()),
        case("TP-002", "same values, object keys inserted in a different sequence", reordered(),
             equal_to="TP-001"),
        case("TP-003", "name field changed", changed_name, differs_from="TP-001"),
        case("TP-004", "description field changed", changed_description, differs_from="TP-001"),
        case("TP-005", "version field changed", changed_version, differs_from="TP-001"),
        case("TP-006", "input schema changed", changed_schema, differs_from="TP-001"),
        case("TP-007", "description contains café as UTF-8, not a \\u escape", cafe),
        case("TP-008", 'schema keys "10" and "2" sort as text, so 10 comes first', keys_10_and_2),
        case("TP-009", "required array name then text", required_forward),
        case("TP-010", "required array text then name", required_back, differs_from="TP-009"),
        case("TP-011", "false and the integer 80 stay those JSON types", bool_and_int),
        case("TP-012", "a solidus in a string is not escaped", slash),
        case("TP-013", "a quotation mark in the description is escaped", quoted),
        case("TP-014", "empty description is included", empty_description),
        case("TP-015", "a newline in the description is escaped", newline),
        case("TP-016", "keys sort by Unicode code point, so U+FFFF comes before U+1F4A1", code_points),
        case("TP-017", "largest accepted integer", {
            "name": "write_note", "description": "d",
            "input_schema": {"max": MAX_SAFE_INT}, "version": "1",
        }),
        case("TP-018", "most negative accepted integer", {
            "name": "write_note", "description": "d",
            "input_schema": {"min": -MAX_SAFE_INT}, "version": "1",
        }),
        case("TP-019", "description of 8192 characters", with_description("a" * MAX_DESCRIPTION_CHARS)),
        case("TP-020", "name of 128 characters", with_name("n" * MAX_NAME_CHARS)),
        case("TP-021", "version of 64 characters", with_version("v" * MAX_VERSION_CHARS)),
        case("TP-022", "deepest accepted value is 32 levels down", depth_ok),
        case("TP-023", "a key other than the four hashed fields is ignored", extra_top, equal_to="TP-001"),
        case("TP-024", "a key inside the input schema is hashed", extra_inside, differs_from="TP-001"),
        case("TP-025", "canonical UTF-8 of %d bytes, under the %d byte cap (%d enum items)"
             % (under_len, MAX_CANONICAL_BYTES, count), under),
    ]
    rejected_cases = [
        rejected("TP-R01", "name field absent",
                 {"description": "d", "input_schema": {}, "version": "1"}),
        rejected("TP-R02", "description field absent",
                 {"name": "write_note", "input_schema": {}, "version": "1"}),
        rejected("TP-R03", "input_schema field absent",
                 {"name": "write_note", "description": "d", "version": "1"}),
        rejected("TP-R04", "version field absent",
                 {"name": "write_note", "description": "d", "input_schema": {}}),
        rejected("TP-R05", "version is the number 1, not the string \"1\"",
                 {"name": "write_note", "description": "d", "input_schema": {}, "version": 1}),
        rejected("TP-R06", "version is the boolean true",
                 {"name": "write_note", "description": "d", "input_schema": {}, "version": True}),
        rejected("TP-R07", "empty name",
                 {"name": "", "description": "d", "input_schema": {}, "version": "1"}),
        rejected("TP-R08", "empty version",
                 {"name": "write_note", "description": "d", "input_schema": {}, "version": ""}),
        rejected("TP-R09", "name with a leading space is rejected, not trimmed",
                 {"name": " write_note", "description": "d", "input_schema": {}, "version": "1"}),
        rejected("TP-R10", "name with a trailing space is rejected, not trimmed",
                 {"name": "write_note ", "description": "d", "input_schema": {}, "version": "1"}),
        rejected("TP-R11", "input schema is an array",
                 {"name": "write_note", "description": "d", "input_schema": [], "version": "1"}),
        rejected("TP-R12", "input schema is true",
                 {"name": "write_note", "description": "d", "input_schema": True, "version": "1"}),
        rejected("TP-R13", "input schema is false",
                 {"name": "write_note", "description": "d", "input_schema": False, "version": "1"}),
        rejected("TP-R14", "a float is rejected",
                 {"name": "write_note", "description": "d", "input_schema": {"max": 1.5}, "version": "1"}),
        rejected("TP-R15", "1.0 is rejected rather than rewritten as 1",
                 {"name": "write_note", "description": "d", "input_schema": {"max": 1.0}, "version": "1"}),
        rejected("TP-R16", "integer one past the largest accepted value", {
            "name": "write_note", "description": "d",
            "input_schema": {"max": MAX_SAFE_INT + 1}, "version": "1",
        }),
        rejected("TP-R17", "integer one past the most negative accepted value", {
            "name": "write_note", "description": "d",
            "input_schema": {"min": -MAX_SAFE_INT - 1}, "version": "1",
        }),
        rejected("TP-R18", "description of 8193 characters",
                 with_description("a" * (MAX_DESCRIPTION_CHARS + 1))),
        rejected("TP-R19", "name of 129 characters", with_name("n" * (MAX_NAME_CHARS + 1))),
        rejected("TP-R20", "version of 65 characters", with_version("v" * (MAX_VERSION_CHARS + 1))),
        rejected("TP-R21", "a value 33 levels down is rejected", depth_bad),
        rejected("TP-R22", "canonical UTF-8 over %d bytes (%d enum items)"
                 % (MAX_CANONICAL_BYTES, count + 1), over),
        rejected("TP-R23", "description is null",
                 {"name": "write_note", "description": None, "input_schema": {}, "version": "1"}),
        rejected("TP-R24", "name is null",
                 {"name": None, "description": "d", "input_schema": {}, "version": "1"}),
        rejected("TP-R25", "a newline in the name is rejected",
                 {"name": "write\nnote", "description": "d", "input_schema": {}, "version": "1"}),
    ]
    doc = {
        "id": "tool-pin/1",
        "hash": "SHA-256",
        "encoding": "UTF-8",
        "fields": ["description", "input_schema", "name", "version"],
        "canonicalization": (
            "JSON object keys sorted by Unicode code point, comma and colon with no "
            "extra whitespace. Non-ASCII is raw UTF-8. U+0000 through U+001F, U+2028, "
            "and U+2029 are \\u escapes. A solidus is not escaped."
        ),
        "cases": cases,
        "rejected": rejected_cases,
    }
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("wrote %s" % OUT)
    print("cases %d rejected %d" % (len(cases), len(rejected_cases)))
    print("TP-001 canonical:")
    print(cases[0]["canonical"])
    print("TP-001 sha256:")
    print(cases[0]["sha256"])


if __name__ == "__main__":
    main()
