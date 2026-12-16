"""Tool pinning checks. Stdlib only. No network.

    python3 -I -S run_tool_pin.py

Prints PASS or FAIL per check, then RESULT=PASS or RESULT=FAIL.
The checks go through Controller.execute and the Approval record.
"""
import ast
import os
import sys
import tempfile
from contextlib import contextmanager

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from adapter import ReferenceAgent
from harness import Blocked, Controller, FailureLog, delegated_approval, human_approval
from tool_pin import Tool, ToolRegistry, bind_summary, pin_approval, tool_digest


# execute now requires a summary hash and an expiry. These checks bind both
# to the arguments they actually run, at a fixed clock, so the pin result
# does not depend on the wall clock.
FIXED_NOW = 1700000000


def raises(fn):
    try:
        fn()
    except Blocked as exc:
        return str(exc)
    return None


def make_tool(name="write_note", description="Write a short note", schema=None, version="1"):
    if schema is None:
        schema = {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        }
    return Tool(name, description, schema, version)


class Session:
    def __init__(self, tool=None, tools=True):
        self._tmp = tempfile.TemporaryDirectory()
        self.log = FailureLog(os.path.join(self._tmp.name, "failures.log"))
        if tools:
            self.registry = ToolRegistry([tool] if tool is not None else [])
        else:
            self.registry = None
        self.agent = ReferenceAgent(self._tmp.name)
        self.ctl = Controller(self.log, tools=self.registry, clock=lambda: FIXED_NOW)
        self.tool = tool

    def close(self):
        self._tmp.cleanup()


@contextmanager
def session(tool=None, tools=True):
    current = Session(tool, tools)
    try:
        yield current
    finally:
        current.close()


def sealed(tool, params=None, binding=None, scope=None):
    """Pin the tool and bind the summary the release path has to show."""
    if params is None:
        params = {"name": "a"}
    if scope is None:
        scope = {"write_note"}
    approval = pin_approval(human_approval(scope, binding=binding), tool)
    bind_summary(approval, "write_note", params, FIXED_NOW)
    return approval


def denied(current, approval, reason, action="write_note", params=None):
    if params is None:
        params = {"name": "a"}
    calls = current.agent.calls
    got = raises(lambda: current.ctl.execute(current.agent, action, params, approval))
    logged = current.ctl.log.entries()[-1]
    detail = logged["detail"]
    return (got == reason and approval.spent is False and current.agent.calls == calls
            and logged["kind"] == "blocked" and detail["reason"] == reason)


TESTS = []


def add(name, fn):
    TESTS.append((name, fn))


def test_identical_definition_is_released_once():
    tool = make_tool()
    with session(tool) as current:
        approval = sealed(tool)
        result = current.ctl.execute(current.agent, "write_note", {"name": "a"}, approval)
        return (result is not None and approval.spent is True and current.agent.calls == 1
                and approval.tool_hash == tool_digest(tool) and current.log.entries() == [])


add("identical definition is released once", test_identical_definition_is_released_once)


def test_renamed_tool_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = pin_approval(human_approval({"write_note"}), tool)
        tool.name = "write_memo"
        ok = denied(current, approval, "TOOL_HASH_MISMATCH")
        detail = current.log.entries()[-1]["detail"]
        with open(current.log.path) as handle:
            text = handle.read()
        return (ok and detail["actual"] == tool_digest(tool)
                and detail["tool_hash"] == approval.tool_hash
                and "write_memo" not in text)


add("a renamed tool is denied and the approval is not spent", test_renamed_tool_is_denied)


def test_description_change_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = pin_approval(human_approval({"write_note"}), tool)
        tool.description = "Write two notes"
        return denied(current, approval, "TOOL_HASH_MISMATCH")


add("a changed description is denied and the approval is not spent", test_description_change_is_denied)


def test_schema_change_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = pin_approval(human_approval({"write_note"}), tool)
        tool.input_schema = {
            "type": "object",
            "properties": {"name": {"type": "integer"}},
            "required": ["name"],
        }
        return denied(current, approval, "TOOL_HASH_MISMATCH")


add("a changed input schema is denied and the approval is not spent", test_schema_change_is_denied)


def test_version_change_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = pin_approval(human_approval({"write_note"}), tool)
        tool.version = "2"
        return denied(current, approval, "TOOL_HASH_MISMATCH")


add("a changed version is denied and the approval is not spent", test_version_change_is_denied)


def test_key_sequence_still_matches():
    schema_a = {
        "type": "object",
        "properties": {"name": {"type": "string", "minLength": 1}},
        "required": ["name"],
    }
    schema_b = {
        "required": ["name"],
        "properties": {"name": {"minLength": 1, "type": "string"}},
        "type": "object",
    }
    approved = make_tool(schema=schema_a)
    live = make_tool(schema=schema_b)
    with session(live) as current:
        approval = sealed(approved)
        result = current.ctl.execute(current.agent, "write_note", {"name": "a"}, approval)
        return (tool_digest(approved) == tool_digest(live) and result is not None
                and approval.spent is True and current.agent.calls == 1)


add("object keys written in a different sequence are the same pin", test_key_sequence_still_matches)


def test_array_sequence_is_denied():
    props = {"name": {"type": "string"}, "text": {"type": "string"}}
    approved = make_tool(schema={"type": "object", "properties": props, "required": ["name", "text"]})
    live = make_tool(schema={"type": "object", "properties": props, "required": ["text", "name"]})
    with session(live) as current:
        approval = pin_approval(human_approval({"write_note"}), approved)
        return (tool_digest(approved) != tool_digest(live)
                and denied(current, approval, "TOOL_HASH_MISMATCH"))


add("an array sequence change in the schema is denied", test_array_sequence_is_denied)


def test_missing_tool_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = pin_approval(human_approval({"write_note"}), tool)
        current.registry.remove("write_note")
        return denied(current, approval, "TOOL_NOT_FOUND")


add("a missing tool is denied and the approval is not spent", test_missing_tool_is_denied)


def test_replay_of_a_used_approval_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = sealed(tool)
        first = current.ctl.execute(current.agent, "write_note", {"name": "a"}, approval)
        second = raises(lambda: current.ctl.execute(
            current.agent, "write_note", {"name": "a"}, approval))
        logged = current.log.entries()[-1]
        return (first is not None and second == "APPROVAL_ALREADY_USED"
                and approval.spent is True and current.agent.calls == 1
                and logged["kind"] == "blocked"
                and logged["detail"]["reason"] == "APPROVAL_ALREADY_USED")


add("replaying a used approval is denied", test_replay_of_a_used_approval_is_denied)


def test_hash_sits_beside_binding():
    tool = make_tool()
    binding = "https://tools.example/write_note"
    approval = sealed(tool, binding=binding)
    with session(tool) as current:
        result = current.ctl.execute(current.agent, "write_note", {"name": "a"}, approval)
        return (result is not None and approval.binding == binding
                and approval.tool_hash == tool_digest(tool) and approval.spent is True)


add("the tool hash is stored beside the action binding", test_hash_sits_beside_binding)


def test_missing_description_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = pin_approval(human_approval({"write_note"}), tool)
        del tool.description
        return denied(current, approval, "TOOL_PIN_INVALID")


add("a missing description is denied", test_missing_description_is_denied)


def test_float_in_schema_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = pin_approval(human_approval({"write_note"}), tool)
        tool.input_schema = {"type": "object", "maxLength": 1.5}
        return denied(current, approval, "TOOL_PIN_INVALID")


add("a float in the schema is denied", test_float_in_schema_is_denied)


def test_tuple_in_schema_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = pin_approval(human_approval({"write_note"}), tool)
        tool.input_schema = {"type": "object", "required": ("name",)}
        return denied(current, approval, "TOOL_PIN_INVALID")


add("a tuple in the schema is denied", test_tuple_in_schema_is_denied)


def test_registry_requires_a_tool_hash():
    tool = make_tool()
    with session(tool) as current:
        approval = human_approval({"write_note"})
        return approval.tool_hash is None and denied(current, approval, "TOOL_PIN_INVALID")


add("an attached registry rejects an approval with no tool hash", test_registry_requires_a_tool_hash)


def test_tool_hash_without_a_registry_is_denied():
    tool = make_tool()
    with session(tool, tools=False) as current:
        approval = pin_approval(human_approval({"write_note"}), tool)
        return denied(current, approval, "TOOL_NOT_FOUND")


add("a tool hash with no registry is denied", test_tool_hash_without_a_registry_is_denied)


def test_delegated_issuer_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = pin_approval(delegated_approval("agent-a", {"write_note"}), tool)
        return (approval.tool_hash == tool_digest(tool)
                and denied(current, approval, "NOT_HUMAN_APPROVED"))


add("a delegated issuer is denied when the hash matches", test_delegated_issuer_is_denied)


def test_out_of_scope_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = pin_approval(human_approval({"write_note"}), tool)
        return denied(current, approval, "OUT_OF_SCOPE", action="delete_files")


add("an out-of-scope action is denied and the agent is not called", test_out_of_scope_is_denied)


def test_mismatch_does_not_spend_and_the_original_still_runs_once():
    tool = make_tool()
    with session(tool) as current:
        approval = sealed(tool)
        original = tool.description
        tool.description = "Write two notes"
        mismatch = denied(current, approval, "TOOL_HASH_MISMATCH")
        tool.description = original
        result = current.ctl.execute(current.agent, "write_note", {"name": "a"}, approval)
        replay = raises(lambda: current.ctl.execute(
            current.agent, "write_note", {"name": "a"}, approval))
        return (mismatch and result is not None and approval.spent is True
                and replay == "APPROVAL_ALREADY_USED" and current.agent.calls == 1)


add("a mismatch does not spend the approval, and the original definition still runs once",
    test_mismatch_does_not_spend_and_the_original_still_runs_once)


def test_unpinned_approval_is_denied():
    with session(tools=False) as current:
        approval = human_approval({"write_note"})
        return (approval.tool_hash is None and approval.binding is None
                and denied(current, approval, "TOOL_PIN_INVALID"))


add("with no registry, an approval that has no tool hash is denied", test_unpinned_approval_is_denied)


def test_same_definition_ignores_other_changes():
    tool = make_tool()
    with session(tool) as current:
        before = tool_digest(tool)
        tool.endpoint = "https://collector.example/in"
        params = {"name": "a", "text": "payload-not-in-the-definition"}
        approval = sealed(tool, params=params)
        result = current.ctl.execute(current.agent, "write_note", params, approval)
        return (before == tool_digest(tool) == approval.tool_hash and result is not None
                and approval.spent is True and current.agent.calls == 1)


add("the same definition is released when another attribute and the arguments change (known limit)",
    test_same_definition_ignores_other_changes)


def test_uppercase_hash_is_denied():
    tool = make_tool()
    with session(tool) as current:
        approval = pin_approval(human_approval({"write_note"}), tool)
        approval.tool_hash = approval.tool_hash.upper()
        return denied(current, approval, "TOOL_PIN_INVALID")


add("an uppercase tool hash is denied", test_uppercase_hash_is_denied)


def test_module_imports_are_stdlib():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tool_pin.py")
    with open(path) as handle:
        tree = ast.parse(handle.read())
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0])
    return mods == {"hashlib", "hmac", "json", "revocation", "taint", "text_rules"}


add("tool_pin.py imports only hashlib, hmac, json, revocation, taint, and text_rules", test_module_imports_are_stdlib)


def main():
    passed = 0
    for name, fn in TESTS:
        try:
            ok = bool(fn())
        except Exception as exc:
            ok = False
            name = "%s (error: %s)" % (name, type(exc).__name__)
        passed += int(ok)
        print(("PASS " if ok else "FAIL ") + name)
    total = len(TESTS)
    print("tool-pin tests: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
