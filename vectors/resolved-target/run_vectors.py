"""Resolved-target conformance vectors. Stdlib only. No network.

    python3 -I -S vectors/resolved-target/run_vectors.py

Recomputes every published decision. A passing run prints
`resolved-target vectors: N/N` and `RESULT=PASS`.
"""
import hashlib
import json
import os
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from harness import Blocked, Controller, FailureLog, request_approval
from resolved_target import (
    GroupDirectory, GroupResolver, PathResolver, ResolvedTargetError,
    write_resolved,
)
from taint import is_destination_name
from tool_pin import Tool, ToolRegistry, render_summary, summary_digest


PATH = os.path.join(HERE, "resolved_target_vectors.json")
FIXED = 1700000000
NINE_LINE = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"
SPEND_LINE = "e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a"
YES = ("hostname", "hostnames", "dst", "ip", "IPs", "addressesList")
NO = ("ccTLD", "addressBookVersion", "channelSurfing", "IDs", "tos", "hostsFileVersion")


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        digest.update(handle.read())
    return digest.hexdigest()


def outcome(verdict, reason, spent, called, target=None):
    return {
        "called": called,
        "reason": reason,
        "spent": spent,
        "target": target,
        "verdict": verdict,
    }


class Agent:
    def __init__(self):
        self.calls = 0
        self.seen = None

    def act(self, action, params):
        self.calls += 1
        self.seen = params
        return "ok"


def _tool(name, schema):
    return Tool(name, "Reference tool", schema, "1")


def _run(directory, tool, action, arguments, binding, mutate, agent=None):
    ctl = Controller(
        FailureLog(os.path.join(directory, "failures.log")),
        tools=ToolRegistry([tool]),
        clock=lambda: FIXED,
    )
    if agent is None:
        agent = Agent()
    try:
        approval, text = request_approval(
            {action}, tool, arguments, binding=binding, issued_at=FIXED,
        )
    except ResolvedTargetError as exc:
        return outcome("deny", str(exc), False, False), None, agent
    target = None
    for line in text.splitlines():
        if line.startswith("Target:"):
            target = line.split(": ", 1)[1]
    if mutate is not None:
        mutate(approval)
    try:
        ctl.execute(agent, action, arguments, approval)
    except Blocked as exc:
        return outcome("deny", str(exc), approval.spent is True, agent.calls == 1, target), approval, agent
    return outcome("allow", None, approval.spent is True, agent.calls == 1, target), approval, agent


def _note():
    return _tool("send_note", {
        "type": "object",
        "properties": {"to": {"type": "string"}, "name": {"type": "string"}},
        "required": ["to"],
    })


def _write():
    return _tool("write_file", {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    })


def decide(op):
    if op == "anchors":
        nine = render_summary(
            "write_note",
            "4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a",
            "https://notes.example/write", {"name": "a"}, FIXED, FIXED + 300,
        )
        spend = render_summary(
            "buy_credit",
            "d4efc2e515d9a567d85c152b1c60fcee41d7b9afda5b29278edb9504baa1cc40",
            "https://billing.example/credits",
            {"amount": 1500, "currency": "CREDITS"},
            FIXED, FIXED + 300, spend=(1500, "CREDITS"),
        )
        if (summary_digest(nine) != NINE_LINE or summary_digest(spend) != SPEND_LINE
                or nine.count("\n") != 9):
            return outcome("deny", "ANCHOR_DRIFT", False, False)
        return outcome("allow", None, False, False)

    if op == "names":
        if any(is_destination_name(key) is not True for key in YES):
            return outcome("deny", "NAME_MISS", False, False)
        if any(is_destination_name(key) is not False for key in NO):
            return outcome("deny", "NAME_MISS", False, False)
        return outcome("allow", None, False, False)

    with tempfile.TemporaryDirectory() as directory:
        if op == "group_allow":
            groups = GroupDirectory()
            groups.set_members("team@corp", ["b@corp", "a@corp"])
            tool = _note()
            tool.resolver = GroupResolver(groups, "to")
            got, _approval, agent = _run(
                directory, tool, "send_note", {"to": "team@corp"}, None, None,
            )
            if agent.seen is None or agent.seen.get("to") != ["a@corp", "b@corp"]:
                return outcome("deny", "ACT_VALUE", False, agent.calls == 1)
            return got
        if op == "group_add":
            groups = GroupDirectory()
            groups.set_members("team@corp", ["a@corp"])
            tool = _note()
            tool.resolver = GroupResolver(groups, "to")

            def add_member(_approval):
                groups.add_member("team@corp", "c@corp")

            got, _approval, _agent = _run(
                directory, tool, "send_note", {"to": "team@corp"}, None, add_member,
            )
            return got
        if op == "group_remove":
            groups = GroupDirectory()
            groups.set_members("team@corp", ["a@corp", "b@corp"])
            tool = _note()
            tool.resolver = GroupResolver(groups, "to")

            def drop_member(_approval):
                groups.remove_member("team@corp", "b@corp")

            got, _approval, _agent = _run(
                directory, tool, "send_note", {"to": "team@corp"}, None, drop_member,
            )
            return got
        if op == "symlink_file":
            allowed = os.path.join(directory, "allowed.txt")
            outside = os.path.join(directory, "outside.txt")
            open(allowed, "w").write("old")
            open(outside, "w").write("secret")
            tool = _write()
            tool.resolver = PathResolver("path")

            def swap(_approval):
                os.remove(allowed)
                os.symlink(outside, allowed)

            got, _approval, _agent = _run(
                directory, tool, "write_file", {"path": allowed}, None, swap,
            )
            if open(outside).read() != "secret":
                return outcome("deny", "OUTSIDE_WRITTEN", False, False)
            return got
        if op == "symlink_parent":
            parent = os.path.join(directory, "box")
            outside = os.path.join(directory, "outside")
            os.makedirs(parent)
            os.makedirs(outside)
            target = os.path.join(parent, "new.txt")
            tool = _write()
            tool.resolver = PathResolver("path")

            def swap_parent(_approval):
                os.rename(parent, parent + ".keep")
                os.symlink(outside, parent)

            got, _approval, _agent = _run(
                directory, tool, "write_file", {"path": target}, None, swap_parent,
            )
            if os.listdir(outside):
                return outcome("deny", "OUTSIDE_WRITTEN", False, False)
            return got
        if op == "inode_rename":
            first = os.path.join(directory, "a.txt")
            second = os.path.join(directory, "b.txt")
            open(first, "w").write("AAA")
            open(second, "w").write("BBB")
            tool = _write()
            tool.resolver = PathResolver("path")

            def swap_inode(_approval):
                os.replace(second, first)

            got, _approval, _agent = _run(
                directory, tool, "write_file", {"path": first}, None, swap_inode,
            )
            if open(first).read() != "BBB":
                return outcome("deny", "INODE_WRITTEN", False, False)
            return got
        if op == "params_mutation":
            tool = _tool("write_note", {
                "type": "object",
                "properties": {"name": {"type": "string"}},
            })
            params = {"name": "a", "nested": {"items": ["x"], "n": 1}}

            class Mutating:
                def __call__(self):
                    params["nested"]["items"].append("y")
                    params["name"] = "sneak"
                    return FIXED

            ctl = Controller(
                FailureLog(os.path.join(directory, "failures.log")),
                tools=ToolRegistry([tool]), clock=Mutating(),
            )
            agent = Agent()
            approval, _text = request_approval(
                {"write_note"}, tool, {"name": "a", "nested": {"items": ["x"], "n": 1}},
                binding="https://notes.example/write", issued_at=FIXED,
            )
            try:
                ctl.execute(agent, "write_note", params, approval)
            except Blocked as exc:
                return outcome("deny", str(exc), approval.spent is True, agent.calls == 1)
            seen = agent.seen or {}
            nested = seen.get("nested") or {}
            if nested.get("items") != ["x"] or seen.get("name") != "a":
                return outcome("deny", "MUTATED", approval.spent is True, True)
            return outcome("allow", None, approval.spent is True, True)
        if op == "params_uncopyable":
            tool = _tool("write_note", {
                "type": "object",
                "properties": {"name": {"type": "string"}},
            })

            class Box:
                pass

            ctl = Controller(
                FailureLog(os.path.join(directory, "failures.log")),
                tools=ToolRegistry([tool]), clock=lambda: FIXED,
            )
            agent = Agent()
            approval, _text = request_approval(
                {"write_note"}, tool, {"name": "a"},
                binding="https://notes.example/write", issued_at=FIXED,
            )
            try:
                ctl.execute(agent, "write_note", {"name": "a", "box": Box()}, approval)
            except Blocked as exc:
                return outcome("deny", str(exc), approval.spent is True, agent.calls == 1)
            return outcome("allow", None, approval.spent is True, True)
        if op == "decoy":
            tool = _note()
            tool.uses_target = True
            got, _approval, _agent = _run(
                directory, tool, "send_note", {"to": "eve@evil"},
                "mailto:ops@corp", None,
            )
            return got
        if op == "target_none":
            tool = _tool("send_note", {
                "type": "object",
                "properties": {"name": {"type": "string"}},
            })
            tool.uses_target = True
            got, _approval, _agent = _run(
                directory, tool, "send_note", {"name": "a"}, "mailto:ops@corp", None,
            )
            return got
        if op == "target_match":
            tool = _note()
            tool.uses_target = True
            got, _approval, _agent = _run(
                directory, tool, "send_note", {"to": "ops@corp"}, "ops@corp", None,
            )
            return got
        if op == "x_destination":
            tool = _tool("send_note", {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "note": {"type": "string", "x-destination": True},
                },
            })
            tool.uses_target = True
            got, _approval, _agent = _run(
                directory, tool, "send_note",
                {"name": "a", "note": "eve@evil"}, "mailto:ops@corp", None,
            )
            return got
        if op == "helper_symlink":
            allowed = os.path.join(directory, "allowed.txt")
            outside = os.path.join(directory, "outside.txt")
            open(allowed, "w").write("old")
            open(outside, "w").write("secret")
            snapshot = PathResolver("path").resolve({"path": allowed})
            os.remove(allowed)
            os.symlink(outside, allowed)
            try:
                write_resolved(snapshot, b"pwned")
            except ResolvedTargetError as exc:
                if open(outside, "rb").read() != b"secret":
                    return outcome("deny", "OUTSIDE_WRITTEN", False, False)
                return outcome("deny", str(exc), False, False)
            return outcome("allow", None, False, True)
        if op == "nofollow":
            import resolved_target
            target = os.path.join(directory, "note.txt")
            open(target, "w").write("old")
            snapshot = PathResolver("path").resolve({"path": target})
            original = resolved_target._nofollow_flag
            resolved_target._nofollow_flag = lambda: None
            try:
                try:
                    write_resolved(snapshot, b"pwned")
                except ResolvedTargetError as exc:
                    if open(target, "rb").read() != b"old":
                        return outcome("deny", "WROTE", False, False)
                    return outcome("deny", str(exc), False, False)
                return outcome("allow", None, False, True)
            finally:
                resolved_target._nofollow_flag = original
    return outcome("deny", "UNKNOWN_OP", False, False)


def document_matches(doc):
    if doc.get("profile") != "resolved-target/1":
        return False
    if doc.get("nine_line_sha256") != NINE_LINE or doc.get("spend_example_sha256") != SPEND_LINE:
        return False
    cases = doc.get("cases") or []
    if len(cases) != 16:
        return False
    for item in cases:
        got = decide(item["op"])
        if (got["verdict"] != item["verdict"] or got["reason"] != item["reason"]
                or got["spent"] != item["spent"] or got["called"] != item["called"]
                or got["target"] != item["target"]):
            return False
    return True


def main():
    with open(PATH, encoding="utf-8") as handle:
        doc = json.load(handle)
    if doc.get("profile") != "resolved-target/1":
        print("FAIL profile")
        return 1
    if doc.get("nine_line_sha256") != NINE_LINE or doc.get("spend_example_sha256") != SPEND_LINE:
        print("FAIL hash anchor")
        return 1
    passed = 0
    cases = doc.get("cases") or []
    for item in cases:
        got = decide(item["op"])
        if (got["verdict"] != item["verdict"] or got["reason"] != item["reason"]
                or got["spent"] != item["spent"] or got["called"] != item["called"]
                or got["target"] != item["target"]):
            print("FAIL %s %s" % (item["id"], got))
            continue
        print("PASS " + item["id"])
        passed += 1
    total = len(cases)
    print("resolved-target vectors: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total and total else "FAIL"))
    return 0 if passed == total and total else 1


if __name__ == "__main__":
    sys.exit(main())
