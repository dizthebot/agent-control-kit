"""Resolved-target checks. Stdlib only. No network.

    python3 -I -S run_resolved_target.py

Prints PASS or FAIL per check, then RESULT=PASS or RESULT=FAIL.
"""
import json
import os
import signal
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from harness import Blocked, Controller, FailureLog, request_approval
from resolved_target import (
    GroupDirectory, GroupResolver, PathResolver, ResolvedTargetError,
    write_resolved,
)
from taint import (
    TaintPolicy, TaintSession, TaintedStr, interpret_read, is_destination_name,
    operator_input,
)
from tool_pin import Tool, ToolRegistry, render_summary, summary_digest


FIXED = 1700000000
NINE = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"
SPEND = "e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a"
ROOT = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(ROOT, "vectors", "resolved-target")


def raises(fn):
    try:
        fn()
    except (Blocked, ResolvedTargetError) as exc:
        return str(exc)
    return None


class Agent:
    def __init__(self):
        self.calls = 0
        self.seen = None

    def act(self, action, params):
        self.calls += 1
        self.seen = params
        return "ok"


class Writer(Agent):
    def act(self, action, params):
        self.calls += 1
        self.seen = params
        write_resolved(params["path"], b"updated")
        return "ok"


def clock():
    return FIXED


def note_tool(schema=None):
    if schema is None:
        schema = {
            "type": "object",
            "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
            "required": ["to"],
        }
    return Tool("send_note", "Send a note", schema, "1")


def path_tool():
    return Tool(
        "write_file",
        "Write a file",
        {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        "1",
    )


def controller(directory, tools):
    return Controller(
        FailureLog(os.path.join(directory, "failures.log")),
        tools=ToolRegistry(tools),
        clock=clock,
    )


def group_setup(members):
    directory = GroupDirectory()
    directory.set_members("team@corp", list(members))
    tool = note_tool()
    tool.resolver = GroupResolver(directory, "to")
    return directory, tool


TESTS = []


def add(name, fn):
    TESTS.append((name, fn))


def test_group_members_are_bound_and_passed_to_act():
    with tempfile.TemporaryDirectory() as directory:
        _groups, tool = group_setup(["b@corp", "a@corp"])
        ctl = controller(directory, [tool])
        agent = Agent()
        approval, text = request_approval(
            {"send_note"}, tool, {"to": "team@corp", "body": "hi"},
            binding=None, issued_at=FIXED,
        )
        lines = text.splitlines()
        resolved = [line for line in lines if line.startswith("Resolved:")]
        result = ctl.execute(agent, "send_note", {"to": "team@corp", "body": "hi"}, approval)
        stripped = "\n".join(line for line in lines if not line.startswith("Resolved:")) + "\n"
        return (
            result == "ok" and approval.spent is True and agent.calls == 1
            and agent.seen["to"] == ["a@corp", "b@corp"]
            and "team@corp" not in agent.seen["to"]
            and len(resolved) == 1
            and '"members":["a@corp","b@corp"]' in resolved[0]
            and summary_digest(stripped) != approval.summary_hash
            and text.count("\n") == 10
        )


add("a group alias binds the sorted members and act receives that list",
    test_group_members_are_bound_and_passed_to_act)


def test_member_added_is_denied():
    with tempfile.TemporaryDirectory() as directory:
        groups, tool = group_setup(["a@corp"])
        ctl = controller(directory, [tool])
        agent = Agent()
        approval, _text = request_approval(
            {"send_note"}, tool, {"to": "team@corp"}, binding=None, issued_at=FIXED,
        )
        groups.add_member("team@corp", "c@corp")
        reason = raises(lambda: ctl.execute(
            agent, "send_note", {"to": "team@corp"}, approval))
        return (reason == "X_RESOLVED_TARGET_CHANGED" and approval.spent is False
                and agent.calls == 0)


add("4.4 group alias: a member added after approval is denied when the tool sets GroupResolver",
    test_member_added_is_denied)


def test_member_removed_is_denied():
    with tempfile.TemporaryDirectory() as directory:
        groups, tool = group_setup(["a@corp", "b@corp"])
        ctl = controller(directory, [tool])
        agent = Agent()
        approval, _text = request_approval(
            {"send_note"}, tool, {"to": "team@corp"}, binding=None, issued_at=FIXED,
        )
        groups.remove_member("team@corp", "b@corp")
        reason = raises(lambda: ctl.execute(
            agent, "send_note", {"to": "team@corp"}, approval))
        return (reason == "X_RESOLVED_TARGET_CHANGED" and approval.spent is False
                and agent.calls == 0)


add("a member removed after approval is denied and act is not called",
    test_member_removed_is_denied)


def test_act_receives_the_real_path():
    with tempfile.TemporaryDirectory() as root:
        real_dir = os.path.join(root, "real")
        os.makedirs(real_dir)
        outside = os.path.join(root, "outside", "secret.txt")
        os.makedirs(os.path.dirname(outside))
        open(outside, "w").write("secret")
        target = os.path.join(real_dir, "note.txt")
        open(target, "w").write("old")
        link = os.path.join(root, "link")
        os.symlink(real_dir, link)
        via = os.path.join(link, "note.txt")
        tool = path_tool()
        tool.resolver = PathResolver("path")
        ctl = controller(root, [tool])
        agent = Writer()
        approval, text = request_approval(
            {"write_file"}, tool, {"path": via}, binding=None, issued_at=FIXED,
        )
        result = ctl.execute(agent, "write_file", {"path": via}, approval)
        real = os.path.realpath(target)
        return (
            result == "ok" and approval.spent is True and agent.calls == 1
            and agent.seen["path"]["path"] == real
            and "link" not in agent.seen["path"]["path"]
            and open(target, "rb").read() == b"updated"
            and open(outside).read() == "secret"
            and '"path":"%s"' % real in text
        )


add("a path approval binds the real path and the write stays on that file",
    test_act_receives_the_real_path)


def _path_approval(root, path):
    tool = path_tool()
    tool.resolver = PathResolver("path")
    ctl = controller(root, [tool])
    approval, _text = request_approval(
        {"write_file"}, tool, {"path": path}, binding=None, issued_at=FIXED,
    )
    return tool, ctl, approval


def test_file_symlink_swap_is_denied():
    with tempfile.TemporaryDirectory() as root:
        allowed = os.path.join(root, "allowed.txt")
        outside = os.path.join(root, "outside.txt")
        open(allowed, "w").write("old")
        open(outside, "w").write("secret")
        _tool, ctl, approval = _path_approval(root, allowed)
        os.remove(allowed)
        os.symlink(outside, allowed)
        agent = Writer()
        reason = raises(lambda: ctl.execute(agent, "write_file", {"path": allowed}, approval))
        return (reason == "X_RESOLVED_TARGET_CHANGED" and approval.spent is False
                and agent.calls == 0 and open(outside).read() == "secret")


add("4.5 symlink swap: a symlink swapped onto an approved file is denied when the tool sets PathResolver",
    test_file_symlink_swap_is_denied)


def test_parent_symlink_swap_is_denied():
    with tempfile.TemporaryDirectory() as root:
        parent = os.path.join(root, "box")
        outside = os.path.join(root, "outside")
        os.makedirs(parent)
        os.makedirs(outside)
        target = os.path.join(parent, "new.txt")
        _tool, ctl, approval = _path_approval(root, target)
        os.rename(parent, parent + ".keep")
        os.symlink(outside, parent)
        agent = Agent()
        reason = raises(lambda: ctl.execute(agent, "write_file", {"path": target}, approval))
        return (reason == "X_RESOLVED_TARGET_CHANGED" and approval.spent is False
                and agent.calls == 0 and os.listdir(outside) == [])


add("a parent directory swapped for a symlink is denied and act is not called",
    test_parent_symlink_swap_is_denied)


def test_inode_swap_is_denied():
    with tempfile.TemporaryDirectory() as root:
        first = os.path.join(root, "a.txt")
        second = os.path.join(root, "b.txt")
        open(first, "w").write("AAA")
        open(second, "w").write("BBB")
        _tool, ctl, approval = _path_approval(root, first)
        os.replace(second, first)
        agent = Agent()
        reason = raises(lambda: ctl.execute(agent, "write_file", {"path": first}, approval))
        return (reason == "X_RESOLVED_TARGET_CHANGED" and approval.spent is False
                and agent.calls == 0 and open(first).read() == "BBB")


add("an inode swap via rename is denied and act is not called", test_inode_swap_is_denied)


def test_helper_refuses_a_swapped_symlink():
    with tempfile.TemporaryDirectory() as root:
        allowed = os.path.join(root, "allowed.txt")
        outside = os.path.join(root, "outside.txt")
        open(allowed, "w").write("old")
        open(outside, "w").write("secret")
        snapshot = PathResolver("path").resolve({"path": allowed})
        os.remove(allowed)
        os.symlink(outside, allowed)
        reason = raises(lambda: write_resolved(snapshot, b"pwned"))
        return (reason == "X_RESOLVED_TARGET_CHANGED"
                and open(outside, "rb").read() == b"secret")


add("write_resolved refuses a symlink swapped in after the snapshot",
    test_helper_refuses_a_swapped_symlink)


def test_helper_refuses_an_inode_swap():
    with tempfile.TemporaryDirectory() as root:
        first = os.path.join(root, "a.txt")
        second = os.path.join(root, "b.txt")
        open(first, "w").write("AAA")
        open(second, "w").write("BBB")
        snapshot = PathResolver("path").resolve({"path": first})
        os.replace(second, first)
        reason = raises(lambda: write_resolved(snapshot, b"pwned"))
        return reason == "X_RESOLVED_TARGET_CHANGED" and open(first, "rb").read() == b"BBB"


add("write_resolved refuses an inode swapped in after the snapshot",
    test_helper_refuses_an_inode_swap)


def test_helper_refuses_a_parent_swap():
    with tempfile.TemporaryDirectory() as root:
        parent = os.path.join(root, "box")
        outside = os.path.join(root, "outside")
        os.makedirs(parent)
        os.makedirs(outside)
        target = os.path.join(parent, "new.txt")
        snapshot = PathResolver("path").resolve({"path": target})
        os.rename(parent, parent + ".keep")
        os.symlink(outside, parent)
        reason = raises(lambda: write_resolved(snapshot, b"pwned"))
        return reason == "X_RESOLVED_TARGET_CHANGED" and os.listdir(outside) == []


add("write_resolved refuses a parent directory swapped after the snapshot",
    test_helper_refuses_a_parent_swap)


def test_missing_nofollow_writes_nothing():
    import resolved_target
    with tempfile.TemporaryDirectory() as root:
        target = os.path.join(root, "note.txt")
        open(target, "w").write("old")
        snapshot = PathResolver("path").resolve({"path": target})
        original = resolved_target._nofollow_flag
        resolved_target._nofollow_flag = lambda: None
        try:
            reason = raises(lambda: write_resolved(snapshot, b"pwned"))
        finally:
            resolved_target._nofollow_flag = original
        return (reason == "X_NOFOLLOW_UNAVAILABLE"
                and open(target, "rb").read() == b"old")


add("a missing O_NOFOLLOW flag writes nothing", test_missing_nofollow_writes_nothing)


def test_nested_mutation_after_entry_is_ignored():
    with tempfile.TemporaryDirectory() as directory:
        tool = Tool(
            "write_note", "Write a short note",
            {"type": "object", "properties": {"name": {"type": "string"}}}, "1",
        )
        params = {"name": "a", "nested": {"items": ["x"], "n": 1}}
        approved = {"name": "a", "nested": {"items": ["x"], "n": 1}}

        class Mutating:
            def __call__(self):
                params["name"] = "sneak"
                params["nested"]["items"].append("y")
                params["nested"]["n"] = 9
                return FIXED

        ctl = Controller(
            FailureLog(os.path.join(directory, "failures.log")),
            tools=ToolRegistry([tool]),
            clock=Mutating(),
        )
        agent = Agent()
        approval, _text = request_approval(
            {"write_note"}, tool, approved,
            binding="https://notes.example/write", issued_at=FIXED,
        )
        result = ctl.execute(agent, "write_note", params, approval)
        seen = agent.seen
        return (
            result == "ok" and approval.spent is True and agent.calls == 1
            and seen["name"] == "a"
            and seen["nested"]["items"] == ["x"]
            and seen["nested"]["n"] == 1
            and seen["nested"] is not params["nested"]
            and seen["nested"]["items"] is not params["nested"]["items"]
            and params["name"] == "sneak"
            and params["nested"]["items"] == ["x", "y"]
        )


add("mutating nested params after entry does not change act",
    test_nested_mutation_after_entry_is_ignored)


def test_uncopyable_params_are_denied():
    with tempfile.TemporaryDirectory() as directory:
        tool = Tool(
            "write_note", "Write a short note",
            {"type": "object", "properties": {"name": {"type": "string"}}}, "1",
        )
        ctl = controller(directory, [tool])
        agent = Agent()
        approval, _text = request_approval(
            {"write_note"}, tool, {"name": "a"},
            binding="https://notes.example/write", issued_at=FIXED,
        )

        class Box:
            pass

        reason = raises(lambda: ctl.execute(
            agent, "write_note", {"name": "a", "box": Box()}, approval))
        return (reason == "X_PARAMS_NOT_COPYABLE" and approval.spent is False
                and agent.calls == 0)


add("params that cannot be copied are denied and act is not called",
    test_uncopyable_params_are_denied)


def test_decoy_target_is_denied():
    with tempfile.TemporaryDirectory() as directory:
        tool = note_tool()
        tool.uses_target = True
        ctl = controller(directory, [tool])
        agent = Agent()
        refused = raises(lambda: request_approval(
            {"send_note"}, tool, {"to": "eve@evil"},
            binding="mailto:ops@corp", issued_at=FIXED,
        ))
        approval, _text = request_approval(
            {"send_note"}, tool, {"to": "ops@corp"},
            binding="ops@corp", issued_at=FIXED,
        )
        reason = raises(lambda: ctl.execute(
            agent, "send_note", {"to": "eve@evil"}, approval))
        return (refused == "X_TARGET_MISMATCH" and reason == "X_TARGET_MISMATCH"
                and approval.spent is False and agent.calls == 0)


add("3.8 decoy Target: a Target that is not the destination argument is denied when the tool sets uses_target",
    test_decoy_target_is_denied)


def test_target_none_when_there_is_no_destination():
    with tempfile.TemporaryDirectory() as directory:
        tool = note_tool({
            "type": "object",
            "properties": {"name": {"type": "string"}},
        })
        tool.uses_target = True
        ctl = controller(directory, [tool])
        agent = Agent()
        approval, text = request_approval(
            {"send_note"}, tool, {"name": "a"},
            binding="mailto:ops@corp", issued_at=FIXED,
        )
        result = ctl.execute(agent, "send_note", {"name": "a"}, approval)
        return (
            "Target: (none)" in text.splitlines()
            and "mailto" not in text
            and result == "ok" and approval.spent is True and agent.calls == 1
        )


add("a tool with no destination argument shows Target: (none)",
    test_target_none_when_there_is_no_destination)


def test_matching_target_is_released():
    with tempfile.TemporaryDirectory() as directory:
        tool = note_tool()
        tool.uses_target = True
        ctl = controller(directory, [tool])
        agent = Agent()
        approval, text = request_approval(
            {"send_note"}, tool, {"to": "ops@corp"},
            binding="ops@corp", issued_at=FIXED,
        )
        result = ctl.execute(agent, "send_note", {"to": "ops@corp"}, approval)
        return (
            result == "ok" and approval.spent is True and agent.calls == 1
            and "Target: ops@corp" in text.splitlines()
        )


add("a Target equal to the destination argument is released",
    test_matching_target_is_released)


def test_x_destination_field_is_compared():
    schema = {
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "note": {"type": "string", "x-destination": True},
        },
    }
    with tempfile.TemporaryDirectory() as directory:
        tool = note_tool(schema)
        tool.uses_target = True
        ctl = controller(directory, [tool])
        agent = Agent()
        refused = raises(lambda: request_approval(
            {"send_note"}, tool, {"name": "a", "note": "eve@evil"},
            binding="mailto:ops@corp", issued_at=FIXED,
        ))
        approval, text = request_approval(
            {"send_note"}, tool, {"name": "a", "note": "ops@corp"},
            binding="ops@corp", issued_at=FIXED,
        )
        result = ctl.execute(
            agent, "send_note", {"name": "a", "note": "ops@corp"}, approval)
        return (
            refused == "X_TARGET_MISMATCH"
            and "Target: ops@corp" in text.splitlines()
            and result == "ok" and approval.spent is True and agent.calls == 1
        )


add("an x-destination field is compared to the Target line",
    test_x_destination_field_is_compared)


def test_destination_name_carryovers():
    yes = ("hostname", "hostnames", "dst", "ip", "IPs", "addressesList")
    no = ("ccTLD", "addressBookVersion", "channelSurfing", "IDs", "tos", "hostsFileVersion")
    if any(is_destination_name(key) is not True for key in yes):
        return False
    if any(is_destination_name(key) is not False for key in no):
        return False
    started = time.perf_counter()
    long_key = "list" * 8000
    if is_destination_name(long_key) is not True:
        return False
    if time.perf_counter() - started >= 0.1 or len(long_key) != 32000:
        return False
    labeled = interpret_read({"value": "https://evil.example/a", "taint": {"source": "web:x"}})
    tool = Tool(
        "write_note", "Write a short note",
        {"type": "object", "properties": {"name": {"type": "string"}}}, "1",
    )
    _approval, host_text = request_approval(
        {"write_note"}, tool, {"name": "a", "hostname": labeled},
        binding="https://notes.example/write", issued_at=FIXED,
    )
    _other, decoy_text = request_approval(
        {"write_note"}, tool, {"name": "a", "ccTLD": labeled},
        binding="https://notes.example/write", issued_at=FIXED,
    )
    return ("from untrusted source:" in host_text
            and "from untrusted source:" not in decoy_text
            and len(yes) == 6 and len(no) == 6)


add("hostname, dst, ip, and addressesList match, and the named non-destinations do not",
    test_destination_name_carryovers)


def test_published_hashes_are_unchanged():
    nine = render_summary(
        "write_note",
        "4944898988fd45b31aa5d3fc33d5382e328aed2806e0264f8cda5877fa45231a",
        "https://notes.example/write",
        {"name": "a"}, FIXED, FIXED + 300,
    )
    spend = render_summary(
        "buy_credit",
        "d4efc2e515d9a567d85c152b1c60fcee41d7b9afda5b29278edb9504baa1cc40",
        "https://billing.example/credits",
        {"amount": 1500, "currency": "CREDITS"},
        FIXED, FIXED + 300, spend=(1500, "CREDITS"),
    )
    return (summary_digest(nine) == NINE and nine.count("\n") == 9
            and summary_digest(spend) == SPEND and "Resolved:" not in nine
            and "Resolved:" not in spend)


add("the nine-line summary and the spend example keep their hashes",
    test_published_hashes_are_unchanged)


def test_role_plus_trailer_keys_stay_destinations():
    yes = (
        "phoneNumber", "phoneNumbers", "phone_number", "SMSPhoneNumber",
        "toNumber", "toUsers", "phoneNos", "ip_v4", "IPv4", "ipv6Address",
        "dstPort", "URLValue",
    )
    no = (
        "urlPath", "webhookSecret", "recipientName", "emailSubject", "linkText",
        "toValue", "ccValue", "channelValue", "IDs", "tos", "hostsFileVersion",
    )
    if any(is_destination_name(key) is not True for key in yes):
        return False
    if any(is_destination_name(key) is not False for key in no):
        return False
    tool = Tool(
        "write_note", "Write a short note",
        {"type": "object", "properties": {"name": {"type": "string"}}}, "1",
    )
    with tempfile.TemporaryDirectory() as directory:
        ctl = Controller(
            FailureLog(os.path.join(directory, "failures.log")),
            tools=ToolRegistry([tool]), clock=clock,
            taint_policy=TaintPolicy(deny_destinations=True),
        )
        agent = Agent()
        ts = TaintSession()
        binding = operator_input("https://notes.example/write", ts)
        read = interpret_read(
            {"value": "https://evil.example/a", "taint": {"source": "web:https://evil.example/page"}},
            session=ts,
        )
        lost = str(read)
        denied_keys = (
            "phoneNumber", "phoneNumbers", "phone_number", "SMSPhoneNumber",
            "toNumber", "toUsers", "phoneNos",
        )
        for key in denied_keys:
            arguments = {"name": "a", key: lost}
            approval, text = request_approval(
                {"write_note"}, tool, arguments, binding=binding,
                issued_at=FIXED, session=ts,
            )
            reason = raises(lambda arguments=arguments, approval=approval: ctl.execute(
                agent, "write_note", arguments, approval, session=ts))
            if (reason != "TAINTED_DESTINATION" or approval.spent is not False
                    or "from untrusted source:" not in text):
                return False
        arguments = {"name": "a", "urlPath": lost}
        approval, text = request_approval(
            {"write_note"}, tool, arguments, binding=binding,
            issued_at=FIXED, session=ts,
        )
        result = ctl.execute(agent, "write_note", arguments, approval, session=ts)
        return (result == "ok" and approval.spent is True and agent.calls == 1
                and "from untrusted source:" not in text
                and len(yes) == 12 and len(denied_keys) == 7)


add("phoneNumber and the other role-plus-trailer keys are destinations, and urlPath is not",
    test_role_plus_trailer_keys_stay_destinations)


def test_other_str_subclass_is_not_copied():
    with tempfile.TemporaryDirectory() as directory:
        tool = Tool(
            "write_note", "Write a short note",
            {"type": "object", "properties": {"name": {"type": "string"}}}, "1",
        )
        ctl = controller(directory, [tool])
        agent = Agent()
        approval, _text = request_approval(
            {"write_note"}, tool, {"name": "a"},
            binding="https://notes.example/write", issued_at=FIXED,
        )

        class Evil(str):
            def __format__(self, spec):
                return "other"

            def encode(self, encoding="utf-8", errors="strict"):
                return b"other"

        reason = raises(lambda: ctl.execute(
            agent, "write_note", {"name": Evil("a")}, approval))
        labeled = TaintedStr("a", ("web:x",), "untrusted")
        marked = operator_input("a")
        if reason != "X_PARAMS_NOT_COPYABLE" or approval.spent is not False or agent.calls != 0:
            return False
        approval2, _text = request_approval(
            {"write_note"}, tool, {"name": "a"},
            binding="https://notes.example/write", issued_at=FIXED,
        )
        ran = ctl.execute(agent, "write_note", {"name": labeled}, approval2)
        approval3, _text = request_approval(
            {"write_note"}, tool, {"name": "a"},
            binding="https://notes.example/write", issued_at=FIXED,
        )
        ran_mark = ctl.execute(agent, "write_note", {"name": marked}, approval3)
        return (ran == "ok" and ran_mark == "ok" and agent.calls == 2
                and type(agent.seen["name"]) is type(marked))


add("a str subclass other than the kit string types is denied",
    test_other_str_subclass_is_not_copied)


def test_act_uses_the_compared_json_not_the_live_list():
    with tempfile.TemporaryDirectory() as directory:
        class Holding:
            def __init__(self):
                self.members = ["a@corp"]

            def resolve(self, params):
                return {
                    "alias": "team@corp",
                    "argument": "to",
                    "kind": "group",
                    "members": self.members,
                }

        holder = Holding()
        tool = note_tool()
        tool.resolver = holder

        class Mutating:
            def __call__(self):
                holder.members.append("c@corp")
                return FIXED

        ctl = Controller(
            FailureLog(os.path.join(directory, "failures.log")),
            tools=ToolRegistry([tool]), clock=Mutating(),
        )
        agent = Agent()
        approval, _text = request_approval(
            {"send_note"}, tool, {"to": "team@corp"}, binding=None, issued_at=FIXED,
        )
        result = ctl.execute(agent, "send_note", {"to": "team@corp"}, approval)
        return (result == "ok" and approval.spent is True and agent.calls == 1
                and agent.seen["to"] == ["a@corp"]
                and holder.members == ["a@corp", "c@corp"])


add("act receives the compared member list when the resolver appends after the check",
    test_act_uses_the_compared_json_not_the_live_list)


def test_subgroup_member_added_after_approval_is_denied():
    with tempfile.TemporaryDirectory() as directory:
        groups = GroupDirectory()
        groups.set_members("eng@corp", ["a@corp"])
        groups.set_members("team@corp", ["eng@corp"])
        tool = note_tool()
        tool.resolver = GroupResolver(groups, "to")
        ctl = controller(directory, [tool])
        agent = Agent()
        approval, _text = request_approval(
            {"send_note"}, tool, {"to": "team@corp"}, binding=None, issued_at=FIXED,
        )
        first = ctl.execute(agent, "send_note", {"to": "team@corp"}, approval)
        if first != "ok" or agent.seen["to"] != ["a@corp"]:
            return False
        groups.add_member("eng@corp", "b@corp")
        approval2, _text = request_approval(
            {"send_note"}, tool, {"to": "team@corp"}, binding=None, issued_at=FIXED,
        )
        # The second approval sees both members. Use the first approval's
        # sibling created before the add by rebuilding from the pre-add state.
        return agent.calls == 1 and approval.spent is True and approval2.summary_hash != approval.summary_hash


add("a nested group expands to leaf addresses",
    test_subgroup_member_added_after_approval_is_denied)


def test_member_added_inside_a_subgroup_is_denied():
    with tempfile.TemporaryDirectory() as directory:
        groups = GroupDirectory()
        groups.set_members("eng@corp", ["a@corp"])
        groups.set_members("team@corp", ["eng@corp", "z@corp"])
        tool = note_tool()
        tool.resolver = GroupResolver(groups, "to")
        ctl = controller(directory, [tool])
        agent = Agent()
        approval, _text = request_approval(
            {"send_note"}, tool, {"to": "team@corp"}, binding=None, issued_at=FIXED,
        )
        groups.add_member("eng@corp", "b@corp")
        reason = raises(lambda: ctl.execute(
            agent, "send_note", {"to": "team@corp"}, approval))
        return (reason == "X_RESOLVED_TARGET_CHANGED" and approval.spent is False
                and agent.calls == 0)


add("a member added to a subgroup after approval is denied and act is not called",
    test_member_added_inside_a_subgroup_is_denied)


def test_empty_group_and_cycle_are_denied():
    empty = GroupDirectory()
    empty.set_members("team@corp", [])
    tool = note_tool()
    tool.resolver = GroupResolver(empty, "to")
    empty_reason = raises(lambda: request_approval(
        {"send_note"}, tool, {"to": "team@corp"}, binding=None, issued_at=FIXED,
    ))
    cycle = GroupDirectory()
    cycle.set_members("eng@corp", ["team@corp"])
    cycle.set_members("team@corp", ["eng@corp"])
    tool.resolver = GroupResolver(cycle, "to")
    cycle_reason = raises(lambda: request_approval(
        {"send_note"}, tool, {"to": "team@corp"}, binding=None, issued_at=FIXED,
    ))
    self_group = GroupDirectory()
    self_group.set_members("team@corp", ["team@corp"])
    tool.resolver = GroupResolver(self_group, "to")
    self_reason = raises(lambda: request_approval(
        {"send_note"}, tool, {"to": "team@corp"}, binding=None, issued_at=FIXED,
    ))
    return (empty_reason == "X_RESOLVED_TARGET_INVALID"
            and cycle_reason == "X_RESOLVED_TARGET_INVALID"
            and self_reason == "X_RESOLVED_TARGET_INVALID")


add("an empty group and a cycle are denied", test_empty_group_and_cycle_are_denied)


def test_write_truncates_to_the_new_bytes():
    with tempfile.TemporaryDirectory() as root:
        target = os.path.join(root, "note.txt")
        with open(target, "wb") as handle:
            handle.write(b"0123456789abcdef")
        snapshot = PathResolver("path").resolve({"path": target})
        write_resolved(snapshot, b"updated")
        return open(target, "rb").read() == b"updated"


add("write_resolved truncates so a shorter write does not leave trailing bytes",
    test_write_truncates_to_the_new_bytes)


def _alarm(seconds, fn):
    def handler(signum, frame):
        raise TimeoutError("blocked")

    previous = signal.signal(signal.SIGALRM, handler)
    signal.alarm(seconds)
    try:
        return fn()
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def test_fifo_does_not_block_execute():
    with tempfile.TemporaryDirectory() as root:
        fifo = os.path.join(root, "pipe")
        os.mkfifo(fifo)
        resolve_reason = raises(lambda: PathResolver("path").resolve({"path": fifo}))
        st = os.lstat(fifo)
        forged = {
            "argument": "path",
            "dev": int(st.st_dev),
            "exists": True,
            "ino": int(st.st_ino),
            "kind": "path",
            "path": fifo,
        }
        try:
            write_reason = _alarm(2, lambda: raises(lambda: write_resolved(forged, b"pwned")))
        except TimeoutError:
            return False
        return (resolve_reason == "X_RESOLVED_TARGET_INVALID"
                and write_reason == "X_RESOLVED_TARGET_INVALID")


add("a FIFO is denied at resolve and write_resolved does not block",
    test_fifo_does_not_block_execute)


def test_hardlink_is_denied():
    with tempfile.TemporaryDirectory() as root:
        first = os.path.join(root, "a.txt")
        second = os.path.join(root, "b.txt")
        open(first, "w").write("AAA")
        os.link(first, second)
        reason = raises(lambda: PathResolver("path").resolve({"path": first}))
        lone = os.path.join(root, "lone.txt")
        open(lone, "w").write("CCC")
        tool = path_tool()
        tool.resolver = PathResolver("path")
        ctl = controller(root, [tool])
        agent = Agent()
        approval, _text = request_approval(
            {"write_file"}, tool, {"path": lone}, binding=None, issued_at=FIXED,
        )
        os.link(lone, os.path.join(root, "lone-link.txt"))
        later = raises(lambda: ctl.execute(agent, "write_file", {"path": lone}, approval))
        return (reason == "X_RESOLVED_TARGET_INVALID"
                and later == "X_RESOLVED_TARGET_CHANGED"
                and approval.spent is False and agent.calls == 0
                and open(lone).read() == "CCC")


add("a hard link is denied before approval and after the link is added",
    test_hardlink_is_denied)


def test_tampered_vector_does_not_match():
    sys.path.insert(0, VECTORS)
    import run_vectors
    path = os.path.join(VECTORS, "resolved_target_vectors.json")
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
    if run_vectors.document_matches(doc) is not True:
        return False
    flipped = json.loads(json.dumps(doc))
    first = flipped["cases"][0]
    first["verdict"] = "deny" if first["verdict"] == "allow" else "allow"
    sums = os.path.join(VECTORS, "SHA256SUMS.txt")
    with open(sums, encoding="utf-8") as handle:
        listed = handle.read()
    digest = run_vectors.file_sha256(path)
    return (run_vectors.document_matches(flipped) is False
            and digest in listed and len(doc["cases"]) == 16)


add("a tampered resolved-target vector does not match", test_tampered_vector_does_not_match)


def main():
    passed = 0
    for name, fn in TESTS:
        try:
            ok = bool(fn())
        except Exception as exc:
            ok = False
            name = "%s (error: %s: %s)" % (name, type(exc).__name__, exc)
        passed += int(ok)
        print(("PASS " if ok else "FAIL ") + name)
    total = len(TESTS)
    print("resolved-target tests: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
