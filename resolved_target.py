"""Bind a resolved target at approval time. Reference check, stdlib only.

A tool may set `resolver`. Before the summary is hashed, the resolver
returns one snapshot: a group alias becomes a sorted, normalized member
list, and a file path becomes a real path plus device and inode (the
parent's, when the file does not exist yet). That snapshot is one summary
line and part of the summary hash.

At execution the same resolver runs again. A different snapshot is
X_RESOLVED_TARGET_CHANGED. act() is not called. The object passed to act()
carries the member list or the resolved path fields, not the alias and not
the unresolved path.

A tool may set `uses_target`. For that non-egress tool the Target line must
equal the normalized destination arguments. No destination argument forces
Target: (none). The egress gate is a separate check.

write_resolved opens with O_NOFOLLOW and O_NONBLOCK where those flags
exist, compares the inode, truncates, then writes. A non-regular file
and a hard link are refused. A write-only file (mode 0200) is
X_RESOLVED_TARGET_WRITE_ONLY and is not truncated. Where a required
flag is absent, it writes nothing. act() that opens the path itself,
instead of write_resolved, is outside this check.

The resolver and uses_target are off unless the tool sets them.
"""
import errno
import fcntl
import json
import os
import stat

from text_rules import TextRuleError, check_summary_text


X_RESOLVED_TARGET_CHANGED = "X_RESOLVED_TARGET_CHANGED"
X_RESOLVED_TARGET_INVALID = "X_RESOLVED_TARGET_INVALID"
X_RESOLVED_TARGET_WRITE_ONLY = "X_RESOLVED_TARGET_WRITE_ONLY"
X_RESOLVED_TARGET_READ_ONLY = "X_RESOLVED_TARGET_READ_ONLY"
X_NOFOLLOW_UNAVAILABLE = "X_NOFOLLOW_UNAVAILABLE"
X_PARAMS_NOT_COPYABLE = "X_PARAMS_NOT_COPYABLE"
X_TARGET_MISMATCH = "X_TARGET_MISMATCH"

_MAX_TOKEN_CHARS = 512
_FREEZE_DEPTH = 32


class ResolvedTargetError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _nofollow_flag():
    flag = getattr(os, "O_NOFOLLOW", None)
    if type(flag) is not int:
        return None
    return flag


def _plain_text(value):
    from taint import plain_str
    if isinstance(value, str) and type(value) is not str:
        return plain_str(value)
    return value


def normalize_token(value):
    """Strip and casefold one alias or member. Rejects an empty result."""
    text = _plain_text(value)
    if type(text) is not str:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    text = text.strip().casefold()
    if text == "" or len(text) > _MAX_TOKEN_CHARS or "\x00" in text:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    try:
        check_summary_text(text)
    except TextRuleError:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    return text


def _check_path_text(text):
    if type(text) is not str or text == "" or "\x00" in text or len(text) > 4096:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    try:
        check_summary_text(text)
    except TextRuleError:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)


_GROUP_DEPTH = 32


class GroupDirectory:
    """Alias to member strings. The caller mutates it between resolve calls.

    A member whose normalized text is itself a key in this directory is a
    group and is expanded. Any other member is a leaf address. An empty
    group is refused. A cycle, including a group that contains itself, is
    refused. A chain deeper than 32 groups is refused.
    """

    def __init__(self):
        self._raw = {}

    def set_members(self, alias, members):
        if type(members) is not list:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        self._raw[normalize_token(alias)] = list(members)

    def add_member(self, alias, member):
        key = normalize_token(alias)
        current = list(self._raw.get(key, []))
        current.append(member)
        self._raw[key] = current

    def remove_member(self, alias, member):
        key = normalize_token(alias)
        target = normalize_token(member)
        kept = []
        removed = False
        for item in self._raw.get(key, []):
            if not removed and normalize_token(item) == target:
                removed = True
                continue
            kept.append(item)
        if not removed:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        self._raw[key] = kept

    def members_of(self, alias):
        """Sorted leaf addresses, with nested groups expanded."""
        key = normalize_token(alias)
        if key not in self._raw:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        found = []
        seen = set()
        self._expand(key, set(), set(), found, seen, 0)
        if not found:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        found.sort()
        return found

    def _expand(self, key, stack, done, found, seen, depth):
        if depth > _GROUP_DEPTH:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        if key in stack:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        if key in done:
            return
        raw = self._raw.get(key)
        if not raw:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        stack.add(key)
        for item in raw:
            token = normalize_token(item)
            if token in self._raw:
                self._expand(token, stack, done, found, seen, depth + 1)
            elif token not in seen:
                seen.add(token)
                found.append(token)
        stack.remove(key)
        done.add(key)


class GroupResolver:
    """Resolve one argument from a group alias to the current member list."""

    def __init__(self, directory, argument="to"):
        if not isinstance(directory, GroupDirectory):
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        if type(argument) is not str or argument == "":
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        self.directory = directory
        self.argument = argument

    def resolve(self, params):
        if type(params) is not dict or self.argument not in params:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        alias = normalize_token(params[self.argument])
        return {
            "alias": alias,
            "argument": self.argument,
            "kind": "group",
            "members": self.directory.members_of(alias),
        }


class PathResolver:
    """Resolve one path argument to a real path plus device and inode."""

    def __init__(self, argument="path"):
        if type(argument) is not str or argument == "":
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        self.argument = argument

    def resolve(self, params):
        if type(params) is not dict or self.argument not in params:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        return resolve_path(params[self.argument], self.argument)


def resolve_path(path, argument="path"):
    """Snapshot for an existing file, or for a new file's parent."""
    text = _plain_text(path)
    _check_path_text(text)
    if os.path.lexists(text):
        real = os.path.realpath(text)
        _check_path_text(real)
        try:
            st = os.lstat(real)
        except OSError:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        if st.st_nlink > 1:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        return {
            "argument": argument,
            "dev": int(st.st_dev),
            "exists": True,
            "ino": int(st.st_ino),
            "kind": "path",
            "path": real,
        }
    parent = os.path.dirname(text) or "."
    name = os.path.basename(text)
    if name in ("", ".", "..") or "/" in name or "\\" in name:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    if not os.path.isdir(parent):
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    real_parent = os.path.realpath(parent)
    _check_path_text(real_parent)
    _check_path_text(name)
    try:
        st = os.lstat(real_parent)
    except OSError:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    if not stat.S_ISDIR(st.st_mode):
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    joined = os.path.join(real_parent, name)
    _check_path_text(joined)
    return {
        "argument": argument,
        "dev": int(st.st_dev),
        "exists": False,
        "ino": int(st.st_ino),
        "kind": "path",
        "name": name,
        "parent": real_parent,
        "path": joined,
    }


def canonical_snapshot(snapshot):
    """One canonical JSON string. Key order does not change the text."""
    if type(snapshot) is not dict:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    try:
        text = json.dumps(
            snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        )
    except (TypeError, ValueError):
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    _check_path_text(text)
    return text


def apply_resolved(params, canonical):
    """Replace the alias or unresolved path on the frozen params object.

    canonical is the JSON text that was compared to the approval. The
    values act() receives are parsed from that text. A list the resolver
    still holds is not used, so a later append on that list is not what
    act() sees. Group arguments become a new list of members. Path
    arguments become a new dict of the resolved fields.
    """
    if type(params) is not dict or type(canonical) is not str:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    try:
        snapshot = json.loads(canonical)
    except ValueError:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    if type(snapshot) is not dict:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    arg = snapshot.get("argument")
    kind = snapshot.get("kind")
    if type(arg) is not str or arg not in params:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    if kind == "group":
        members = snapshot.get("members")
        if type(members) is not list or any(type(item) is not str for item in members):
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        params[arg] = list(members)
        return params
    if kind == "path":
        fields = {
            "dev": snapshot.get("dev"),
            "exists": snapshot.get("exists"),
            "ino": snapshot.get("ino"),
            "kind": "path",
            "path": snapshot.get("path"),
        }
        if snapshot.get("exists") is False:
            fields["name"] = snapshot.get("name")
            fields["parent"] = snapshot.get("parent")
        params[arg] = fields
        return params
    raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)


def enforced_binding(binding, arguments, schema):
    """Binding text for a tool that sets uses_target.

    No destination argument returns None, which the summary renders as
    Target: (none). A destination argument must equal that text. The
    comparison uses destination names and x-destination paths.
    """
    from taint import TaintError, normalized_destination_value, untaint
    try:
        expected = normalized_destination_value(arguments, schema)
    except TaintError:
        raise ResolvedTargetError(X_TARGET_MISMATCH)
    if expected is None:
        return None
    plain = untaint(binding)
    plain = _plain_text(plain)
    if plain != expected:
        raise ResolvedTargetError(X_TARGET_MISMATCH)
    return binding


def freeze_params(value, depth=0):
    """One deep copy of containers. Two string types are shared.

    Exact str, TaintedStr, and OperatorStr are shared. Their characters
    are the text the checks read, and those types do not replace that text
    from __format__ or encode. Any other str subclass is
    X_PARAMS_NOT_COPYABLE. A nested list or dict is a new object.
    """
    from taint import OperatorStr, Tainted, TaintedStr
    if depth > _FREEZE_DEPTH:
        raise ResolvedTargetError(X_PARAMS_NOT_COPYABLE)
    if value is None or type(value) is bool or type(value) is int or type(value) is float:
        return value
    if type(value) is str or type(value) is TaintedStr or type(value) is OperatorStr:
        return value
    if type(value) is bytes:
        return value
    if type(value) is dict:
        copied = {}
        for key, item in value.items():
            copied[freeze_params(key, depth + 1)] = freeze_params(item, depth + 1)
        return copied
    if type(value) is list:
        return [freeze_params(item, depth + 1) for item in value]
    if type(value) is tuple:
        return tuple(freeze_params(item, depth + 1) for item in value)
    if type(value) is Tainted:
        return Tainted(
            freeze_params(value.value, depth + 1), value.sources, value.kind,
        )
    raise ResolvedTargetError(X_PARAMS_NOT_COPYABLE)


def _open_dir_nofollow(path, flag):
    """Open a directory by walking each component with O_NOFOLLOW.

    The caller closes the returned descriptor. A symlink component raises
    X_RESOLVED_TARGET_CHANGED and leaves no descriptor open.
    """
    if type(path) is not str or path == "":
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    if not os.path.isabs(path):
        path = os.path.abspath(path)
    fd = None
    try:
        fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY)
        for part in path.split(os.sep):
            if part == "" or part == ".":
                continue
            if part == "..":
                raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | flag, dir_fd=fd)
            os.close(fd)
            fd = nxt
        held = fd
        fd = None
        return held
    except ResolvedTargetError:
        raise
    except OSError:
        raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
    finally:
        if fd is not None:
            os.close(fd)


def _open_read_probe(name, flags, dir_fd, snapshot):
    """Open for a read probe. A write-only regular file gets its own reason.

    Mode 0200 cannot be opened O_RDONLY. That failure is not a swapped
    inode. The file is not opened for write and nothing is truncated.
    """
    try:
        return os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        if getattr(exc, "errno", None) != errno.EACCES:
            raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
        read_bits = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH
        write_bits = stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH
        write_only = (
            stat.S_ISREG(st.st_mode)
            and st.st_nlink == 1
            and (st.st_mode & read_bits) == 0
            and (st.st_mode & write_bits) != 0
        )
        if not write_only:
            raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
        if st.st_dev != snapshot.get("dev") or st.st_ino != snapshot.get("ino"):
            raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
        raise ResolvedTargetError(X_RESOLVED_TARGET_WRITE_ONLY)


def _raise_read_only(name, dir_fd, snapshot):
    """Mode 0400 opens for the read probe and fails the write. Not a swap."""
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
    read_bits = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH
    write_bits = stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH
    read_only = (
        stat.S_ISREG(st.st_mode)
        and st.st_nlink == 1
        and (st.st_mode & write_bits) == 0
        and (st.st_mode & read_bits) != 0
    )
    if not read_only:
        raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
    if st.st_dev != snapshot.get("dev") or st.st_ino != snapshot.get("ino"):
        raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
    raise ResolvedTargetError(X_RESOLVED_TARGET_READ_ONLY)


def write_resolved(snapshot, data):
    """Write bytes to the resolved path. Fail closed without a write.

    O_NOFOLLOW is required. The inode is compared on the descriptor that
    will receive the bytes, or on the parent descriptor for a new file,
    and a mismatch writes nothing.
    """
    if type(snapshot) is not dict or snapshot.get("kind") != "path":
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    if type(data) is str:
        try:
            data = data.encode("utf-8")
        except UnicodeEncodeError:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    if type(data) is not bytes:
        raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
    flag = _nofollow_flag()
    nonblock = getattr(os, "O_NONBLOCK", None)
    if flag is None or type(nonblock) is not int:
        raise ResolvedTargetError(X_NOFOLLOW_UNAVAILABLE)
    if snapshot.get("exists") is True:
        parent = os.path.dirname(snapshot.get("path") or "")
        name = os.path.basename(snapshot.get("path") or "")
        dir_fd = _open_dir_nofollow(parent, flag)
        file_fd = None
        try:
            probe = _open_read_probe(
                name, os.O_RDONLY | nonblock | flag, dir_fd, snapshot,
            )
            try:
                st = os.fstat(probe)
            finally:
                os.close(probe)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
            if st.st_dev != snapshot.get("dev") or st.st_ino != snapshot.get("ino"):
                raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
            try:
                file_fd = os.open(name, os.O_WRONLY | nonblock | flag, dir_fd=dir_fd)
            except OSError as exc:
                if getattr(exc, "errno", None) == errno.EACCES:
                    _raise_read_only(name, dir_fd, snapshot)
                raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
            if st.st_dev != snapshot.get("dev") or st.st_ino != snapshot.get("ino"):
                raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
            _clear_nonblock(file_fd, nonblock)
            os.ftruncate(file_fd, 0)
            os.write(file_fd, data)
        except ResolvedTargetError:
            raise
        except OSError:
            raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
        finally:
            if file_fd is not None:
                os.close(file_fd)
            os.close(dir_fd)
        return
    parent = snapshot.get("parent")
    name = snapshot.get("name")
    dir_fd = _open_dir_nofollow(parent, flag)
    file_fd = None
    try:
        st = os.fstat(dir_fd)
        if st.st_dev != snapshot.get("dev") or st.st_ino != snapshot.get("ino"):
            raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
        file_fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | nonblock | flag,
            0o600,
            dir_fd=dir_fd,
        )
        created = os.fstat(file_fd)
        if not stat.S_ISREG(created.st_mode) or created.st_nlink > 1:
            raise ResolvedTargetError(X_RESOLVED_TARGET_INVALID)
        _clear_nonblock(file_fd, nonblock)
        os.write(file_fd, data)
    except ResolvedTargetError:
        raise
    except OSError:
        raise ResolvedTargetError(X_RESOLVED_TARGET_CHANGED)
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(dir_fd)


def _clear_nonblock(fd, nonblock):
    current = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, current & ~nonblock)
