# Resolved target (draft)

Status: draft for discussion. Reference check only, not a product. Python 3.8+ standard library.

**This check is off unless the tool opts in.** A tool that does not set `resolver` and does not set `uses_target` keeps the earlier `execute` path. On that path a group alias stays the alias string, a path stays the path string, and the Target line is not compared with destination arguments. The nine-line `write_note` profile does not set either attribute. The three opt-in examples in `run_resolved_target.py` are the ones that stop the attacks:

| Example tool | What it stops |
|---|---|
| `GroupResolver` on the tool | A member added after approval, including a member added inside a nested group. The check is named `4.4 group alias`. |
| `PathResolver` on the tool | A symlink swapped onto the approved path. The check is named `4.5 symlink swap`. |
| `uses_target = True` | A Target line that names a different destination than the argument. The check is named `3.8 decoy Target`. |

## What is bound

An approval can bind the result of a resolver, not only the string the caller passed. The tool sets `resolver`. `request_approval` calls it before the summary is hashed. The snapshot is one line:

```text
Resolved: {"alias":"team@corp","argument":"to","kind":"group","members":["a@corp","b@corp"]}
```

The line is after `Expires` and before a Spend line. It is part of the SHA-256. A tool with no resolver does not get the line. The nine-line summary in [APPROVAL_SUMMARY.md](APPROVAL_SUMMARY.md) stays `ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81`. The spend example stays `e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a`.

Profile id: `resolved-target/1`.

Two shapes are in this reference:

| Kind | Input | Snapshot |
|---|---|---|
| `group` | One alias string | `alias` after strip and casefold, plus `members` sorted by Unicode code point. A member that is itself a key in the directory is a group and is expanded. Any other member is a leaf. A repeated leaf is kept once. An empty group is `X_RESOLVED_TARGET_INVALID`. A cycle, including a group that lists itself, is the same code. A chain longer than 32 groups is the same code. |
| `path` | One path string | When the path exists: `path` is `realpath`, plus `dev` and `ino` from `lstat` of that path. When it does not: `parent` is the parent `realpath`, `dev` and `ino` are the parent's, and `path` is that parent plus the final name. |

`execute` calls the same resolver on the copied arguments. Any difference in the canonical JSON is `X_RESOLVED_TARGET_CHANGED`. `act()` is not called. The approval is not spent. `act()` then receives a group argument as the member list, or a path argument as the resolved fields. The alias string and the unresolved path are not those values.

## File writes

`write_resolved` is the reference write. It requires `os.O_NOFOLLOW` and `os.O_NONBLOCK`. Each directory component is opened with `O_NOFOLLOW`. An existing path is opened read-only with `O_NONBLOCK` first. A FIFO, a directory, or any other non-regular file is `X_RESOLVED_TARGET_INVALID` and is not opened for write, so `execute` does not block on it. A file whose `st_nlink` is greater than 1 is the same denial, including a hard link that was already present. A regular file with no read bits and at least one write bit, including mode `0200`, is `X_RESOLVED_TARGET_WRITE_ONLY`. The read probe fails with `EACCES`. That is not a swapped inode. The file is not opened for write and is not truncated. A regular file with read bits and no write bits, including mode `0400`, opens for the read probe and fails the write with `EACCES`. That is `X_RESOLVED_TARGET_READ_ONLY`, not `X_RESOLVED_TARGET_CHANGED`. The file is not truncated. The write is then opened with `O_NONBLOCK`, the flag is cleared, `fstat` is compared to the snapshot inode, and only then is the file truncated to 0 and written. A shorter write does not leave the previous tail. A new file checks the parent inode, then creates the name with `O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK`. A mismatch or a refused open is `X_RESOLVED_TARGET_CHANGED` and writes nothing. Where `O_NOFOLLOW` or `O_NONBLOCK` is not an int, the result is `X_NOFOLLOW_UNAVAILABLE` and writes nothing.

## Copied arguments

`execute` copies `params` once, at entry, before the pin, the summary, and `act()`. Nested lists and dicts are new objects. Exact `str`, `TaintedStr`, and `OperatorStr` are shared. Any other `str` subclass is `X_PARAMS_NOT_COPYABLE`, so a subclass whose `__format__` or `encode` returns different bytes does not reach `act()`. A value the copy cannot accept, including a custom class, is the same code. `act()` is not called. The approval is not spent. Mutating the caller's object after that copy does not change the checks or `act()`.

`act()` is given values parsed from the canonical JSON that was compared, not from the list object the resolver returned. An append on that list after the comparison does not change what `act()` receives.

## Target line

A non-egress tool sets `uses_target` when the Target line is a destination claim. The binding must equal `normalized_destination_value` of the arguments. That function uses `is_destination_name` and `x-destination` paths from [READ_TAINT.md](READ_TAINT.md). One string destination compares as that string. Any other shape compares as canonical JSON. A mismatch is `X_TARGET_MISMATCH` at `request_approval` and again at `execute`. `act()` is not called.

A tool that sets `uses_target` and has no destination argument stores `Target: (none)`. A binding such as `mailto:ops@corp` is not on the summary. A tool that does not set `uses_target` keeps the action-binding Target line. That is the nine-line profile. The egress gate still compares a URL to `binding`. It does not use this check.

## Where it sits

`resolved_target.py` holds the resolvers, the copy, and `write_resolved`. `request_approval` and `Controller.execute` call them. `render_summary` prints the line when `resolved` is set. The resolver and `uses_target` are attributes beside the four pinned fields. They do not change the tool hash. See limit 1 in [TOOL_PINNING.md](TOOL_PINNING.md).

A released call is still at-most-once per approval. A denial does not spend the approval.

```sh
python3 -I -S run_resolved_target.py
python3 -I -S vectors/resolved-target/run_vectors.py
```

## The checks

`python3 -I -S run_resolved_target.py` prints one line per check. A passing run is 29 lines and `RESULT=PASS`. The vector file is profile `resolved-target/1`.

| Group | What a passing run shows |
|---|---|
| Group | The summary lists the sorted leaf members. `act()` receives that list from the compared JSON. A member added or removed after approval is denied, including a member added inside a nested group. An empty group and a cycle are denied. `act()` is not called |
| Path | `act()` receives the real path. A symlink swap of the file, a symlink swap of the parent, and an inode swap via rename are denied. A FIFO and a hard link are denied |
| Write helper | `O_NOFOLLOW`, `O_NONBLOCK`, and the inode check refuse a swapped file, a swapped inode, and a swapped parent. A shorter write truncates. A missing `O_NOFOLLOW` writes nothing |
| Arguments | A nested mutation after entry is ignored. A value that cannot be copied is denied. A `str` subclass other than `TaintedStr` and `OperatorStr` is denied |
| Target | A decoy Target is denied when the tool sets `uses_target`. No destination argument forces `(none)`. A matching binding is released. An `x-destination` field is compared |
| Names | `hostname`, `hostnames`, `dst`, `ip`, `IPs`, `addressesList`, `phoneNumber`, `phoneNos`, `toUsers`, `dstPort`, `ip_v4`, `IPv4`, and `ipv6Address` match. `ccTLD`, `addressBookVersion`, `channelSurfing`, `urlPath`, `webhookSecret`, `recipientName`, `emailSubject`, `linkText`, `toValue`, `ccValue`, `channelValue`, `IDs`, `tos`, and `hostsFileVersion` do not. A 32000-character key returns in under 0.1 seconds |
| Anchors | The nine-line hash and the spend example hash are unchanged |
| Tamper | A vector file whose published verdict was edited does not match |

## The vectors

`vectors/resolved-target/resolved_target_vectors.json` holds 16 decisions.

```sh
python3 -I -S vectors/resolved-target/run_vectors.py
python3 -I -S vectors/resolved-target/build_vectors.py
```

`run_vectors.py` prints `resolved-target vectors: 16/16` on a passing run. `build_vectors.py` rewrites the JSON. The new file should be byte-identical.

## Limits

These are outside what a passing run of these checks can show.

1. **The resolver is trusted code in this process.** The check calls the function the tool sets, twice. A resolver that returns a fixed list and does not read the directory will not report a new member. The checks that add or remove a member use a resolver that reads `GroupDirectory`.

2. **`act()` can open the path itself.** The inode check lives in `write_resolved`. If `act()` opens the approved path string and writes, a symlink swapped in during `act()` is written through. The checks that stop a swap call `write_resolved`. An `act()` that does not is outside them. There is also a window inside `write_resolved`: `execute` compares the snapshot, then `write_resolved` opens and compares the inode, then it truncates and writes on that descriptor. A replacement in that gap is caught when the open or the `fstat` disagrees. A change that keeps the same device and inode, and stays a regular file with `st_nlink` of 1, is not a different snapshot. A write-only file is `X_RESOLVED_TARGET_WRITE_ONLY` and is not truncated. A read-only file is `X_RESOLVED_TARGET_READ_ONLY` and is not truncated. Both cases are in `run_data_mode.py`.

3. **`O_NOFOLLOW` is per final component of the walk.** The walk starts at `/` and opens each component of the real path with `O_NOFOLLOW` and `O_DIRECTORY`. The file itself is opened with `O_NONBLOCK` as well. A platform where `os.O_NOFOLLOW` or `os.O_NONBLOCK` is not an int does not write. This reference was run where both flags are ints. A mount this process cannot observe is outside the check.

4. **DNS rebinding is still egress limit 4.** This check does not resolve a name. A listed host that later points at a different address is outside these checks and outside the 92 egress checks. See [EGRESS_ALLOWLIST.md](EGRESS_ALLOWLIST.md).

5. **The resolver and `uses_target` are off unless the tool sets them.** This is stated at the top of this file. `write_note` in the nine-line profile sets neither. Its Target line stays the action binding, a group alias stays the alias string, and a path stays the path string. A tool that leaves both unset is outside the 29 checks that opt in.

6. **The snapshot is a field, not a signature.** A process that can replace `resolved` and `summary_hash` together can present another snapshot. That is the same class of edit as replacing any other field on the approval object.

7. **The copy shares exact `str`, `TaintedStr`, and `OperatorStr`.** Nested lists and dicts are new objects. A tainted string of type `TaintedStr` is the same object, so its label stays. Any other `str` subclass is `X_PARAMS_NOT_COPYABLE`. Replacing a nested list on the caller's object is what the copy stops.

8. **A member is a group when it is a key in the directory.** `GroupResolver` can tell. A member that is not a key is a leaf address. An empty group, a cycle, and a chain longer than 32 groups are `X_RESOLVED_TARGET_INVALID`.

Passing these checks shows that this reference behaved as the tables say on this machine. It does not show that a deployed assistant is safe. The five harness checks, the 92 egress checks, the 22 tool-pin checks, the 22 approval-summary checks, the 48 read-taint checks, and their vector files remain separate runs.
