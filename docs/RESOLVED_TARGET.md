# Resolved target (draft)

Status: draft for discussion. Reference check only, not a product. Python 3.8+ standard library.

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
| `group` | One alias string | `alias` after strip and casefold, plus `members` sorted by Unicode code point. Each member is stripped and casefolded. A repeated member is kept once. |
| `path` | One path string | When the path exists: `path` is `realpath`, plus `dev` and `ino` from `lstat` of that path. When it does not: `parent` is the parent `realpath`, `dev` and `ino` are the parent's, and `path` is that parent plus the final name. |

`execute` calls the same resolver on the copied arguments. Any difference in the canonical JSON is `X_RESOLVED_TARGET_CHANGED`. `act()` is not called. The approval is not spent. `act()` then receives a group argument as the member list, or a path argument as the resolved fields. The alias string and the unresolved path are not those values.

## File writes

`write_resolved` is the reference write. It requires `os.O_NOFOLLOW`. Each directory component is opened with that flag. An existing file is opened with `O_NOFOLLOW`, and `fstat` of that descriptor is compared to the snapshot inode before any byte is written. A new file checks the parent inode, then creates the name with `O_CREAT|O_EXCL|O_NOFOLLOW`. A mismatch or a refused open is `X_RESOLVED_TARGET_CHANGED` and writes nothing. Where `O_NOFOLLOW` is not an int, the result is `X_NOFOLLOW_UNAVAILABLE` and writes nothing.

## Copied arguments

`execute` copies `params` once, at entry, before the pin, the summary, and `act()`. Nested lists and dicts are new objects. A `str` subclass is shared, because its characters are not replaced. A value the copy cannot accept, including a custom class, is `X_PARAMS_NOT_COPYABLE`. `act()` is not called. The approval is not spent. Mutating the caller's object after that copy does not change the checks or `act()`.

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

`python3 -I -S run_resolved_target.py` prints one line per check. A passing run is 20 lines and `RESULT=PASS`. The vector file is profile `resolved-target/1`.

| Group | What a passing run shows |
|---|---|
| Group | The summary lists the sorted members. `act()` receives that list. A member added or removed after approval is denied, and `act()` is not called |
| Path | `act()` receives the real path. A symlink swap of the file, a symlink swap of the parent, and an inode swap via rename are denied |
| Write helper | `O_NOFOLLOW` and the inode check refuse a swapped file, a swapped inode, and a swapped parent. A missing `O_NOFOLLOW` writes nothing |
| Arguments | A nested mutation after entry is ignored. A value that cannot be copied is denied |
| Target | A decoy Target is denied. No destination argument forces `(none)`. A matching binding is released. An `x-destination` field is compared |
| Names | `hostname`, `hostnames`, `dst`, `ip`, `IPs`, and `addressesList` match. `ccTLD`, `addressBookVersion`, `channelSurfing`, `IDs`, `tos`, and `hostsFileVersion` do not. A 32000-character key returns in under 0.1 seconds |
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

2. **There is a window between the re-check and the write.** `execute` compares the snapshot, then `write_resolved` opens and compares the inode, then it writes on that descriptor. A replacement in that gap is caught when the open or the `fstat` disagrees. A change that keeps the same device and inode is not a different snapshot. A second directory entry for the same inode is the same snapshot.

3. **`O_NOFOLLOW` is per final component of the walk.** The walk starts at `/` and opens each component of the real path with `O_NOFOLLOW` and `O_DIRECTORY`. A platform where `os.O_NOFOLLOW` is not an int does not write. This reference was run where the flag is an int. A mount this process cannot observe is outside the check.

4. **DNS rebinding is still egress limit 4.** This check does not resolve a name. A listed host that later points at a different address is outside these checks and outside the 92 egress checks. See [EGRESS_ALLOWLIST.md](EGRESS_ALLOWLIST.md).

5. **`uses_target` is off unless the tool sets it.** `write_note` in the nine-line profile does not set it. Its Target line stays the action binding. A tool that leaves the flag unset can still show a Target string that is not a destination argument. That is the published nine-line summary.

6. **The snapshot is a field, not a signature.** A process that can replace `resolved` and `summary_hash` together can present another snapshot. That is the same class of edit as replacing any other field on the approval object.

7. **The copy shares immutable strings.** Nested lists and dicts are new objects. A tainted string is the same object, so its label stays. Replacing a character in place is not what the copy stops. Replacing a nested list on the caller's object is.

Passing these checks shows that this reference behaved as the tables say on this machine. It does not show that a deployed assistant is safe. The five harness checks, the 92 egress checks, the 22 tool-pin checks, the 22 approval-summary checks, the 48 read-taint checks, and their vector files remain separate runs.
