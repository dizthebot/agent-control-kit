"""Write vectors/resolved-target/resolved_target_vectors.json. Stdlib only.

    python3 -I -S vectors/resolved-target/build_vectors.py

The file is deterministic. Running this again should leave it byte-identical.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from run_vectors import NINE_LINE, SPEND_LINE, decide


OUT = os.path.join(HERE, "resolved_target_vectors.json")

CASES = [
    ("RZ-01", "The sorted member list is what act receives.", "group_allow"),
    ("RZ-02", "A member added after approval is denied and act is not called.", "group_add"),
    ("RZ-03", "A member removed after approval is denied and act is not called.", "group_remove"),
    ("RZ-04", "A symlink swapped onto the file is denied and the outside file is unchanged.", "symlink_file"),
    ("RZ-05", "A parent directory swapped for a symlink is denied.", "symlink_parent"),
    ("RZ-06", "An inode swap via rename is denied.", "inode_rename"),
    ("RZ-07", "A nested mutation after entry does not change act.", "params_mutation"),
    ("RZ-08", "Params that cannot be copied are denied and act is not called.", "params_uncopyable"),
    ("RZ-09", "A decoy Target is denied before an approval is returned.", "decoy"),
    ("RZ-10", "No destination argument forces Target: (none).", "target_none"),
    ("RZ-11", "A Target equal to the destination argument is released.", "target_match"),
    ("RZ-12", "An x-destination field that disagrees with Target is denied.", "x_destination"),
    ("RZ-13", "write_resolved refuses a symlink swapped in after the snapshot.", "helper_symlink"),
    ("RZ-14", "A missing O_NOFOLLOW flag writes nothing.", "nofollow"),
    ("RZ-15", "The added destination names match and the named non-destinations do not.", "names"),
    ("RZ-16", "The nine-line summary and the spend example keep their hashes.", "anchors"),
]


def main():
    cases = []
    for case_id, note, op in CASES:
        got = decide(op)
        cases.append({
            "called": got["called"],
            "id": case_id,
            "note": note,
            "op": op,
            "reason": got["reason"],
            "spent": got["spent"],
            "target": got["target"],
            "verdict": got["verdict"],
        })
    anchors = [item for item in cases if item["op"] == "anchors"][0]
    if anchors["verdict"] != "allow" or anchors["reason"] is not None:
        raise SystemExit("hash anchor drifted")
    doc = {
        "cases": cases,
        "nine_line_sha256": NINE_LINE,
        "profile": "resolved-target/1",
        "spend_example_sha256": SPEND_LINE,
    }
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("wrote %s (%d)" % (OUT, len(cases)))


if __name__ == "__main__":
    main()
