"""Write vectors/single-use/single_use_vectors.json. Stdlib only.

    python3 -I -S vectors/single-use/build_vectors.py

The file is deterministic. Running this again should leave it byte-identical.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from run_vectors import NINE_LINE, SPEND_LINE, decide


OUT = os.path.join(HERE, "single_use_vectors.json")

CASES = [
    ("SU-01", "A second controller object is denied and the approval is not spent.", "second_object"),
    ("SU-02", "The legacy execute path records the approval, and a replay is denied.", "legacy_second"),
    ("SU-03", "A different approval id still runs.", "other_id"),
    ("SU-04", "A reused nonce is denied and the approval is not spent.", "nonce"),
    ("SU-05", "A second egress gate is denied and the approval is not spent.", "egress_second"),
    ("SU-06", "A second ledger commit is denied before append and is not spent.", "spend_second"),
    ("SU-07", "A cap denial does not record the approval and leaves spent false.", "cap_denial"),
    ("SU-08", "A tampered store fails closed and leaves spent false.", "tamper"),
    ("SU-09", "Truncating the store fails closed.", "truncate"),
    ("SU-10", "Rolling the store back to a valid prefix fails the witness closed.", "store_rollback"),
    ("SU-11", "Rolling the ledger back to a valid prefix fails the witness closed.", "ledger_rollback"),
    ("SU-12", "A garbage ledger fails the witness closed and does not spend.", "ledger_garbage"),
    ("SU-13", "Without a store, a second object can run the same approval id.", "no_store"),
    ("SU-14", "edit and delete on the store are refused.", "append_only"),
    ("SU-15", "A tainted approval id writes nothing and leaves spent false.", "tainted_id"),
    ("SU-16", "The nine-line summary and the spend example keep their hashes.", "anchors"),
    ("SU-17", "A symlink to the store is the same file, and a replay is denied.", "symlink"),
    ("SU-18", "Replacing the store while it is locked fails closed and writes nothing.", "replace_store"),
    ("SU-19", "Replacing the ledger while a reservation is held fails closed and writes nothing.", "replace_ledger"),
]


def main():
    cases = []
    for case_id, note, op in CASES:
        got = decide(op)
        cases.append({
            "head": got["head"],
            "id": case_id,
            "note": note,
            "op": op,
            "reason": got["reason"],
            "spent": got["spent"],
            "verdict": got["verdict"],
        })
    anchors = [item for item in cases if item["op"] == "anchors"][0]
    if anchors["verdict"] != "allow" or anchors["reason"] is not None:
        raise SystemExit("hash anchor drifted")
    doc = {
        "cases": cases,
        "nine_line_sha256": NINE_LINE,
        "profile": "single-use/1",
        "spend_example_sha256": SPEND_LINE,
    }
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("wrote %s (%d)" % (OUT, len(cases)))


if __name__ == "__main__":
    main()
