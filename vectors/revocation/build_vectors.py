"""Write vectors/revocation/revocation_vectors.json. Stdlib only.

    python3 -I -S vectors/revocation/build_vectors.py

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


OUT = os.path.join(HERE, "revocation_vectors.json")

CASES = [
    ("OC-01", "An approval with an empty cut-off record still runs.", "active"),
    ("OC-02", "Revoking that approval id denies the call and does not spend it.", "revoke_id"),
    ("OC-03", "A different approval id is not revoked.", "sibling"),
    ("OC-04", "revoke-all-before denies an approval issued one second earlier.", "before_earlier"),
    ("OC-05", "An approval issued at the cut-off timestamp is covered.", "before_equal"),
    ("OC-06", "An approval with no issued_at is denied once a revoke-all-before exists.", "before_missing"),
    ("OC-07", "A later revoke-all-before with a smaller timestamp does not revive.", "before_does_not_shrink"),
    ("OC-08", "A flipped byte in the record fails closed.", "tamper"),
    ("OC-09", "A rebuilt line whose hash matches the new bytes fails closed in this process.", "rewrite"),
    ("OC-10", "delete is refused and the approval stays revoked.", "append_only"),
    ("OC-11", "A delegated grant writes nothing and is not spent.", "bad_grant"),
    ("OC-12", "An egress approval one second past expiry is denied and not spent.", "egress_expired"),
    ("OC-13", "An egress approval six seconds before issued_at is not yet valid.", "egress_not_yet"),
    ("OC-14", "An egress approval five seconds before issued_at is still inside the window.", "egress_skew"),
    ("OC-15", "An egress approval at its expiry second is still inside the window.", "egress_at_expiry"),
    ("OC-16", "tighten denies an approval issued at the removal time.", "tighten_old"),
    ("OC-17", "An approval issued one second after tighten is a new grant.", "tighten_later"),
    ("OC-18", "A revoked spend does not append and is not spent.", "spend_revoked"),
    ("OC-19", "The tool-pin check denies a revoked approval.", "pin_revoked"),
    ("OC-20", "The approval-summary check denies a revoked approval.", "summary_revoked"),
    ("OC-21", "The nine-line summary and the spend example keep their hashes.", "anchors"),
    ("OC-22", "Re-binding an egress window after tighten is refused and the fetch stays denied.", "rebind_tighten"),
    ("OC-23", "Re-binding an egress window after revoke-all-before is refused and the fetch stays denied.", "rebind_before"),
]


def main():
    cases = []
    for case_id, note, op in CASES:
        got = decide(op)
        cases.append({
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
        "profile": "owner-cutoff/1",
        "default_egress_ttl_seconds": 900,
        "issued_clock_tolerance_seconds": 5,
        "nine_line_sha256": NINE_LINE,
        "spend_example_sha256": SPEND_LINE,
        "cases": cases,
    }
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("wrote %s (%d)" % (OUT, len(cases)))


if __name__ == "__main__":
    main()
