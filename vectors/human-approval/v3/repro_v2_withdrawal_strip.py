# SPDX-License-Identifier: Apache-2.0
"""repro_v2_withdrawal_strip.py - reproduces the v2 field-stripping issue described in ADVISORY_v2.md.

Loads the published v2 reference model and vectors (read-only) from a directory (default: the parent
directory, which is where the v2 files sit in the repository layout), removes 'withdrawal_view' from
the withdrawal steps of HAP-007 and HAP-008, and runs the unmodified v2 conforming verifier.
Usage: python3 repro_v2_withdrawal_strip.py [path-to-v2-folder]
"""
import copy, json, os, sys

here = os.path.dirname(os.path.abspath(__file__))
v2dir = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(here)
sys.dont_write_bytecode = True
sys.path.insert(0, v2dir)
from hap_model_v2 import Verifier  # the published v2 conforming verifier, unchanged

doc = json.load(open(os.path.join(v2dir, "hap_vectors_v2.json")))
fx = doc["fixture"]
by_id = {c["id"]: c for c in doc["cases"]}
exit_code = 0
for cid, steps in (("HAP-007", [0]), ("HAP-008", [1, 2])):
    c = by_id[cid]
    for label, strip in (("as published", False), ("withdrawal_view stripped", True)):
        v = Verifier(fx)
        out = []
        for i, st in enumerate(c["steps"]):
            r = copy.deepcopy(st["request"])
            if strip and i in steps:
                r.pop("withdrawal_view", None)
            g = v.evaluate(r)
            out.append(g["decision"])
        print("%s %-26s decisions=%s expected=%s" % (cid, label, out, [s["expected"]["decision"] for s in c["steps"]]))
print("A step whose approval was withdrawn is 'accept' when withdrawal_view is stripped: the v2 verifier treats the")
print("request as a v1 request and never evaluates approval_not_withdrawn or approval_not_expired.")
