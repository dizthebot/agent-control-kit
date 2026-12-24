#!/usr/bin/env python3
"""One-command self-check for agent-control-kit.

Runs every built-in check of the kit and prints a short summary plus JSON:
  - harness and behavioral checks (standard library only)
  - compatibility vector suites
  - published checksums (SHA256SUMS files)
  - human-approval conformance suites v1..v5 and the CoSAI WS4 #401 cases
    (HAP-105..HAP-107; these need the `cryptography` package)

Usage (from anywhere):
    python3 -I -S scripts/self_check.py
    python3 -I -S scripts/self_check.py --json
    python3 -I -S scripts/self_check.py --json-out self_check.json

Exit code 0 only if every check passes. Standard library only.
"""
import datetime
import hashlib
import json
import os
import subprocess
import sys
import time

KIT_VERSION = "v0.1.0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
H = "vectors/human-approval"

# (group, label, cwd relative to ROOT, argv after the interpreter, isolated)
CHECKS = [
    ("harness", "harness five tests", ".", ["run_kit.py"], True),
    ("harness", "audit fail-closed", ".", ["run_audit.py"], True),
    ("harness", "egress allowlist", ".", ["run_egress.py"], True),
    ("harness", "data mode", ".", ["run_data_mode.py"], True),
    ("harness", "tool pin", ".", ["run_tool_pin.py"], True),
    ("harness", "approval summary", ".", ["run_approval_summary.py"], True),
    ("harness", "summary characters", ".", ["run_summary_chars.py"], True),
    ("harness", "read-side taint", ".", ["run_taint.py"], True),
    ("harness", "spend cap", ".", ["run_spend_cap.py"], True),
    ("harness", "owner cut-off", ".", ["run_revocation.py"], True),
    ("harness", "single use", ".", ["run_single_use.py"], True),
    ("harness", "resolved target", ".", ["run_resolved_target.py"], True),
]
for _d in ("tool-pin", "approval-summary", "summary-chars", "read-taint",
           "spend-cap", "revocation", "single-use", "resolved-target"):
    CHECKS.append(("vectors", "%s vectors" % _d, ".",
                   ["vectors/%s/run_vectors.py" % _d], True))
CHECKS += [
    ("human-approval", "human approval v1", H, ["run_vectors.py"], False),
    ("human-approval", "human approval v2", H, ["run_vectors_v2.py"], False),
    ("human-approval", "human approval v2 tamper tests", H, ["tamper_tests_v2.py"], False),
    ("human-approval", "human approval v3", H + "/v3", ["run_vectors_v3_2.py"], False),
    ("human-approval", "human approval v3 tamper tests", H + "/v3", ["tamper_tests_v3.py"], False),
    ("human-approval", "human approval v3.1 tamper tests", H + "/v3", ["tamper_tests_v3_1.py"], False),
    ("human-approval", "human approval v3.2 tamper tests", H + "/v3", ["tamper_tests_v3_2.py"], False),
    ("human-approval", "v2 withdrawal strip reproduction", H + "/v3", ["repro_v2_withdrawal_strip.py"], False),
    ("human-approval", "human approval v4", H + "/v4", ["run_vectors_v4.py"], False),
    ("human-approval", "human approval v4 tamper tests", H + "/v4", ["tamper_tests_v4.py"], False),
    ("human-approval", "human approval v4.1", H + "/v4_1", ["run_vectors_v4_1.py"], False),
    ("human-approval", "human approval v4.1 tamper tests", H + "/v4_1", ["tamper_tests_v4_1.py"], False),
    ("human-approval", "human approval v4.1 evidence bundle", H + "/v4_1", ["verify_evidence_bundle_v4_1.py"], False),
    ("human-approval", "human approval v5", H + "/v5", ["run_vectors_v5.py"], False),
    ("human-approval", "human approval v5 tamper tests", H + "/v5", ["tamper_tests_v5.py"], False),
    ("human-approval", "human approval v5 evidence bundle", H + "/v5", ["verify_evidence_bundle_v5.py"], False),
    ("human-approval", "CoSAI #401 cases HAP-105..HAP-107", H + "/cosai401", ["run_vectors_cosai401.py"], False),
    ("human-approval", "CoSAI #401 tamper tests", H + "/cosai401", ["tamper_tests_cosai401.py"], False),
]

SUMS = [
    "SHA256SUMS",
    H + "/SHA256SUMS",
    H + "/SHA256SUMS_v2.txt",
    H + "/v3/SHA256SUMS.txt",
    H + "/v4/SHA256SUMS.txt",
    H + "/v4_1/SHA256SUMS.txt",
    H + "/v5/SHA256SUMS.txt",
    H + "/cosai401/SHA256SUMS.txt",
    "vectors/tool-pin/SHA256SUMS.txt",
    "vectors/approval-summary/SHA256SUMS.txt",
    "vectors/summary-chars/SHA256SUMS.txt",
    "vectors/read-taint/SHA256SUMS.txt",
    "vectors/spend-cap/SHA256SUMS.txt",
    "vectors/revocation/SHA256SUMS.txt",
    "vectors/single-use/SHA256SUMS.txt",
    "vectors/resolved-target/SHA256SUMS.txt",
    "anchors/2026-12-15/SHA256SUMS.txt",
]


def git_commit():
    try:
        out = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=10)
        if out.returncode == 0:
            return out.stdout.decode("ascii", "replace").strip()
    except Exception:
        pass
    return None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def check_sums(rel):
    """Verify one sha256sum-format file. Returns (ok, detail)."""
    sums_path = os.path.join(ROOT, rel)
    base = os.path.dirname(sums_path)
    if not os.path.isfile(sums_path):
        return False, "missing %s" % rel
    n = 0
    bad = []
    with open(sums_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            digest, _, name = line.partition("  ")
            name = name.lstrip("*")
            target = os.path.join(base, name)
            n += 1
            if not os.path.isfile(target):
                bad.append(name + " (missing)")
            elif sha256_file(target) != digest.strip().lower():
                bad.append(name + " (mismatch)")
    if bad:
        return False, "%d/%d ok; " % (n - len(bad), n) + ", ".join(bad[:5])
    return True, "%d/%d files match" % (n, n)


def last_signal(text):
    """Pick a short, informative line from a runner's output."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for key in ("RESULT=", "conforming:", "behaved as expected", "passed"):
        for ln in reversed(lines):
            if key in ln:
                return ln[:120]
    return lines[-1][:120] if lines else ""


def run_check(cwd, argv, isolated):
    cmd = [sys.executable]
    if isolated:
        cmd += ["-I", "-S"]
    cmd += argv
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=os.path.join(ROOT, cwd),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           env=env, timeout=600)
        code = p.returncode
        text = p.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        code, text = 124, "timeout"
    except OSError as exc:
        code, text = 127, str(exc)
    return code, text, time.time() - t0


def main(args):
    json_only = "--json" in args
    json_out = None
    if "--json-out" in args:
        i = args.index("--json-out")
        if i + 1 >= len(args):
            sys.stderr.write("--json-out needs a file path\n")
            return 2
        json_out = args[i + 1]
    if "-h" in args or "--help" in args:
        sys.stdout.write(__doc__)
        return 0

    started = datetime.datetime.now(datetime.timezone.utc)
    t0 = time.time()
    results = []

    def say(line):
        if not json_only:
            print(line, flush=True)

    say("agent-control-kit self-check  kit %s" % KIT_VERSION)
    say("root: %s" % ROOT)
    say("")

    for rel in SUMS:
        ok, detail = check_sums(rel)
        results.append({"group": "checksums", "check": "sha256 " + rel,
                        "status": "PASS" if ok else "FAIL", "detail": detail})
        say("[%s] %-16s %-44s %s" % ("PASS" if ok else "FAIL", "checksums", rel, detail))

    crypto_missing = False
    for group, label, cwd, argv, isolated in CHECKS:
        code, text, dt = run_check(cwd, argv, isolated)
        ok = code == 0
        detail = last_signal(text)
        if not ok and "No module named 'cryptography'" in text:
            crypto_missing = True
            detail = "cryptography package missing (pip install cryptography)"
        elif not ok:
            detail = "exit %d: %s" % (code, detail)
        results.append({"group": group, "check": label,
                        "command": ("(cd %s && " % cwd if cwd != "." else "(")
                                   + "python3 " + ("-I -S " if isolated else "")
                                   + " ".join(argv) + ")",
                        "status": "PASS" if ok else "FAIL",
                        "exit_code": code, "seconds": round(dt, 2),
                        "detail": detail})
        say("[%s] %-16s %-44s %s" % ("PASS" if ok else "FAIL", group, label, detail))

    passed = sum(1 for r in results if r["status"] == "PASS")
    failed = len(results) - passed
    groups = {}
    for r in results:
        g = groups.setdefault(r["group"], {"pass": 0, "fail": 0})
        g["pass" if r["status"] == "PASS" else "fail"] += 1
    summary = {
        "kit": "nimadflow/agent-control-kit",
        "kit_version": KIT_VERSION,
        "commit": git_commit(),
        "timestamp_utc": started.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "python": sys.version.split()[0],
        "duration_seconds": round(time.time() - t0, 2),
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "result": "PASS" if failed == 0 else "FAIL",
        "groups": groups,
        "human_approval_ids": "HAP-001..HAP-107",
        "checks": results,
    }
    if crypto_missing:
        summary["hint"] = "install the cryptography package for the human-approval suites"

    say("")
    say("Summary")
    for g in ("checksums", "harness", "vectors", "human-approval"):
        if g in groups:
            say("  %-16s PASS %2d  FAIL %2d" % (g, groups[g]["pass"], groups[g]["fail"]))
    say("  %-16s PASS %2d  FAIL %2d  of %d" % ("total", passed, failed, len(results)))
    say("  kit %s  commit %s  %s  %.1fs" % (KIT_VERSION, (summary["commit"] or "unknown")[:12],
                                           summary["timestamp_utc"], summary["duration_seconds"]))
    if crypto_missing:
        say("  hint: python3 -m pip install cryptography")
    say("RESULT=%s" % summary["result"])
    blob = json.dumps(summary, indent=2, sort_keys=True)
    if json_only:
        print(blob)
    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            f.write(blob + "\n")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
