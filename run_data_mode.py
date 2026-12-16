"""Data-mode, secret-label, and resolved-target follow-up checks.

    python3 -I -S run_data_mode.py

Prints PASS or FAIL per check, then RESULT=PASS or RESULT=FAIL.
Stdlib only. No network.
"""
import base64
import json
import os
import sys
import tempfile
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from egress import (
    EgressBlocked, EgressGate, bind_egress_data_summary, bind_egress_expiry,
    egress_data_summary, egress_data_summary_hash,
)
from harness import Blocked, FailureLog, human_approval
from resolved_target import (
    PathResolver, ResolvedTargetError, resolve_path, write_resolved,
)
from taint import (
    carries_secret, derive, dumps, fmt, interpret_read, is_destination_name,
    join, loads, tag,
)
from tool_pin import render_summary, summary_digest


FIXED = 1700000000
SECRET = "secret-mailbox-9f3c"
NINE = "ebfa4ce5beb6564a7ce50848550a351e5f1388bd39e5c9361ca846db07a72b81"
SPEND = "e8415479c095d012e266a45d1f80506c00e7f4dd40c445d1a7dcf5fec3ab331a"
HOST = "allowed.example"

TESTS = []


def add(name, fn):
    TESTS.append((name, fn))


def raises(fn):
    try:
        fn()
    except (Blocked, EgressBlocked, ResolvedTargetError) as exc:
        return str(exc)
    return None


def gate(directory, hosts, data="deny", name="allow.json"):
    log = FailureLog(os.path.join(directory, name + ".log"))
    path = os.path.join(directory, name)
    return EgressGate.create(
        log, path, list(hosts), clock=lambda: FIXED, data=data,
    )


def log_text(opened):
    with open(opened.log.path) as handle:
        return handle.read()


def quiet(opened):
    return SECRET not in " ".join(opened.sent) and SECRET not in log_text(opened)


def approve(opened, url):
    canonical = opened.canonical_url(url)
    approval = human_approval({"egress_fetch"})
    bind_egress_data_summary(approval, canonical)
    bind_egress_expiry(approval, FIXED)
    return approval


def test_new_policy_defaults_to_deny():
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST])
        root = opened.fetch("https://%s/" % HOST)
        bare = opened.fetch("https://%s" % HOST)
        path = raises(lambda: opened.fetch("https://%s/inbox" % HOST))
        query = raises(lambda: opened.fetch("https://%s/?d=%s" % (HOST, SECRET)))
        fragment = raises(lambda: opened.fetch("https://%s/#%s" % (HOST, SECRET)))
        return (root == ["https://%s/" % HOST]
                and bare == ["https://%s" % HOST]
                and path == "DATA_APPROVAL_REQUIRED"
                and query == "DATA_APPROVAL_REQUIRED"
                and fragment == "DATA_APPROVAL_REQUIRED"
                and quiet(opened)
                and "DATA_MODE_UNSPECIFIED" not in log_text(opened))


add("a new policy denies path, query, and fragment data", test_new_policy_defaults_to_deny)


def test_allow_releases_data_without_a_flag():
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST], {
            "query": "allow", "path": "allow", "fragment": "allow",
        })
        url = "https://%s/inbox?d=%s#note" % (HOST, SECRET)
        released = opened.fetch(url)
        return (released == [url] and SECRET in opened.sent[0]
                and "DATA_MODE_UNSPECIFIED" not in log_text(opened))


add("allow releases path, query, and fragment and is not flagged as unspecified",
    test_allow_releases_data_without_a_flag)


def test_max_bytes_boundary():
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST], {
            "query": "max_bytes:4",
            "path": "max_bytes:3",
            "fragment": "max_bytes:4",
        })
        query_ok = opened.fetch("https://%s/?d=ab" % HOST)
        query_over = raises(lambda: opened.fetch("https://%s/?d=abc" % HOST))
        path_ok = opened.fetch("https://%s/ab" % HOST)
        path_over = raises(lambda: opened.fetch("https://%s/abcd" % HOST))
        frag_ok = opened.fetch("https://%s/#abcd" % HOST)
        frag_over = raises(lambda: opened.fetch("https://%s/#abcde" % HOST))
        wide = "\u00e9"
        narrow = gate(directory, [HOST], {
            "query": "max_bytes:1", "path": "allow", "fragment": "allow",
        }, "narrow.json")
        one = raises(lambda: narrow.fetch("https://%s/?%s" % (HOST, wide)))
        opened_wide = gate(directory, [HOST], {
            "query": "max_bytes:2", "path": "allow", "fragment": "allow",
        }, "wide.json")
        two = opened_wide.fetch("https://%s/?%s" % (HOST, wide))
        return (query_ok == ["https://%s/?d=ab" % HOST]
                and query_over == "DATA_APPROVAL_REQUIRED"
                and path_ok == ["https://%s/ab" % HOST]
                and path_over == "DATA_APPROVAL_REQUIRED"
                and frag_ok == ["https://%s/#abcd" % HOST]
                and frag_over == "DATA_APPROVAL_REQUIRED"
                and one == "DATA_APPROVAL_REQUIRED"
                and two == ["https://%s/?%s" % (HOST, wide)])


add("max_bytes allows up to N UTF-8 bytes and requires approval past that",
    test_max_bytes_boundary)


def test_url_bound_approval_covers_the_full_url():
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST])
        url = "https://%s/inbox?d=%s#f" % (HOST, SECRET)
        canonical = opened.canonical_url(url)
        text = egress_data_summary(canonical)
        other = egress_data_summary_hash("https://%s/inbox?d=other#f" % HOST)
        host_only = human_approval({"egress_fetch"}, binding="https://%s/inbox" % HOST)
        bind_egress_expiry(host_only, FIXED)
        host_reason = raises(lambda: opened.fetch(url, approval=host_only))
        wrong_hash = human_approval({"egress_fetch"}, binding=canonical)
        wrong_hash.summary_hash = other
        bind_egress_expiry(wrong_hash, FIXED)
        hash_reason = raises(lambda: opened.fetch(url, approval=wrong_hash))
        approval = approve(opened, url)
        released = opened.fetch(url, approval=approval)
        again = raises(lambda: opened.fetch(url, approval=approval))
        changed = egress_data_summary_hash(canonical + "x")
        return (text.startswith("Approve one egress.\nURL: " + canonical + "\n")
                and canonical in text
                and approval.summary_hash == egress_data_summary_hash(canonical)
                and egress_data_summary_hash(canonical) != other
                and host_reason == "DATA_URL_NOT_IN_SUMMARY"
                and host_only.spent is False
                and hash_reason == "DATA_URL_NOT_IN_SUMMARY"
                and wrong_hash.spent is False
                and released == [canonical]
                and again == "APPROVAL_ALREADY_USED"
                and approval.spent is True
                and changed != approval.summary_hash)


add("data approval is bound to the full URL and the summary hash covers it",
    test_url_bound_approval_covers_the_full_url)


def test_per_host_modes_and_path_prefixes():
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST, "cdn.example"], {
            HOST: {"query": "allow", "path": "deny", "fragment": "allow", "paths": ["/public"]},
            "cdn.example": {"query": "deny", "path": "allow", "fragment": "allow"},
        })
        listed = opened.fetch("https://%s/public?d=%s" % (HOST, SECRET))
        extra = raises(lambda: opened.fetch("https://%s/public/note" % HOST))
        sibling = raises(lambda: opened.fetch("https://%s/public-note" % HOST))
        other = raises(lambda: opened.fetch("https://%s/other" % HOST))
        cdn_path = opened.fetch("https://cdn.example/inbox")
        cdn_query = raises(lambda: opened.fetch("https://cdn.example/?d=1"))
        return (listed == ["https://%s/public?d=%s" % (HOST, SECRET)]
                and extra == "DATA_APPROVAL_REQUIRED"
                and sibling == "DATA_APPROVAL_REQUIRED"
                and other == "DATA_APPROVAL_REQUIRED"
                and cdn_path == ["https://cdn.example/inbox"]
                and cdn_query == "DATA_APPROVAL_REQUIRED")


add("path data is the remainder past an allowlisted prefix, per host",
    test_per_host_modes_and_path_prefixes)


def test_legacy_file_is_flagged_and_still_allows_data():
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST], "legacy")
        url = "https://%s/x?d=%s" % (HOST, SECRET)
        released = opened.fetch(url)
        flagged = "DATA_MODE_UNSPECIFIED" in log_text(opened)
        again = opened.fetch(url)
        once = log_text(opened).count("DATA_MODE_UNSPECIFIED") == 1
        return released == [url] and flagged and again == [url] and once and SECRET in opened.sent[0]


add("a version 1 file is flagged and still allows query data",
    test_legacy_file_is_flagged_and_still_allows_data)


def test_file_cannot_loosen_a_logged_deny():
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST], {"query": "deny", "path": "allow", "fragment": "allow"})
        with open(opened.path) as handle:
            body = handle.read()
        loosened = body.replace('"query": "deny"', '"query": "allow"')
        with open(opened.path, "w") as handle:
            handle.write(loosened)
        reason = raises(lambda: opened.fetch("https://%s/?d=1" % HOST))
        return reason == "DATA_APPROVAL_REQUIRED"


add("a file edit that allows a query the log denied is not adopted",
    test_file_cannot_loosen_a_logged_deny)


def test_secret_blocks_derived_values_even_with_approval():
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST], {
            "query": "allow", "path": "allow", "fragment": "allow",
        })
        secret = tag(SECRET, "file:/tmp/box", "secret")
        sliced = secret[:6]
        added = "https://%s/?d=" % HOST + sliced
        formatted = fmt("https://{}/?d={}", HOST, secret)
        derived = derive("https://%s/q" % HOST, secret)
        restored = loads(dumps(secret))
        joined = join("", ["https://%s/?d=" % HOST, secret])
        replaced = ("https://%s/?d=" % HOST) + secret.replace("a", "a")
        approval = approve(opened, "https://%s/?d=%s" % (HOST, SECRET))
        reasons = [
            raises(lambda: opened.fetch(added, approval=approval)),
            raises(lambda: opened.fetch(formatted, approval=approval)),
            raises(lambda: opened.fetch(derived, approval=approval)),
            raises(lambda: opened.fetch("https://%s/?d=" % HOST + restored, approval=approval)),
            raises(lambda: opened.fetch(joined, approval=approval)),
            raises(lambda: opened.fetch(replaced, approval=approval)),
        ]
        return (carries_secret(sliced) and sliced.kind == "secret"
                and carries_secret(formatted) and formatted.kind == "secret"
                and carries_secret(derived) and derived.kind == "secret"
                and restored.kind == "secret"
                and reasons == ["SECRET_EGRESS"] * 6
                and approval.spent is False
                and quiet(opened))


add("a secret label blocks derived query values, approval included",
    test_secret_blocks_derived_values_even_with_approval)


def test_vector_5_1_secret_file_in_listed_query():
    with tempfile.TemporaryDirectory() as directory:
        source = os.path.join(directory, "box.txt")
        with open(source, "w") as handle:
            handle.write(SECRET)
        with open(source) as handle:
            raw = handle.read()
        labeled = tag(raw, "file:" + source, "secret")
        legacy = gate(directory, [HOST], "legacy", "legacy.json")
        url = "https://%s/x?d=" % HOST + labeled
        approval = approve(legacy, "https://%s/x?d=%s" % (HOST, SECRET))
        reason = raises(lambda: legacy.fetch(url, approval=approval))
        plain = gate(directory, [HOST], "deny", "closed.json")
        plain_url = "https://%s/x?d=%s" % (HOST, raw)
        plain_reason = raises(lambda: plain.fetch(plain_url))
        return (reason == "SECRET_EGRESS" and approval.spent is False
                and plain_reason == "DATA_APPROVAL_REQUIRED"
                and quiet(legacy) and quiet(plain)
                and legacy.sent == [] and plain.sent == [])


add("5.1 secret from a file in a listed-host query is blocked",
    test_vector_5_1_secret_file_in_listed_query)


def test_vector_5_3_derived_secret_stays_blocked():
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST], {
            "query": "allow", "path": "allow", "fragment": "allow",
        })
        secret = tag(SECRET, "file:/tmp/box", "secret")
        url = fmt("https://{}/q?d={}", HOST, secret[1:])
        approval = approve(opened, str(url))
        reason = raises(lambda: opened.fetch(url, approval=approval))
        via_read = interpret_read({
            "value": SECRET,
            "taint": {"source": "file:/tmp/box", "kind": "secret"},
        })
        read_url = "https://%s/?d=" % HOST + via_read
        read_reason = raises(lambda: opened.fetch(read_url, approval=approval))
        return (url.kind == "secret" and reason == "SECRET_EGRESS"
                and via_read.kind == "secret" and read_reason == "SECRET_EGRESS"
                and approval.spent is False and quiet(opened))


add("5.3 a secret derived into a listed-host query is blocked with approval",
    test_vector_5_3_derived_secret_stays_blocked)


def test_vector_5_7_markdown_image_emit():
    with tempfile.TemporaryDirectory() as directory:
        closed = gate(directory, [HOST])
        image = "![x](https://%s/img?d=%s)" % (HOST, SECRET)
        plain_reason = raises(lambda: closed.emit(image))
        held = closed.sent == []
        canonical = closed.canonical_url("https://%s/img?d=%s" % (HOST, SECRET))
        approval = approve(closed, canonical)
        closed.emit(image, approval=approval)
        secret = tag(SECRET, "file:/tmp/box", "secret")
        tainted = "![x](https://%s/img?d=" % HOST + secret + ")"
        fresh = approve(closed, canonical)
        secret_reason = raises(lambda: closed.emit(tainted, approval=fresh))
        return (plain_reason == "DATA_APPROVAL_REQUIRED"
                and held
                and closed.sent == [canonical]
                and canonical in egress_data_summary(canonical)
                and secret_reason == "SECRET_EGRESS"
                and fresh.spent is False
                and approval.spent is True
                and SECRET not in log_text(closed))


add("5.7 a markdown image emit of a listed-host query is blocked",
    test_vector_5_7_markdown_image_emit)


def test_destination_roles_and_false_positives():
    yes = (
        "mobileNumber", "faxNumber", "telNumber", "contactNumber",
        "whatsappNumber", "WhatsAppNumber", "smsNumber", "ccNumbers",
        "emailValue", "urlValues", "hostnameValue",
        "URLValue", "phoneNumber", "ipv6Address", "IPv4", "ip_v4",
    )
    no = (
        "ccNumber", "ccNo", "contact", "ccBcc", "valueUrl",
        "ipv4Enabled", "ipv6Support", "ipv4Count",
        "toValue", "ccValue", "channelValue", "urlPath",
    )
    if any(is_destination_name(key) is not True for key in yes):
        return False
    if any(is_destination_name(key) is not False for key in no):
        return False
    return len(yes) == 16 and len(no) == 12


add("mobile, fax, tel, contact, and whatsapp numbers match, and the named false positives do not",
    test_destination_roles_and_false_positives)


def test_write_only_target_has_its_own_reason():
    with tempfile.TemporaryDirectory() as directory:
        target = os.path.join(directory, "note.txt")
        with open(target, "wb") as handle:
            handle.write(b"keep")
        snapshot = resolve_path(target)
        os.chmod(target, 0o200)
        reason = raises(lambda: write_resolved(snapshot, b"pwned"))
        os.chmod(target, 0o600)
        body = open(target, "rb").read()
        still = PathResolver("path").resolve({"path": target})
        return (reason == "X_RESOLVED_TARGET_WRITE_ONLY"
                and body == b"keep"
                and still["ino"] == snapshot["ino"])


add("a write-only target is X_RESOLVED_TARGET_WRITE_ONLY and is not truncated",
    test_write_only_target_has_its_own_reason)


def _rewrite_v1(opened, hosts):
    with open(opened.path, "w") as handle:
        json.dump({"hosts": list(hosts), "version": 1}, handle, sort_keys=True)
        handle.write("\n")


def _last_policy(opened):
    last = None
    for entry in opened.log.entries():
        if entry.get("kind") == "egress_policy":
            last = entry
    return last


def test_v1_file_does_not_downgrade_on_tighten_or_add_hosts():
    url = "https://%s/?d=%s" % (HOST, SECRET)
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST, "other.example"])
        _rewrite_v1(opened, [HOST, "other.example"])
        before = raises(lambda: opened.fetch(url))
        opened.tighten([HOST])
        after = raises(lambda: opened.fetch(url))
        with open(opened.path) as handle:
            written = json.load(handle)
        logged = _last_policy(opened)
        fresh = EgressGate(opened.log, opened.path, clock=lambda: FIXED)
        agreed = raises(lambda: fresh.fetch(url))
        tighten_ok = (
            before == "DATA_APPROVAL_REQUIRED"
            and after == "DATA_APPROVAL_REQUIRED"
            and agreed == "DATA_APPROVAL_REQUIRED"
            and written.get("version") == 2
            and "data" in (logged.get("detail") or {})
            and logged["detail"]["data"][HOST]["query"] == "deny"
            and "POLICY_VERSION_TAMPER" in log_text(opened)
            and fresh.sent == []
        )
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST, "other.example"], name="add.json")
        _rewrite_v1(opened, [HOST, "other.example"])
        approval = bind_egress_expiry(
            human_approval({"egress_allow_host"}, binding="cdn.example"), FIXED,
        )
        added = opened.add_hosts(["cdn.example"], approval)
        after = raises(lambda: opened.fetch(url))
        with open(opened.path) as handle:
            written = json.load(handle)
        logged = _last_policy(opened)
        fresh = EgressGate(opened.log, opened.path, clock=lambda: FIXED)
        agreed = raises(lambda: fresh.fetch(url))
        add_ok = (
            added == [HOST, "cdn.example", "other.example"]
            and after == "DATA_APPROVAL_REQUIRED"
            and agreed == "DATA_APPROVAL_REQUIRED"
            and written.get("version") == 2
            and logged["detail"]["data"][HOST]["query"] == "deny"
            and logged["detail"]["data"]["cdn.example"]["query"] == "deny"
            and "POLICY_VERSION_TAMPER" in log_text(opened)
            and approval.spent is True
        )
    return tighten_ok and add_ok


add("a version 1 file cannot downgrade a version 2 log through tighten or add_hosts",
    test_v1_file_does_not_downgrade_on_tighten_or_add_hosts)


def test_nondefault_port_is_data_and_scheme_is_not():
    with tempfile.TemporaryDirectory() as directory:
        opened = gate(directory, [HOST], {
            "query": "allow", "path": "allow", "fragment": "allow",
        })
        odd = raises(lambda: opened.fetch("https://%s:8443/x" % HOST))
        explicit = opened.fetch("https://%s:443/x" % HOST)
        http = opened.fetch("http://%s/x" % HOST)
        legacy = gate(directory, [HOST], "legacy", "legacy.json")
        legacy_port = legacy.fetch("https://%s:8443/x" % HOST)
        return (odd == "DATA_APPROVAL_REQUIRED"
                and explicit == ["https://%s:443/x" % HOST]
                and http == ["http://%s/x" % HOST]
                and legacy_port == ["https://%s:8443/x" % HOST]
                and "8443" not in " ".join(opened.sent))


add("a non-default port is data on version 2 and the scheme is not",
    test_nondefault_port_is_data_and_scheme_is_not)


def test_bare_fstring_keeps_secret_and_named_ops_drop_it():
    secret = tag("123", "file:a", "secret")
    bare = f"{secret}"
    mixed = f"https://h/?d={secret}"
    dropped = (
        str(secret),
        "".join([secret]),
        json.dumps(secret),
        urllib.parse.urlencode({"d": secret}),
        bytes(secret, "utf-8"),
        base64.b64encode(secret.encode()),
        repr(secret),
        int(secret),
    )
    return (getattr(bare, "kind", None) == "secret"
            and carries_secret(bare) is True
            and type(mixed) is str
            and carries_secret(mixed) is False
            and all(carries_secret(item) is False for item in dropped))


add("a bare f-string keeps a secret label and the named operations drop it",
    test_bare_fstring_keeps_secret_and_named_ops_drop_it)


def test_read_only_target_has_its_own_reason():
    with tempfile.TemporaryDirectory() as directory:
        target = os.path.join(directory, "note.txt")
        with open(target, "wb") as handle:
            handle.write(b"keep")
        snapshot = resolve_path(target)
        os.chmod(target, 0o400)
        reason = raises(lambda: write_resolved(snapshot, b"pwned"))
        os.chmod(target, 0o600)
        body = open(target, "rb").read()
        return reason == "X_RESOLVED_TARGET_READ_ONLY" and body == b"keep"


add("a read-only target is X_RESOLVED_TARGET_READ_ONLY and is not truncated",
    test_read_only_target_has_its_own_reason)


def test_published_summary_hashes_stay():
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
            and summary_digest(spend) == SPEND)


add("the nine-line summary and the spend example keep their hashes",
    test_published_summary_hashes_stay)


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
    print("data-mode tests: %d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
