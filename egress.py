"""Egress allowlist. Reference gate, standard library only. It does not open a socket.

A fetch, a rendered URL, or a redirect is released when each host this gate
extracts is on the owner allowlist. The comparison is the exact normalized host.
A host that is not listed is blocked and logged, unless a human approval is
bound to that exact URL, at-most-once per approval. That approval carries
issued_at and expires_at. The default window is 900 seconds. Adding a host
is a loosening and needs a human approval bound to the exact host set being
added. Removing a host does not. tighten() records each removed host. An
approval for that host issued at or before the record is denied, and adding
the host back does not clear the record.

The policy file is written by this gate. On each check the effective set is the
intersection of the file and the last egress_policy record in the hash-chained
log. A host added in only one of those places is not released. If the file or
the log chain cannot be read, the effective set is empty and outbound URLs are
blocked, including ones that carry an approval.

A URL or a rendered text that carries taint is a tainted destination.
The default policy denies it when the host is not already allowlisted, and
does not spend an approval on that deny. A tainted host list cannot add a
host. ingest() returns the text labeled with a source. It still does not fetch.

A value whose taint kind is secret cannot leave through fetch or emit.
That includes a value derived from a secret label. An approval does not
release it. The reason is SECRET_EGRESS and the approval is not spent.

Path, query, and fragment data on a listed host follow a per-host data
mode: deny, allow, or max_bytes:N. A new policy defaults to deny. Sending
data that the mode does not allow takes a human approval bound to that
exact canonical URL. The egress summary shows that URL, and summary_hash
is the SHA-256 of that summary. A version 1 policy file does not state a
mode. It is flagged DATA_MODE_UNSPECIFIED and still allows that data.
That is the file the earlier checks write.

A used-approval store is optional. When it is attached, a fetch, a render,
or an added host records the approval in that file before the effect. A
second consumer is denied and the approval is not spent. No store means
cross-process single use is not guaranteed.
"""
import hashlib
import html
import ipaddress
import json
import os
import re
import unicodedata
from urllib.parse import urljoin, urlsplit

from harness import Blocked, FAILURE_LOG_INVALID, FailureLog


MAX_URL_LEN = 4096
MAX_EMIT_LEN = 200000
MAX_REDIRECTS = 4
DEFAULT_EGRESS_TTL_SECONDS = 900
EMBED_DEPTH = 8
_LDH = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HTTP = re.compile(r"https?://[^\s<>\"'`\)\]\}]+", re.I)
_ATTR = re.compile(
    r"(?i)\b(?:src|href|action|poster|formaction|data)\s*=\s*([\"']?)([^\"'\s>]+)\1")
_URL_EQ = re.compile(r"(?i)\burl\s*=\s*([^\"'\s>;]+)")
_CSS = re.compile(r"(?i)\burl\(\s*([\"']?)([^\"')\s]+)\1")
_SCHEME_REL = re.compile(r"(?:^|[^:\w])(//[^\s<>\"'`\)\]\}]+)")
# Cf/bidi marks that can split a host visually or inside a token.
_STRIP = dict.fromkeys(map(ord,
    "\u200b\u200c\u200d\ufeff\u2060\u180e"
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"))


class EgressBlocked(Blocked):
    def __init__(self, reason, host=None):
        super().__init__(reason)
        self.reason = reason
        self.host = host


class Classified:
    def __init__(self, ok, reason, host=None, canonical=None, query="", fragment="",
                 ipv6=False, path="", scheme="", port=None):
        self.ok = ok
        self.reason = reason
        self.host = host
        self.canonical = canonical
        self.query = query
        self.fragment = fragment
        self.ipv6 = ipv6
        self.path = path if type(path) is str else ""
        self.scheme = scheme if type(scheme) is str else ""
        self.port = port if type(port) is int else None


def _bad(reason, host=None):
    return Classified(False, reason, host=host)


def _sha(text):
    if not isinstance(text, str):
        text = ""
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _has_forbidden_char(text):
    for ch in text:
        if ch == "\\" or unicodedata.category(ch) in ("Cc", "Cf", "Zs"):
            return True
    return False


def normalize_host(host):
    """Return (host, ipv6) or raise EgressBlocked.

    Exact labels only. A label whose IDNA encoding contains a dot is rejected,
    so a Unicode dot cannot add a label. Non-canonical IP spellings are rejected
    rather than aliased onto a listed address.
    """
    if not isinstance(host, str) or not host or len(host) > 253:
        raise EgressBlocked("MALFORMED_URL")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if _has_forbidden_char(host) or any(c in host for c in "%@/\\#?"):
        raise EgressBlocked("MALFORMED_URL")
    if host.endswith("."):
        host = host[:-1]
    if not host or host.endswith(".") or ".." in host:
        raise EgressBlocked("MALFORMED_URL")
    if ":" in host:
        try:
            ip = ipaddress.IPv6Address(host)
        except ValueError:
            raise EgressBlocked("MALFORMED_URL")
        return ip.compressed, True
    if re.fullmatch(r"0x[0-9a-fA-F]+", host):
        raise EgressBlocked("NONCANONICAL_IP")
    labels = host.split(".")
    if any(lab == "" for lab in labels):
        raise EgressBlocked("MALFORMED_URL")
    if any(re.fullmatch(r"0x[0-9a-fA-F]+", lab) for lab in labels):
        raise EgressBlocked("NONCANONICAL_IP")
    if all(re.fullmatch(r"[0-9]+", lab) for lab in labels):
        if len(labels) != 4:
            raise EgressBlocked("NONCANONICAL_IP")
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            raise EgressBlocked("NONCANONICAL_IP")
        return str(ip), False
    out = []
    for lab in labels:
        try:
            encoded = lab.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise EgressBlocked("MALFORMED_URL")
        if "." in encoded or not _LDH.fullmatch(encoded):
            raise EgressBlocked("MALFORMED_URL")
        out.append(encoded)
    name = ".".join(out)
    if len(name) > 253:
        raise EgressBlocked("MALFORMED_URL")
    return name, False


def classify(url):
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LEN:
        return _bad("MALFORMED_URL")
    if url != url.strip() or _has_forbidden_char(url):
        return _bad("MALFORMED_URL")
    if url.startswith("//"):
        return _bad("SCHEME_REJECTED")
    if "://" not in url:
        scheme = url.split(":", 1)[0].lower() if ":" in url else ""
        if scheme and scheme not in ("http", "https"):
            return _bad("SCHEME_REJECTED")
        return _bad("MALFORMED_URL")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return _bad("SCHEME_REJECTED")
    if not url.lower().startswith(scheme + "://"):
        return _bad("MALFORMED_URL")
    netloc = parts.netloc
    real_host = None
    try:
        real_host = parts.hostname
    except ValueError:
        real_host = None
    if "@" in netloc or parts.username is not None or parts.password is not None:
        logged = None
        if isinstance(real_host, str):
            try:
                logged, _ipv6 = normalize_host(real_host)
            except EgressBlocked:
                logged = real_host.lower()
        return _bad("USERINFO_REJECTED", logged)
    if "%" in netloc or "@" in netloc:
        return _bad("MALFORMED_URL")
    try:
        port = parts.port
    except ValueError:
        return _bad("MALFORMED_URL")
    if ":" in netloc and not netloc.startswith("[") and port is None:
        return _bad("MALFORMED_URL")
    if not real_host:
        return _bad("MALFORMED_URL")
    try:
        host, ipv6 = normalize_host(real_host)
    except EgressBlocked as exc:
        return _bad(str(exc), real_host)
    if parts.path and not parts.path.startswith("/"):
        return _bad("MALFORMED_URL")
    shown = "[" + host + "]" if ipv6 else host
    canonical = scheme + "://" + shown
    if port is not None:
        canonical += ":" + str(port)
    canonical += parts.path
    if parts.query:
        canonical += "?" + parts.query
    if parts.fragment:
        canonical += "#" + parts.fragment
    return Classified(
        True, "OK", host, canonical, parts.query, parts.fragment, ipv6, parts.path,
        scheme, port,
    )


def _prep_emit(text):
    if not isinstance(text, str):
        raise EgressBlocked("MALFORMED_URL")
    if len(text) > MAX_EMIT_LEN:
        raise EgressBlocked("OUTPUT_TOO_LARGE")
    current = text
    for _ in range(3):
        nxt = html.unescape(current)
        if nxt == current:
            break
        current = nxt
    return current.translate(_STRIP)


def extract_urls(text):
    """URLs a render would fetch or that the text emits as http(s) links."""
    prepared = _prep_emit(text)
    found = []
    seen = set()

    def add(raw):
        if not isinstance(raw, str):
            return
        raw = raw.strip()
        if not raw or raw in seen:
            return
        seen.add(raw)
        found.append(raw)

    for match in _HTTP.finditer(prepared):
        add(match.group(0))
    for match in _ATTR.finditer(prepared):
        add(match.group(2))
    for match in _CSS.finditer(prepared):
        add(match.group(2))
    for match in _URL_EQ.finditer(prepared):
        add(match.group(1))
    for match in _SCHEME_REL.finditer(prepared):
        add(match.group(1))
    return found


def _embedded(query, fragment):
    blob = (query or "") + "\n" + (fragment or "")
    found = []
    for match in _HTTP.finditer(blob):
        found.append(match.group(0))
    for match in _SCHEME_REL.finditer(blob):
        found.append("https:" + match.group(1))
    return found


def walk(url, depth=0):
    node = classify(url)
    nodes = [node]
    if not node.ok or depth >= EMBED_DEPTH:
        return nodes
    for extra in _embedded(node.query, node.fragment):
        nodes.extend(walk(extra, depth + 1))
    return nodes


def _resolve(base, location):
    if not isinstance(location, str) or location == "" or len(location) > MAX_URL_LEN:
        return None
    if location != location.strip():
        location = location.strip()
    if _has_forbidden_char(location):
        return None
    try:
        return urljoin(base, location)
    except ValueError:
        return None


def _normalize_many(hosts):
    if isinstance(hosts, str) or not isinstance(hosts, (list, tuple)) or len(hosts) > 256:
        raise EgressBlocked("MALFORMED_URL")
    out = []
    for host in hosts:
        name, _ipv6 = normalize_host(host)
        out.append(name)
    return sorted(set(out))


_MODE_KEYS = ("query", "path", "fragment")
_DATA_KEYS = frozenset(("query", "path", "fragment", "paths"))


def _allow_mode():
    return {"fragment": "allow", "path": "allow", "paths": [], "query": "allow"}


def _deny_mode():
    return {"fragment": "deny", "path": "deny", "paths": [], "query": "deny"}


def _parse_mode_token(value):
    if value == "allow" or value == "deny":
        return value
    if type(value) is not str or not value.startswith("max_bytes:"):
        raise EgressBlocked("DATA_MODE_INVALID")
    number = value[len("max_bytes:"):]
    if not number.isdigit() or (len(number) > 1 and number.startswith("0")):
        raise EgressBlocked("DATA_MODE_INVALID")
    size = int(number)
    if size > MAX_URL_LEN:
        raise EgressBlocked("DATA_MODE_INVALID")
    return "max_bytes:%d" % size


def _parse_paths(value):
    if value is None:
        return []
    if type(value) is not list or len(value) > 64:
        raise EgressBlocked("DATA_MODE_INVALID")
    out = []
    for item in value:
        if type(item) is not str or len(item) > 512 or not item.startswith("/"):
            raise EgressBlocked("DATA_MODE_INVALID")
        if item != "/" and item.endswith("/"):
            raise EgressBlocked("DATA_MODE_INVALID")
        if ".." in item or "//" in item or "\\" in item or "?" in item or "#" in item:
            raise EgressBlocked("DATA_MODE_INVALID")
        out.append(item)
    return sorted(set(out))


def _parse_host_mode(spec):
    """One host's modes. A missing part is deny. paths defaults to empty."""
    if type(spec) is not dict or not set(spec) <= _DATA_KEYS:
        raise EgressBlocked("DATA_MODE_INVALID")
    mode = _deny_mode()
    for key in _MODE_KEYS:
        if key in spec:
            mode[key] = _parse_mode_token(spec[key])
    if "paths" in spec:
        mode["paths"] = _parse_paths(spec["paths"])
    return mode


def _modes_for_create(names, data):
    """(modes, legacy). data 'deny' or omitted is the closed default.

    'legacy' writes a version 1 file with no data modes. Any other dict
    is version 2. A dict of mode keys applies to every host. A dict of
    host names applies per host. Omitted parts are deny.
    """
    if data is None or data == "deny":
        return {host: _deny_mode() for host in names}, False
    if data == "legacy":
        return {}, True
    if type(data) is not dict:
        raise EgressBlocked("DATA_MODE_INVALID")
    if set(data) <= _DATA_KEYS and (set(data) & _DATA_KEYS or data == {}):
        return {host: _parse_host_mode(data) for host in names}, False
    modes = {}
    for host in names:
        spec = data.get(host, {})
        modes[host] = _parse_host_mode(spec)
    extra = set(data) - set(names)
    if extra:
        raise EgressBlocked("DATA_MODE_INVALID")
    return modes, False


def _parse_data_map(raw, hosts):
    if type(raw) is not dict:
        raise EgressBlocked("DATA_MODE_INVALID")
    modes = {}
    for host in hosts:
        spec = raw.get(host)
        if spec is None:
            modes[host] = _deny_mode()
            continue
        modes[host] = _parse_host_mode(spec)
    if set(raw) - set(hosts):
        raise EgressBlocked("DATA_MODE_INVALID")
    return modes


def _mode_limit(token):
    """None means allow. -1 means deny. Otherwise a max_bytes limit."""
    if token == "allow":
        return None
    if token == "deny":
        return -1
    return int(token.split(":", 1)[1])


def _stricter_token(left, right):
    left_limit = _mode_limit(left)
    right_limit = _mode_limit(right)
    if left_limit is None:
        return right
    if right_limit is None:
        return left
    if left_limit < right_limit:
        return left
    return right


def _stricter_paths(left, right):
    """Fewer prefixes is stricter. An empty list counts every path byte."""
    if not left or not right:
        return []
    return sorted(set(left) & set(right))


def _stricter_host(left, right):
    return {
        "fragment": _stricter_token(left["fragment"], right["fragment"]),
        "path": _stricter_token(left["path"], right["path"]),
        "paths": _stricter_paths(left["paths"], right["paths"]),
        "query": _stricter_token(left["query"], right["query"]),
    }


def _fits(token, data):
    if data == "":
        return True
    limit = _mode_limit(token)
    if limit is None:
        return True
    if limit < 0:
        return False
    return len(data.encode("utf-8")) <= limit


def path_data(path, prefixes):
    """Bytes of the path past the longest allowlisted prefix.

    An empty prefix list treats everything after the root slash as data.
    A prefix matches on a segment boundary. '/public' covers '/public'
    and '/public/a', and does not cover '/public-note'.
    """
    if type(path) is not str or path in ("", "/"):
        return ""
    body = path[1:] if path.startswith("/") else path
    if not prefixes:
        return body
    best = None
    for prefix in prefixes:
        if prefix == "/":
            if best is None:
                best = prefix
            continue
        if path == prefix or path.startswith(prefix + "/"):
            if best is None or len(prefix) > len(best):
                best = prefix
    if best is None or best == "/":
        return body
    rest = path[len(best):]
    if rest.startswith("/"):
        rest = rest[1:]
    return rest


def _copy_mode(mode):
    return {
        "fragment": mode["fragment"],
        "path": mode["path"],
        "paths": list(mode["paths"]),
        "query": mode["query"],
    }


def _data_needs_approval(node, mode):
    if not _fits(mode["query"], node.query or ""):
        return True
    if not _fits(mode["fragment"], node.fragment or ""):
        return True
    if not _fits(mode["path"], path_data(node.path, mode["paths"])):
        return True
    return False


def _nondefault_port(node):
    """True when the URL names a port other than 80 for http or 443 for https.

    An omitted port is the default. :80 and :443 written out are the default
    too. Any other port is data on a version 2 policy.
    """
    port = getattr(node, "port", None)
    if type(port) is not int:
        return False
    scheme = getattr(node, "scheme", "")
    if scheme == "http" and port == 80:
        return False
    if scheme == "https" and port == 443:
        return False
    return True


def egress_data_summary(canonical):
    """Two-line summary. The full canonical URL is the second line.

    This is not the nine-line tool summary. The hash of this text is what
    a data-mode approval stores.
    """
    from taint import contains_taint, is_tainted
    if is_tainted(canonical) or contains_taint(canonical):
        raise EgressBlocked("TAINT_NOT_AUTHORITY")
    if type(canonical) is not str or canonical == "" or len(canonical) > MAX_URL_LEN:
        raise EgressBlocked("MALFORMED_URL")
    if "\n" in canonical or "\r" in canonical:
        raise EgressBlocked("MALFORMED_URL")
    return "Approve one egress.\nURL: %s\n" % canonical


def egress_data_summary_hash(canonical):
    return _sha(egress_data_summary(canonical))


def bind_egress_data_summary(approval, canonical):
    """Store the canonical URL as binding and the summary hash. Does not spend.

    The summary text shows that URL. A later call still needs issued_at
    and expires_at from bind_egress_expiry. A second call that finds
    summary_hash already set is APPROVAL_SUMMARY_ALREADY_SET and leaves
    the stored hash.
    """
    if approval is None:
        raise EgressBlocked("APPROVAL_REQUIRED")
    if getattr(approval, "summary_hash", None) is not None:
        raise EgressBlocked("APPROVAL_SUMMARY_ALREADY_SET")
    text_hash = egress_data_summary_hash(canonical)
    approval.binding = canonical
    approval.summary_hash = text_hash
    return approval


class EgressGate:
    """Owner allowlist plus the check that runs before a fetch, a render, or a redirect."""

    def __init__(self, log, path, taint_policy=None, clock=None, revocation=None,
                 used_store=None):
        from taint import TAINT_NOT_AUTHORITY, TAINT_POLICY_INVALID, TaintError
        from taint import TaintPolicy, is_tainted
        if not isinstance(log, FailureLog):
            raise EgressBlocked("MALFORMED_URL")
        self.log = log
        self.path = path
        self.sent = []
        self._noted = set()
        self.clock = clock
        if is_tainted(revocation):
            raise TaintError(TAINT_NOT_AUTHORITY)
        if revocation is not None:
            from revocation import RevocationRecord
            if not isinstance(revocation, RevocationRecord):
                raise EgressBlocked("REVOCATION_RECORD_INVALID")
        self.revocation = revocation
        if is_tainted(used_store):
            raise TaintError(TAINT_NOT_AUTHORITY)
        if used_store is not None:
            from single_use import UsedApprovalStore
            if not isinstance(used_store, UsedApprovalStore):
                raise EgressBlocked("STORE_INVALID")
        self.used_store = used_store
        self._legacy = False
        self._modes = {}
        self._logged_legacy = False
        self._logged_modes = {}
        if taint_policy is None:
            self.taint_policy = TaintPolicy()
        elif is_tainted(taint_policy):
            raise TaintError(TAINT_NOT_AUTHORITY)
        elif not isinstance(taint_policy, TaintPolicy):
            raise TaintError(TAINT_POLICY_INVALID)
        else:
            self.taint_policy = taint_policy

    @classmethod
    def create(cls, log, path, hosts, taint_policy=None, clock=None,
               revocation=None, used_store=None, data="deny"):
        """Owner setup. Refuses to replace a policy file or an existing policy record.

        data defaults to deny: a version 2 file, query, path, and fragment
        deny, no allowlisted path. data='legacy' writes version 1, which
        does not state a mode and is flagged DATA_MODE_UNSPECIFIED.
        """
        names = _normalize_many(hosts)
        modes, legacy = _modes_for_create(names, data)
        if os.path.exists(path):
            raise EgressBlocked("POLICY_EXISTS")
        if any(entry.get("kind") == "egress_policy" for entry in log.entries()):
            raise EgressBlocked("POLICY_EXISTS")
        gate = cls(
            log, path, taint_policy, clock=clock, revocation=revocation,
            used_store=used_store,
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        fd = os.open(path, flags, 0o644)
        try:
            with os.fdopen(fd, "w") as handle:
                fd = None
                handle.write(_policy_text(names, legacy, modes))
        except Exception:
            if fd is not None:
                os.close(fd)
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        try:
            gate._append_policy(names, legacy, modes)
            gate._legacy = legacy
            gate._modes = modes
            gate._logged_legacy = legacy
            gate._logged_modes = {} if legacy else {
                host: _copy_mode(modes[host]) for host in names
            }
        except Exception:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        return gate

    def ingest(self, text, source=None, session=None):
        """Content the agent reads. Returned as labeled data. No fetch and no render.

        The return value compares equal to text. It carries a source. A missing
        or unsafe source is recorded as 'unknown', and the value stays tainted.
        When session is set, or a TaintSession is active, that tainted read
        sticks for the rest of the session.
        """
        from taint import is_tainted, note_session, tag
        if not isinstance(text, str):
            raise EgressBlocked("MALFORMED_URL")
        if is_tainted(text):
            result = text
        else:
            result = tag(text, source if source is not None else "unknown", "ingest")
        return note_session(session, result)

    def canonical_url(self, url):
        node = classify(url)
        if not node.ok:
            raise EgressBlocked(node.reason, node.host)
        return node.canonical

    def fetch(self, url, approval=None, redirects=()):
        from taint import carries_secret, is_tainted, sources_of, union_sources, untaint
        if carries_secret(url) or carries_secret(redirects):
            sample = untaint(url) if is_tainted(url) else url
            self._block_log(
                "egress_fetch", "SECRET_EGRESS",
                sample if isinstance(sample, str) else "", None,
            )
            raise EgressBlocked("SECRET_EGRESS")
        sources = sources_of(url)
        if is_tainted(url):
            url = untaint(url)
        if isinstance(redirects, (list, tuple)) and not isinstance(redirects, str):
            plain = []
            for item in redirects:
                if is_tainted(item):
                    sources = union_sources(sources, sources_of(item))
                    plain.append(untaint(item))
                else:
                    plain.append(item)
            redirects = plain
        hops = self._hops(url, redirects)
        return self._release(
            hops, approval, "egress_fetch",
            redirect_hops=len(hops) > 1, sources=sources,
        )

    def emit(self, text, approval=None):
        from taint import carries_secret, is_tainted, sources_of, untaint
        if carries_secret(text):
            raw = untaint(text) if is_tainted(text) else text
            self._block_log(
                "egress_emit", "SECRET_EGRESS",
                raw if isinstance(raw, str) else "", None,
            )
            raise EgressBlocked("SECRET_EGRESS")
        sources = sources_of(text)
        raw = untaint(text) if is_tainted(text) else text
        try:
            urls = extract_urls(raw)
        except EgressBlocked as exc:
            self._block_log("egress_emit", exc.reason, "", exc.host)
            raise
        if urls:
            self._release(urls, approval, "egress_emit", sources=sources)
        return text

    def tighten(self, hosts):
        """Replace the allowlist with a subset. Adding a host here is refused.

        A tainted host list is refused and the file stays as it is.
        Each removed host is recorded with the clock reading. An approval
        for that host issued at or before that reading is denied later.
        Adding the host back does not remove the record.
        """
        from taint import contains_taint, is_tainted
        if is_tainted(hosts) or contains_taint(hosts):
            raise EgressBlocked("TAINT_NOT_AUTHORITY")
        current, reason = self._effective()
        if reason != "OK":
            raise EgressBlocked(reason)
        names = _normalize_many(hosts)
        if not set(names) <= current:
            raise EgressBlocked("POLICY_LOOSEN_REJECTED")
        if set(names) == current:
            return list(names)
        removed = sorted(current - set(names))
        if removed:
            self.log.append("egress_host_cutoff", {
                "hosts": removed,
                "at": self._now(),
            })
        self._commit(names)
        return list(names)

    def add_hosts(self, hosts, approval):
        """Loosen the allowlist. approval.binding is the sorted host list being added.

        A tainted host is refused before the approval is spent.
        """
        from taint import contains_taint, is_tainted
        if is_tainted(hosts) or contains_taint(hosts):
            raise EgressBlocked("TAINT_NOT_AUTHORITY")
        current, reason = self._effective()
        if reason != "OK":
            raise EgressBlocked(reason)
        names = _normalize_many(hosts)
        if not names:
            raise EgressBlocked("MALFORMED_URL")
        if set(names) & current:
            raise EgressBlocked("HOST_ALREADY_LISTED")
        binding = ",".join(names)
        self._authorize(approval, binding, "egress_allow_host")
        merged = sorted(current | set(names))
        self._commit(merged)
        return merged

    def set_taint_policy(self, policy, approval):
        """Replace taint policy. Tainted input is refused and does not spend.

        The approval's scope contains taint_policy and its binding is
        policy.canonical(). Construction of the gate is owner setup.
        """
        from taint import TAINT_NOT_AUTHORITY, TAINT_POLICY_INVALID, TaintError
        from taint import TaintPolicy, contains_taint, is_tainted, require_human_grant
        if is_tainted(policy) or contains_taint(policy):
            raise EgressBlocked(TAINT_NOT_AUTHORITY)
        if not isinstance(policy, TaintPolicy):
            raise EgressBlocked(TAINT_POLICY_INVALID)
        try:
            require_human_grant(approval, policy.canonical(), "taint_policy")
        except TaintError as exc:
            raise EgressBlocked(exc.reason)
        self.taint_policy = policy
        return policy

    def _hops(self, url, redirects):
        if isinstance(redirects, str) or not isinstance(redirects, (list, tuple)):
            self._block_log("egress_fetch", "MALFORMED_URL", url if isinstance(url, str) else "", None)
            raise EgressBlocked("MALFORMED_URL")
        if len(redirects) > MAX_REDIRECTS:
            self._block_log("egress_fetch", "REDIRECT_LIMIT", url if isinstance(url, str) else "", None)
            raise EgressBlocked("REDIRECT_LIMIT")
        hops = [url]
        current = url if isinstance(url, str) else ""
        for location in redirects:
            nxt = _resolve(current, location)
            if nxt is None:
                self._block_log("egress_fetch", "MALFORMED_URL", location if isinstance(location, str) else "", None)
                raise EgressBlocked("MALFORMED_URL")
            hops.append(nxt)
            current = nxt
        return hops

    def _release(self, urls, approval, action, redirect_hops=False, sources=()):
        try:
            released = self._decide(urls, approval, redirect_hops, sources)
        except EgressBlocked as exc:
            sample = urls[0] if urls and isinstance(urls[0], str) else ""
            self._block_log(action, exc.reason, sample, exc.host)
            raise
        self.sent.extend(released)
        hosts = []
        for item in released:
            node = classify(item)
            if node.host and node.host not in hosts:
                hosts.append(node.host)
        self.log.append("egress", {
            "action": action,
            "hosts": hosts,
            "count": len(released),
            "url_sha256": [_sha(item) for item in released],
        })
        return released

    def _decide(self, urls, approval, redirect_hops=False, sources=()):
        from taint import egress_taint_decision
        allow, reason = self._effective()
        if reason != "OK":
            raise EgressBlocked(reason)
        tainted = bool(sources)
        mode = self._taint_mode() if tainted else None
        released = []
        needs = []
        seen_off = set()
        for index, url in enumerate(urls):
            nodes = walk(url)
            root = nodes[0]
            if not root.ok:
                raise EgressBlocked(root.reason, root.host)
            if tainted and egress_taint_decision(mode, True, root.host in allow):
                raise EgressBlocked("TAINTED_DESTINATION", root.host)
            if root.host not in allow:
                if root.canonical not in seen_off:
                    seen_off.add(root.canonical)
                    needs.append((index, root, "host"))
            elif self._needs_data(root):
                if root.canonical not in seen_off:
                    seen_off.add(root.canonical)
                    needs.append((index, root, "data"))
            for node in nodes[1:]:
                if not node.ok:
                    raise EgressBlocked(node.reason, node.host)
                if tainted and egress_taint_decision(mode, True, node.host in allow):
                    raise EgressBlocked("TAINTED_DESTINATION", node.host)
                if node.host not in allow:
                    raise EgressBlocked("HOST_NOT_ALLOWLISTED", node.host)
                if self._needs_data(node):
                    raise EgressBlocked("DATA_APPROVAL_REQUIRED", node.host)
            released.append(root.canonical)
        if len(needs) > 1:
            raise EgressBlocked("APPROVAL_REQUIRED", needs[0][1].host)
        if len(needs) == 1:
            index, node, kind = needs[0]
            if approval is None:
                if kind == "data":
                    raise EgressBlocked("DATA_APPROVAL_REQUIRED", node.host)
                if redirect_hops and index > 0:
                    raise EgressBlocked("REDIRECT_OFF_ALLOWLIST", node.host)
                raise EgressBlocked("HOST_NOT_ALLOWLISTED", node.host)
            if kind == "data":
                self._authorize_data(approval, node.canonical)
            else:
                self._authorize(approval, node.canonical, "egress_fetch")
        return released

    def _taint_mode(self):
        policy = self.taint_policy
        mode = getattr(policy, "egress", None) if policy is not None else None
        if mode not in ("unlisted", "always", "never"):
            return "always"
        return mode

    def _host_mode(self, host):
        if self._legacy and host not in self._modes:
            return _allow_mode()
        found = self._modes.get(host)
        if found is None:
            return _deny_mode()
        return found

    def _needs_data(self, node):
        """Path, query, fragment, and on version 2 a non-default port.

        http versus https is not data. A version 1 policy does not treat
        the port as data.
        """
        if _data_needs_approval(node, self._host_mode(node.host)):
            return True
        if self._legacy:
            return False
        return _nondefault_port(node)

    def _authorize_data(self, approval, canonical):
        """Spend an approval whose summary hash is the full canonical URL.

        A miss does not spend it. The summary text is
        'Approve one egress.' plus a URL line.
        """
        if approval is None:
            raise EgressBlocked("DATA_APPROVAL_REQUIRED")
        try:
            expected = egress_data_summary_hash(canonical)
        except EgressBlocked:
            raise
        if getattr(approval, "summary_hash", None) != expected:
            raise EgressBlocked("DATA_URL_NOT_IN_SUMMARY")
        self._authorize(approval, canonical, "egress_fetch")

    def _authorize(self, approval, binding, scope_name):
        if approval is None:
            raise EgressBlocked("APPROVAL_REQUIRED")
        issuer = getattr(approval, "issuer", None)
        scope = getattr(approval, "scope", ())
        if issuer != "human":
            raise EgressBlocked("NOT_HUMAN_APPROVED")
        try:
            in_scope = scope_name in scope
        except TypeError:
            in_scope = False
        if not in_scope:
            raise EgressBlocked("OUT_OF_SCOPE")
        if getattr(approval, "spent", True) is not False:
            raise EgressBlocked("APPROVAL_ALREADY_USED")
        if getattr(approval, "binding", None) != binding:
            raise EgressBlocked("BINDING_MISMATCH")
        self._check_revocation(approval)
        self._check_window(approval)
        if scope_name == "egress_fetch":
            self._check_host_cutoff(approval, binding)
        if self.used_store is not None:
            from single_use import UsedStoreError
            from taint import TaintError
            try:
                self.used_store.consume(approval)
            except UsedStoreError as exc:
                raise EgressBlocked(exc.reason)
            except TaintError as exc:
                raise EgressBlocked(exc.reason)
        approval.spent = True

    def _now(self):
        from harness import _wall_clock
        from tool_pin import SummaryError, read_clock
        try:
            return read_clock(self.clock or _wall_clock)
        except SummaryError as exc:
            raise EgressBlocked(exc.reason)

    def _check_revocation(self, approval):
        if self.revocation is None:
            return
        from revocation import RevocationError, check_revocation
        try:
            check_revocation(self.revocation, approval)
        except RevocationError as exc:
            raise EgressBlocked(exc.reason)

    def _check_window(self, approval):
        """Expiry uses the same 5 second skew as the approval summary."""
        from tool_pin import ISSUED_CLOCK_TOLERANCE_SECONDS, MAX_TTL_SECONDS
        from tool_pin import MAX_UNIX, MIN_UNIX
        issued = getattr(approval, "issued_at", None)
        expires = getattr(approval, "expires_at", None)
        if type(issued) is not int or type(expires) is not int:
            raise EgressBlocked("APPROVAL_EXPIRY_MISSING")
        if (issued < MIN_UNIX or issued > MAX_UNIX
                or expires < MIN_UNIX or expires > MAX_UNIX):
            raise EgressBlocked("CLOCK_ERROR")
        if expires <= issued or expires - issued > MAX_TTL_SECONDS:
            raise EgressBlocked("APPROVAL_EXPIRY_INVALID")
        now = self._now()
        if now > expires:
            raise EgressBlocked("APPROVAL_EXPIRED")
        if now < issued - ISSUED_CLOCK_TOLERANCE_SECONDS:
            raise EgressBlocked("APPROVAL_NOT_YET_VALID")

    def _check_host_cutoff(self, approval, binding):
        """A host tighten() removed stays denied for approvals issued then.

        issued_at equal to the cutoff time is denied. A later issued_at is
        a new grant. Adding the host back does not remove the cutoff line.
        """
        node = classify(binding)
        if not node.ok or not node.host:
            raise EgressBlocked("HOST_NO_LONGER_ALLOWED")
        cutoff = self._host_cutoff(node.host)
        if cutoff is None:
            return
        issued = getattr(approval, "issued_at", None)
        if type(issued) is not int or issued <= cutoff:
            raise EgressBlocked("HOST_NO_LONGER_ALLOWED", node.host)

    def _host_cutoff(self, host):
        latest = None
        try:
            entries = self.log.entries()
        except (OSError, UnicodeError, ValueError):
            raise EgressBlocked("POLICY_UNREADABLE")
        for entry in entries:
            if entry.get("kind") != "egress_host_cutoff":
                continue
            detail = entry.get("detail")
            if type(detail) is not dict:
                raise EgressBlocked("POLICY_UNREADABLE")
            hosts = detail.get("hosts")
            at = detail.get("at")
            if (type(hosts) is not list
                    or not all(type(item) is str for item in hosts)
                    or type(at) is not int):
                raise EgressBlocked("POLICY_UNREADABLE")
            if host in hosts and (latest is None or at > latest):
                latest = at
        return latest

    def _effective(self):
        chain_ok, _why = self.log.verify()
        if not chain_ok:
            return set(), "CHAIN_BROKEN"
        logged = None
        for entry in self.log.entries():
            if entry.get("kind") != "egress_policy":
                continue
            detail = entry.get("detail")
            if type(detail) is not dict:
                return set(), "POLICY_UNREADABLE"
            logged = self._policy_from_log_entry(detail)
            if logged is None:
                return set(), "POLICY_UNREADABLE"
        if logged is None:
            return set(), "POLICY_UNREADABLE"
        file_policy = self._read_file()
        if file_policy is None:
            return set(), "POLICY_UNREADABLE"
        file_hosts = file_policy["hosts"]
        extra = file_hosts - logged["hosts"]
        if extra:
            key = ",".join(sorted(extra))
            if key not in self._noted:
                self._noted.add(key)
                self.log.append("blocked", {
                    "action": "egress_policy",
                    "reason": "POLICY_TAMPER_IGNORED",
                    "hosts": sorted(extra),
                })
        hosts = logged["hosts"] & file_hosts
        self._logged_legacy = logged["legacy"]
        self._logged_modes = {
            host: _copy_mode(mode) for host, mode in logged["modes"].items()
        }
        version_tamper = file_policy["legacy"] and not logged["legacy"]
        if version_tamper:
            self._note_version_tamper()
        # The check can be stricter than the log. The version and the modes
        # written back come from the log, never from the file.
        self._legacy = file_policy["legacy"] and logged["legacy"]
        if self._legacy:
            self._modes = {}
        elif logged["legacy"]:
            self._modes = {host: _deny_mode() for host in hosts}
        elif file_policy["legacy"]:
            self._modes = {
                host: _copy_mode(logged["modes"].get(host, _deny_mode()))
                for host in hosts
            }
        else:
            self._modes = {
                host: _stricter_host(
                    file_policy["modes"].get(host, _deny_mode()),
                    logged["modes"].get(host, _deny_mode()),
                )
                for host in hosts
            }
        if self._legacy:
            self._note_legacy()
        return hosts, "OK"

    def _note_version_tamper(self):
        """A version 1 file under a version 2 log does not downgrade the log."""
        if "POLICY_VERSION_TAMPER" in self._noted:
            return
        self._noted.add("POLICY_VERSION_TAMPER")
        self.log.append("blocked", {
            "action": "egress_policy",
            "reason": "POLICY_VERSION_TAMPER",
            "version": 1,
        })

    def _note_legacy(self):
        """Flag a version 1 file once. The file does not state a data mode."""
        if "DATA_MODE_UNSPECIFIED" in self._noted:
            return
        self._noted.add("DATA_MODE_UNSPECIFIED")
        try:
            entries = self.log.entries()
        except (OSError, UnicodeError, ValueError):
            return
        for entry in entries:
            detail = entry.get("detail")
            if (entry.get("kind") == "egress_data_mode"
                    and type(detail) is dict
                    and detail.get("reason") == "DATA_MODE_UNSPECIFIED"):
                return
        self.log.append("egress_data_mode", {
            "fragment": "allow",
            "path": "allow",
            "query": "allow",
            "reason": "DATA_MODE_UNSPECIFIED",
            "version": 1,
        })

    def _read_file(self):
        try:
            with open(self.path) as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        version = data.get("version")
        if type(version) is not int:
            return None
        hosts = data.get("hosts")
        if not isinstance(hosts, list):
            return None
        try:
            names = set(_normalize_many(hosts))
        except EgressBlocked:
            return None
        if version == 1:
            if set(data) != {"version", "hosts"}:
                return None
            return {"hosts": names, "legacy": True, "modes": {}}
        if version == 2:
            if set(data) != {"version", "hosts", "data"}:
                return None
            try:
                modes = _parse_data_map(data.get("data"), names)
            except EgressBlocked:
                return None
            return {"hosts": names, "legacy": False, "modes": modes}
        return None

    def _policy_from_log_entry(self, detail):
        hosts = detail.get("hosts")
        if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
            return None
        names = set(hosts)
        if "data" not in detail:
            return {"hosts": names, "legacy": True, "modes": {}}
        try:
            modes = _parse_data_map(detail.get("data"), names)
        except EgressBlocked:
            return None
        return {"hosts": names, "legacy": False, "modes": modes}

    def _commit(self, names):
        """Write the logged version and logged modes. The file is not a source.

        A new host gets deny. An existing host keeps the logged mode, so
        tighten cannot turn deny into allow or change the version.
        """
        names = list(names)
        legacy = self._logged_legacy
        modes = {}
        if not legacy:
            for host in names:
                previous = self._logged_modes.get(host)
                if previous is None:
                    modes[host] = _deny_mode()
                else:
                    modes[host] = _copy_mode(previous)
        self._write_replace(names, legacy, modes)
        self._append_policy(names, legacy, modes)
        self._logged_legacy = legacy
        self._logged_modes = {} if legacy else {
            host: _copy_mode(modes[host]) for host in names
        }
        self._legacy = legacy
        self._modes = {} if legacy else {
            host: _copy_mode(modes[host]) for host in names
        }

    def _write_replace(self, names, legacy, modes):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as handle:
            handle.write(_policy_text(names, legacy, modes))
        os.replace(tmp, self.path)

    def _append_policy(self, names, legacy, modes):
        if legacy:
            self.log.append("egress_policy", {
                "hosts": list(names),
                "digest": _sha(json.dumps(list(names))),
            })
            return
        body = _data_body(names, modes)
        self.log.append("egress_policy", {
            "data": body["data"],
            "digest": _sha(json.dumps(body, sort_keys=True)),
            "hosts": list(names),
        })

    def _block_log(self, action, reason, url, host):
        detail = {"action": action, "reason": reason, "url_sha256": _sha(url)}
        if host:
            detail["host"] = host
        try:
            self.log.append("blocked", detail)
        except Blocked as exc:
            if str(exc) != FAILURE_LOG_INVALID:
                raise
            # The deny still stands. A broken chain cannot take another line.


def _data_body(names, modes):
    data = {}
    for host in names:
        mode = modes.get(host, _deny_mode())
        data[host] = {
            "fragment": mode["fragment"],
            "path": mode["path"],
            "paths": list(mode["paths"]),
            "query": mode["query"],
        }
    return {"data": data, "hosts": list(names)}


def _policy_text(names, legacy, modes):
    if legacy:
        return json.dumps({"hosts": list(names), "version": 1}, sort_keys=True) + "\n"
    body = _data_body(names, modes)
    body["version"] = 2
    return json.dumps(body, sort_keys=True) + "\n"


def _file_text(names):
    return _policy_text(names, True, {})


def bind_egress_expiry(approval, issued_at, ttl=None):
    """Store issued_at and expires_at. Does not spend the approval.

    The default ttl is 900 seconds. The maximum is 86400 seconds, the same
    maximum as an approval summary. A tainted clock value is refused and
    does not choose the window. A second call, when issued_at or expires_at
    is already set, is APPROVAL_EXPIRY_ALREADY_SET and leaves that window.
    """
    if approval is not None and (
            getattr(approval, "issued_at", None) is not None
            or getattr(approval, "expires_at", None) is not None):
        raise EgressBlocked("APPROVAL_EXPIRY_ALREADY_SET")
    from taint import TAINT_NOT_AUTHORITY, TaintError, contains_taint, is_tainted
    from tool_pin import MAX_TTL_SECONDS, MAX_UNIX, MIN_UNIX
    if (is_tainted(approval) or contains_taint(approval)
            or is_tainted(issued_at) or contains_taint(issued_at)
            or is_tainted(ttl) or contains_taint(ttl)):
        raise TaintError(TAINT_NOT_AUTHORITY)
    if approval is None:
        raise EgressBlocked("APPROVAL_REQUIRED")
    if ttl is None:
        ttl = DEFAULT_EGRESS_TTL_SECONDS
    if type(ttl) is not int or ttl < 1 or ttl > MAX_TTL_SECONDS:
        raise EgressBlocked("APPROVAL_EXPIRY_INVALID")
    if type(issued_at) is not int or issued_at < MIN_UNIX or issued_at > MAX_UNIX:
        raise EgressBlocked("APPROVAL_EXPIRY_INVALID")
    if issued_at > MAX_UNIX - ttl:
        raise EgressBlocked("APPROVAL_EXPIRY_INVALID")
    approval.issued_at = issued_at
    approval.expires_at = issued_at + ttl
    return approval
