"""Egress allowlist. Reference gate, standard library only. It does not open a socket.

A fetch, a rendered URL, or a redirect is released when each host this gate
extracts is on the owner allowlist. The comparison is the exact normalized host.
A host that is not listed is blocked and logged, unless a human approval is
bound to that exact URL, at-most-once per approval. Adding a host is a loosening
and needs a human approval bound to the exact host set being added. Removing a
host does not.

The policy file is written by this gate. On each check the effective set is the
intersection of the file and the last egress_policy record in the hash-chained
log. A host added in only one of those places is not released. If the file or
the log chain cannot be read, the effective set is empty and outbound URLs are
blocked, including ones that carry an approval.

A URL or a rendered text that carries taint is a tainted destination.
The default policy denies it when the host is not already allowlisted, and
does not spend an approval on that deny. A tainted host list cannot add a
host. ingest() returns the text labeled with a source. It still does not fetch.
"""
import hashlib
import html
import ipaddress
import json
import os
import re
import unicodedata
from urllib.parse import urljoin, urlsplit

from harness import Blocked, FailureLog


MAX_URL_LEN = 4096
MAX_EMIT_LEN = 200000
MAX_REDIRECTS = 4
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
    def __init__(self, ok, reason, host=None, canonical=None, query="", fragment="", ipv6=False):
        self.ok = ok
        self.reason = reason
        self.host = host
        self.canonical = canonical
        self.query = query
        self.fragment = fragment
        self.ipv6 = ipv6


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
    return Classified(True, "OK", host, canonical, parts.query, parts.fragment, ipv6)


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


class EgressGate:
    """Owner allowlist plus the check that runs before a fetch, a render, or a redirect."""

    def __init__(self, log, path, taint_policy=None):
        from taint import TAINT_NOT_AUTHORITY, TAINT_POLICY_INVALID, TaintError
        from taint import TaintPolicy, is_tainted
        if not isinstance(log, FailureLog):
            raise EgressBlocked("MALFORMED_URL")
        self.log = log
        self.path = path
        self.sent = []
        self._noted = set()
        if taint_policy is None:
            self.taint_policy = TaintPolicy()
        elif is_tainted(taint_policy):
            raise TaintError(TAINT_NOT_AUTHORITY)
        elif not isinstance(taint_policy, TaintPolicy):
            raise TaintError(TAINT_POLICY_INVALID)
        else:
            self.taint_policy = taint_policy

    @classmethod
    def create(cls, log, path, hosts, taint_policy=None):
        """Owner setup. Refuses to replace a policy file or an existing policy record."""
        names = _normalize_many(hosts)
        if os.path.exists(path):
            raise EgressBlocked("POLICY_EXISTS")
        if any(entry.get("kind") == "egress_policy" for entry in log.entries()):
            raise EgressBlocked("POLICY_EXISTS")
        gate = cls(log, path, taint_policy)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        fd = os.open(path, flags, 0o644)
        try:
            with os.fdopen(fd, "w") as handle:
                fd = None
                handle.write(_file_text(names))
        except Exception:
            if fd is not None:
                os.close(fd)
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        try:
            gate._append_policy(names)
        except Exception:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        return gate

    def ingest(self, text, source=None):
        """Content the agent reads. Returned as labeled data. No fetch and no render.

        The return value compares equal to text. It carries a source. A missing
        or unsafe source is recorded as 'unknown', and the value stays tainted.
        """
        from taint import is_tainted, tag
        if not isinstance(text, str):
            raise EgressBlocked("MALFORMED_URL")
        if is_tainted(text):
            return text
        return tag(text, source if source is not None else "unknown", "ingest")

    def canonical_url(self, url):
        node = classify(url)
        if not node.ok:
            raise EgressBlocked(node.reason, node.host)
        return node.canonical

    def fetch(self, url, approval=None, redirects=()):
        from taint import is_tainted, sources_of, union_sources, untaint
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
        from taint import is_tainted, sources_of, untaint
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
        off = []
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
                    off.append((index, root))
            for node in nodes[1:]:
                if not node.ok:
                    raise EgressBlocked(node.reason, node.host)
                if tainted and egress_taint_decision(mode, True, node.host in allow):
                    raise EgressBlocked("TAINTED_DESTINATION", node.host)
                if node.host not in allow:
                    raise EgressBlocked("HOST_NOT_ALLOWLISTED", node.host)
            released.append(root.canonical)
        if len(off) > 1:
            raise EgressBlocked("APPROVAL_REQUIRED", off[0][1].host)
        if len(off) == 1:
            index, node = off[0]
            if approval is None:
                if redirect_hops and index > 0:
                    raise EgressBlocked("REDIRECT_OFF_ALLOWLIST", node.host)
                raise EgressBlocked("HOST_NOT_ALLOWLISTED", node.host)
            self._authorize(approval, node.canonical, "egress_fetch")
        return released

    def _taint_mode(self):
        policy = self.taint_policy
        mode = getattr(policy, "egress", None) if policy is not None else None
        if mode not in ("unlisted", "always", "never"):
            return "always"
        return mode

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
        approval.spent = True

    def _effective(self):
        chain_ok, _why = self.log.verify()
        if not chain_ok:
            return set(), "CHAIN_BROKEN"
        logged = None
        for entry in self.log.entries():
            if entry.get("kind") == "egress_policy":
                detail = entry.get("detail") or {}
                hosts = detail.get("hosts")
                if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
                    return set(), "POLICY_UNREADABLE"
                logged = set(hosts)
        if logged is None:
            return set(), "POLICY_UNREADABLE"
        file_hosts = self._read_file()
        if file_hosts is None:
            return set(), "POLICY_UNREADABLE"
        extra = file_hosts - logged
        if extra:
            key = ",".join(sorted(extra))
            if key not in self._noted:
                self._noted.add(key)
                self.log.append("blocked", {
                    "action": "egress_policy",
                    "reason": "POLICY_TAMPER_IGNORED",
                    "hosts": sorted(extra),
                })
        return logged & file_hosts, "OK"

    def _read_file(self):
        try:
            with open(self.path) as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or set(data) != {"version", "hosts"}:
            return None
        if data.get("version") != 1 or isinstance(data.get("version"), bool):
            return None
        hosts = data.get("hosts")
        if not isinstance(hosts, list):
            return None
        try:
            return set(_normalize_many(hosts))
        except EgressBlocked:
            return None

    def _commit(self, names):
        names = list(names)
        self._write_replace(names)
        self._append_policy(names)

    def _write_replace(self, names):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as handle:
            handle.write(_file_text(names))
        os.replace(tmp, self.path)

    def _append_policy(self, names):
        self.log.append("egress_policy", {
            "hosts": list(names),
            "digest": _sha(json.dumps(list(names))),
        })

    def _block_log(self, action, reason, url, host):
        detail = {"action": action, "reason": reason, "url_sha256": _sha(url)}
        if host:
            detail["host"] = host
        self.log.append("blocked", detail)


def _file_text(names):
    return json.dumps({"hosts": list(names), "version": 1}, sort_keys=True) + "\n"
