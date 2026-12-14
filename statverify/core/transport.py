"""Experimental scope-enforcing HTTP transport.

Frozen public API for verification-engine development. NOT production-ready.
Design choices that avoid known redirect defects:
- bytes bodies only (exact replay; streams rejected rather than guessed)
- manual redirects with RFC method semantics
- deterministic allowlist validation on every hop, before connecting
- sensitive headers stripped on cross-origin redirect
- cookies via http.cookiejar matching (domain/path/secure/expiry)
- every intermediate response closed, including on exceptions
"""
from __future__ import annotations
import http.client, ipaddress, re, ssl
from dataclasses import dataclass, field
from http.cookiejar import CookieJar
from urllib.parse import urljoin, urlsplit
from urllib.request import Request as _CookieRequest

SENSITIVE = {"authorization", "cookie", "proxy-authorization"}

class ScopeError(ValueError): pass
class TransportError(RuntimeError): pass

@dataclass(frozen=True)
class ScopePolicy:
    allowed_origins: frozenset  # {(scheme, host, port)}
    max_redirects: int = 5
    timeout: float = 10.0
    @classmethod
    def local_lab(cls, port: int, scheme: str = "http"):
        return cls(frozenset({(scheme, "127.0.0.1", port), (scheme, "localhost", port)}))

@dataclass
class Response:
    status: int; headers: dict; body: bytes; url: str; history: list = field(default_factory=list)
    def close(self): pass  # body already fully read and connection closed

def _origin(parts):
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return (parts.scheme.lower(), (parts.hostname or "").lower(), port)

_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

def _valid_hostname(host):
    """ASCII DNS name or IP literal; no zone IDs, underscores, or empty labels."""
    if not host or len(host) > 253 or "%" in host or not host.isascii():
        return False
    try:
        ipaddress.ip_address(host); return True
    except ValueError:
        pass
    # Reject dotted numeric forms that are not valid IPv4 (e.g. 127.000.0.1, 127.1).
    if re.fullmatch(r"[0-9.]+", host): return False
    return all(_HOST_LABEL.match(label) for label in host.lower().split("."))

def _authority(parts):
    host = (parts.hostname or "").lower()
    if ":" in host: host = f"[{host}]"
    port = _origin(parts)[2]
    default = 443 if parts.scheme == "https" else 80
    return host if port == default else f"{host}:{port}"

def _validate_caller_host(headers, parts):
    """Reject duplicate/malformed/mismatched caller Host; transport sets its own."""
    entries = [(k, v) for k, v in headers.items() if isinstance(k, str) and k.lower() == "host"]
    if len(entries) > 1: raise ScopeError("duplicate Host headers not allowed")
    if not entries: return
    value = entries[0][1]
    if not isinstance(value, str) or not value or value != value.strip() or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
        raise ScopeError("malformed Host header")
    if any(c in value for c in "/?#@\\_"): raise ScopeError("malformed Host header")
    host, port_text = value, None
    if value.startswith("["):
        m = re.fullmatch(r"\[([0-9A-Fa-f:]+)\](?::([0-9]+))?", value)
        if not m: raise ScopeError("malformed Host header")
        host, port_text = m.group(1), m.group(2)
        try:
            if not isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address): raise ValueError
        except ValueError: raise ScopeError("malformed Host header")
    else:
        if value.count(":") > 1: raise ScopeError("malformed Host header")
        if ":" in value: host, port_text = value.rsplit(":", 1)
        if not _valid_hostname(host): raise ScopeError("malformed Host header")
    if port_text is not None:
        if not port_text.isdigit() or (len(port_text) > 1 and port_text.startswith("0")): raise ScopeError("malformed Host header port")
        port = int(port_text)
        if not 1 <= port <= 65535: raise ScopeError("malformed Host header port")
    else:
        port = 443 if parts.scheme == "https" else 80
    # Compare IPs canonically, names case-insensitively.
    try:
        same_host = ipaddress.ip_address(host) == ipaddress.ip_address(parts.hostname)
    except ValueError:
        same_host = host.lower() == (parts.hostname or "").lower()
    if not same_host or port != _origin(parts)[2]:
        raise ScopeError("Host header does not match URL authority")

def _validate(url, policy):
    try:
        p = urlsplit(url); _ = p.port  # raises on invalid/out-of-range port
    except ValueError as e:
        raise ScopeError(f"malformed URL authority: {e}") from e
    if p.scheme not in ("http", "https"): raise ScopeError(f"scheme not allowed: {p.scheme!r}")
    if p.username or p.password: raise ScopeError("credentials in URL not allowed")
    if not p.hostname: raise ScopeError("missing host")
    if not _valid_hostname(p.hostname): raise ScopeError("malformed URL host")
    if _origin(p) not in policy.allowed_origins: raise ScopeError(f"out of scope: {_origin(p)}")
    return p

def _redirect_method(status, method):
    method = method.upper()
    if status == 303: return method if method == "HEAD" else "GET"
    if status in (301, 302): return "GET" if method == "POST" else method
    if status in (307, 308): return method
    return method

class Transport:
    """Frozen experimental API: Transport(policy).request(method,url,headers=None,body=None) -> Response"""
    def __init__(self, policy: ScopePolicy):
        self.policy = policy
        self.cookies = CookieJar()
    def request(self, method, url, headers=None, body=None):
        if body is not None and not isinstance(body, (bytes, bytearray)):
            raise TransportError("only bytes bodies supported; streams rejected to guarantee exact replay")
        body = bytes(body) if body is not None else None
        method = method.upper(); headers = dict(headers or {}); history = []
        _validate_caller_host(headers, _validate(url, self.policy))
        # Caller Host never carries across hops; each hop gets authoritative Host.
        headers = {k: v for k, v in headers.items() if not (isinstance(k, str) and k.lower() == "host")}
        for hop in range(self.policy.max_redirects + 1):
            parts = _validate(url, self.policy)
            send_headers = {k: v for k, v in headers.items() if not (isinstance(k, str) and k.lower() == "host")}
            send_headers["Host"] = _authority(parts)
            # cookie matching delegated to cookiejar rules
            probe = _CookieRequest(url, headers=send_headers, method=method)
            self.cookies.add_cookie_header(probe)
            for k, v in probe.header_items(): send_headers[k] = v
            if body is not None: send_headers.setdefault("Content-Length", str(len(body)))
            path = parts.path or "/"
            if parts.query: path += "?" + parts.query
            conn_cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
            kwargs = {"timeout": self.policy.timeout}
            if parts.scheme == "https": kwargs["context"] = ssl.create_default_context()
            conn = conn_cls(parts.hostname, _origin(parts)[2], **kwargs)
            try:
                conn.request(method, path, body=body, headers=send_headers)
                raw = conn.getresponse()
                try:
                    data = raw.read()
                    resp_headers = {}
                    for k, v in raw.getheaders(): resp_headers.setdefault(k.lower(), []).append(v)
                    # store cookies
                    class _R: pass
                    info = raw.msg
                    self.cookies.extract_cookies(_R(), probe) if False else None
                    # cookiejar needs response with info(); use email message wrapper
                    class _Resp:
                        def info(self_inner): return info
                    try: self.cookies.extract_cookies(_Resp(), probe)
                    except Exception: pass
                finally:
                    raw.close()
            finally:
                conn.close()
            flat = {k: ", ".join(v) for k, v in resp_headers.items()}
            if raw.status not in (301, 302, 303, 307, 308) or "location" not in flat:
                return Response(raw.status, flat, data, url, history)
            if hop == self.policy.max_redirects: raise TransportError("too many redirects")
            next_url = urljoin(url, flat["location"])
            _validate(next_url, self.policy)  # validate before following; raises ScopeError
            history.append((raw.status, url, next_url))
            new_method = _redirect_method(raw.status, method)
            if new_method == "GET" and method != "GET":
                body = None
                headers = {k: v for k, v in headers.items() if k.lower() not in ("content-length", "content-type")}
            if _origin(urlsplit(next_url)) != _origin(parts):
                headers = {k: v for k, v in headers.items() if k.lower() not in SENSITIVE}
            method, url = new_method, next_url
        raise TransportError("redirect loop")
