"""Dial-time charter re-check: pin DNS and refuse out-of-scope redirects.

The URL host is authorized before a request is built. Resolution and redirects
can still send the connection elsewhere. This module re-resolves, re-applies
the signed charter to the host and the resolved address, and pins the address
that passed so it is the one dialed for the rest of the request.
"""
import ipaddress
import os
import socket
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from charter import Refused


REDIRECTS = {301, 302, 303, 307, 308}
MAX_REDIRECTS = 5


def dial_enabled():
    raw = os.environ.get("CHARTER_DIAL_RECHECK")
    if raw is None or str(raw).strip() == "":
        return True
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def default_port(scheme):
    return 443 if scheme == "https" else 80


def origin_port(url):
    parts = urlsplit(url if isinstance(url, str) else "")
    return parts.port or default_port(parts.scheme)


def resolve_host(host, port, resolver=None):
    lookup = resolver or default_resolve
    try:
        addresses = lookup(host, port)
    except (OSError, ValueError, TypeError) as exc:
        raise Refused("hostname did not resolve") from exc
    if not addresses:
        raise Refused("hostname did not resolve")
    seen, ordered = set(), []
    for address in addresses:
        text = str(address).strip()
        if text and text not in seen:
            seen.add(text)
            ordered.append(text)
    if not ordered:
        raise Refused("hostname did not resolve")
    return ordered


def default_resolve(host, port):
    try:
        infos = socket.getaddrinfo(host, port or 0, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise Refused("hostname did not resolve") from exc
    addresses = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    return addresses


def _as_ip(value):
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except (TypeError, ValueError):
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_scope_escape(address, hostname):
    """True when the resolved address is a sensitive destination the host is not."""
    ip = _as_ip(address)
    if ip is None:
        return False
    host_ip = _as_ip(hostname)
    if host_ip is not None and host_ip == ip:
        return False
    sensitive = ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved
    if not sensitive:
        return False
    if (hostname or "").lower() in {"localhost"} and ip.is_loopback:
        return False
    if host_ip is None:
        return True
    if ip.is_loopback and host_ip.is_loopback:
        return False
    if ip.is_link_local and host_ip.is_link_local:
        return False
    return True


def swap_host(url, address):
    parts = urlsplit(url)
    host = str(address)
    if ":" in host and not host.startswith("[") and _as_ip(host) is not None:
        host = f"[{host}]"
    port = parts.port
    netloc = f"{host}:{port}" if port else host
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def _deny_reason(reason):
    text = str(reason).lower()
    return "deny" in text or "denied" in text


def check_address(enforce, url, address):
    """Re-apply the charter to the URL host and the resolved address. Return the pin."""
    enforce(url)
    hostname = (urlsplit(url).hostname or "")
    if is_scope_escape(address, hostname):
        raise Refused("resolved address is outside the signed charter")
    if address == hostname or (_as_ip(address) is not None and _as_ip(hostname) == _as_ip(address)):
        return address
    ip_url = swap_host(url, address)
    try:
        enforce(ip_url)
        return address
    except Refused as exc:
        if _deny_reason(exc):
            raise Refused("resolved address is outside the signed charter") from exc
        from .scope_gate import fatal_scope
        if fatal_scope(str(exc)):
            raise
        return address


def select_pin(url, addresses, enforce):
    """Pick the first resolved address that still sits inside the signed charter."""
    enforce(url)
    refused = None
    for address in addresses:
        try:
            return check_address(enforce, url, address)
        except Refused as exc:
            refused = exc
            from .scope_gate import fatal_scope
            if fatal_scope(str(exc)):
                raise
            continue
    if refused is not None:
        raise Refused("resolved address is outside the signed charter") from refused
    raise Refused("resolved address is outside the signed charter")


def pin_destination(url, *, enforce, resolve=None):
    """Resolve, re-check, and return the address that must be dialed for this URL."""
    parts = urlsplit(url)
    host = parts.hostname
    if not host:
        raise Refused("invalid host or port")
    addresses = resolve_host(host, origin_port(url), resolver=resolve)
    return select_pin(url, addresses, enforce)


def pin_upstream(host, port, *, resolve=None, enforce=None, scheme="http"):
    """Pin the upstream tuple used at connection time. None means leave the hostname."""
    if not host:
        raise Refused("invalid host or port")
    try:
        addresses = resolve_host(host, port, resolver=resolve)
    except Refused:
        return None
    default = default_port(scheme)
    netloc = host if not port or port == default else f"{host}:{port}"
    url = f"{scheme}://{netloc}/"
    if enforce is None:
        for address in addresses:
            if not is_scope_escape(address, host):
                return address
        raise Refused("resolved address is outside the signed charter")
    return select_pin(url, addresses, enforce)


def redirect_target(url, location):
    if not location:
        return ""
    return urljoin(url, str(location).strip())


def is_redirect(status):
    return int(status or 0) in REDIRECTS


class PinTransport:
    """Wrap an httpx transport so the host that passed the check is the host dialed."""

    def __init__(self, inner, pin_fn):
        self.inner = inner
        self.pin_fn = pin_fn
        self.dialed = []

    def __enter__(self):
        if hasattr(self.inner, "__enter__"):
            self.inner.__enter__()
        return self

    def __exit__(self, *args):
        if hasattr(self.inner, "__exit__"):
            return self.inner.__exit__(*args)
        return None

    def close(self):
        closer = getattr(self.inner, "close", None)
        if closer:
            closer()

    def handle_request(self, request):
        host = request.url.host
        address = self.pin_fn(str(request.url))
        if address:
            self.dialed.append((host, address, request.url.port))
        if not address or address == host:
            return self.inner.handle_request(request)
        original = request.headers.get("host") or request.url.netloc
        headers = [(name, value) for name, value in request.headers.raw if name.lower() != b"host"]
        headers.append((b"Host", original.encode("ascii") if isinstance(original, str) else original))
        target = request.url.copy_with(host=address)
        pinned = httpx.Request(request.method, target, headers=headers, content=request.content,
                               extensions={**dict(request.extensions), "sni_hostname": host})
        return self.inner.handle_request(pinned)
