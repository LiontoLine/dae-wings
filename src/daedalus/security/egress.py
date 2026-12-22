"""Egress domain, HTTP method, and SSRF policy enforcement for Dots tools.

Personal agents need selective network access (fetching docs, calling approved
APIs, talking to explicit MCP HTTP servers) without opening arbitrary outbound
exfiltration or SSRF against localhost / LAN / cloud metadata endpoints.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urlparse

#: Schemes permitted for outbound HTTP egress.
ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

#: Hostnames always treated as loopback/internal unless explicitly opted in.
_LOCAL_HOSTNAMES: frozenset[str] = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})


@dataclass(frozen=True, slots=True)
class EgressDecision:
    allowed: bool
    reason: str = ""
    host: str = ""
    method: str = ""
    scheme: str = ""


def _domain_matches(pattern: str, host: str) -> bool:
    clean_pat = pattern.strip().lower().rstrip(".")
    clean_host = host.strip().lower().rstrip(".")
    if not clean_pat or not clean_host:
        return False
    if clean_pat == clean_host:
        return True
    if clean_pat.startswith("*."):
        suffix = clean_pat[2:]
        return bool(suffix) and clean_host.endswith("." + suffix) and clean_host != suffix
    return False


#: RFC 2544 benchmark range widely used by desktop TUN Fake-IP proxies (Clash/Mihomo/Surge).
#: Literal URLs targeting this range remain blocked; DNS results for allowlisted hostnames may
#: map here on machines using local Fake-IP TUN proxies (not RFC1918, loopback, or cloud metadata).
_FAKE_IP_TUN_NET = ipaddress.ip_network("198.18.0.0/15")

#: RFC 6598 Shared Address Space (CGNAT / Tailscale mesh) — never a public internet target.
_SHARED_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _is_forbidden_ip(
    ip_str: str,
    *,
    allow_loopback: bool,
    allow_fake_ip_tun: bool = False,
) -> str | None:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_forbidden_ip(
            str(ip.ipv4_mapped),
            allow_loopback=allow_loopback,
            allow_fake_ip_tun=allow_fake_ip_tun,
        )
    if ip.is_loopback:
        return None if allow_loopback else f"loopback address blocked: {ip}"
    if allow_fake_ip_tun and isinstance(ip, ipaddress.IPv4Address) and ip in _FAKE_IP_TUN_NET:
        return None
    if isinstance(ip, ipaddress.IPv4Address) and ip in _SHARED_CGNAT_NET:
        return f"shared/CGNAT address blocked: {ip}"
    if ip.is_private:
        return f"private network address blocked: {ip}"
    if ip.is_link_local:
        return f"link-local / metadata address blocked: {ip}"
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return f"non-global address blocked: {ip}"
    return None


def _default_resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    ips: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        if sockaddr and isinstance(sockaddr[0], str):
            ips.append(sockaddr[0])
    return ips


def check_egress(
    url: str,
    *,
    method: str = "GET",
    allowed_domains: Iterable[str] = (),
    allowed_methods: Iterable[str] = ("GET",),
    allow_loopback: bool = False,
    resolve_dns: bool = True,
    resolver: Callable[[str], list[str]] | None = None,
) -> EgressDecision:
    """Strictly validate an outbound HTTP URL and method before opening a socket."""
    raw_url = str(url or "").strip()
    clean_method = str(method or "GET").strip().upper()
    if not raw_url:
        return EgressDecision(allowed=False, reason="empty egress URL", method=clean_method)

    parsed = urlparse(raw_url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return EgressDecision(
            allowed=False,
            reason=f"disallowed URL scheme: {scheme!r}",
            scheme=scheme,
            method=clean_method,
        )
    if parsed.username or parsed.password:
        return EgressDecision(
            allowed=False,
            reason="embedded credentials in URL are forbidden",
            scheme=scheme,
            method=clean_method,
        )

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return EgressDecision(
            allowed=False,
            reason="URL is missing a hostname",
            scheme=scheme,
            method=clean_method,
        )

    methods_set = {m.strip().upper() for m in allowed_methods if str(m).strip()}
    if clean_method not in methods_set:
        return EgressDecision(
            allowed=False,
            reason=f"HTTP method {clean_method!r} is not in allowed methods {sorted(methods_set)}",
            host=host,
            method=clean_method,
            scheme=scheme,
        )

    domains = [str(d).strip() for d in allowed_domains if str(d).strip()]
    if not domains:
        return EgressDecision(
            allowed=False,
            reason="egress denied: allowed_egress_domains is empty",
            host=host,
            method=clean_method,
            scheme=scheme,
        )

    # SSRF guard: literal IPs and local hostnames are blocked unless loopback is explicitly allowed.
    if host in _LOCAL_HOSTNAMES and not allow_loopback:
        return EgressDecision(
            allowed=False,
            reason=f"loopback hostname blocked: {host}",
            host=host,
            method=clean_method,
            scheme=scheme,
        )

    ip_violation = _is_forbidden_ip(host, allow_loopback=allow_loopback)
    if ip_violation is not None:
        return EgressDecision(
            allowed=False,
            reason=ip_violation,
            host=host,
            method=clean_method,
            scheme=scheme,
        )

    if not any(_domain_matches(pattern, host) for pattern in domains):
        return EgressDecision(
            allowed=False,
            reason=f"host {host!r} is not in allowed_egress_domains",
            host=host,
            method=clean_method,
            scheme=scheme,
        )

    # IP literals were already validated above; only resolve DNS when a custom
    # resolver was supplied or the target host is a non-literal hostname.
    if (resolve_dns or resolver is not None) and (resolver is not None or not _is_ip_literal(host)):
        fn = resolver or _default_resolve
        try:
            resolved_ips = list(fn(host))
        except Exception as error:  # noqa: BLE001 - DNS failures must always fail closed
            return EgressDecision(
                allowed=False,
                reason=f"DNS resolution failed for {host!r}: {error}",
                host=host,
                method=clean_method,
                scheme=scheme,
            )
        if not resolved_ips:
            return EgressDecision(
                allowed=False,
                reason=f"DNS resolution returned no addresses for {host!r}",
                host=host,
                method=clean_method,
                scheme=scheme,
            )
        for resolved_ip in resolved_ips:
            try:
                ipaddress.ip_address(resolved_ip)
            except ValueError:
                return EgressDecision(
                    allowed=False,
                    reason=f"DNS resolution for {host!r} returned invalid IP address: {resolved_ip!r}",
                    host=host,
                    method=clean_method,
                    scheme=scheme,
                )
            resolved_violation = _is_forbidden_ip(
                resolved_ip,
                allow_loopback=allow_loopback,
                allow_fake_ip_tun=True,
            )
            if resolved_violation is not None:
                return EgressDecision(
                    allowed=False,
                    reason=(f"DNS resolution for {host!r} pointed to forbidden address: {resolved_violation}"),
                    host=host,
                    method=clean_method,
                    scheme=scheme,
                )

    return EgressDecision(
        allowed=True,
        reason="egress allowed",
        host=host,
        method=clean_method,
        scheme=scheme,
    )
