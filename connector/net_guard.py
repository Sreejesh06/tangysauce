"""Shared zero-dependency SSRF & outbound URL guard (`connector/net_guard.py`).

Validates outbound URLs for both SIEM targets and SCM providers against SSRF,
non-canonical/octal IPv4 literals, embedded credentials, whitespace/header
injection, and plaintext HTTP (except explicit loopback test mode).
"""

from __future__ import annotations

import inspect
import ipaddress
import re
import socket
from typing import Any, Callable, Sequence
from urllib.parse import urlsplit

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_ULA_NETWORK = ipaddress.ip_network("fc00::/7")
_LINK_LOCAL_V6_NETWORK = ipaddress.ip_network("fe80::/10")
_NUMERIC_OR_HEX_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_BLOCKED_INTERNAL_SUFFIXES: tuple[str, ...] = (".local", ".internal", ".localhost")


class OutboundUrlValidationError(ValueError):
    """Raised when an outbound URL violates SSRF, scheme, or syntax policy."""


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if `ip_obj` (including IPv4-mapped IPv6) is non-public/blocked."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or not ip_obj.is_global
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj in _CGNAT_NETWORK
    return ip_obj in _ULA_NETWORK or ip_obj in _LINK_LOCAL_V6_NETWORK


def _is_loopback_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True iff `ip_obj` (unmapping IPv4-mapped IPv6) is a loopback address."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return ip_obj.is_loopback


def _is_non_canonical_ipv4_literal(host: str) -> bool:
    """Return True for octal/hex/decimal/shorthand/out-of-range IPv4-like host literals."""
    clean = host.rstrip(".")
    if not clean or ":" in clean:
        return False
    labels = clean.split(".")
    if not (1 <= len(labels) <= 4):
        return False
    if not all(_NUMERIC_OR_HEX_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return False
    if len(labels) != 4:
        return True
    for lbl in labels:
        if not lbl.isdigit():
            return True
        if len(lbl) > 1 and lbl.startswith("0"):
            return True
        if int(lbl) > 255:
            return True
    return False


def _extract_resolved_ips(raw_records: Any) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if not raw_records:
        return []
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for item in raw_records:
        ip_str: str | None = None
        if isinstance(item, str):
            ip_str = item
        elif isinstance(item, (tuple, list)) and len(item) >= 5:
            sockaddr = item[4]
            if isinstance(sockaddr, (tuple, list)) and sockaddr:
                ip_str = str(sockaddr[0])
        elif isinstance(item, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            ips.append(item)
            continue
        if not ip_str:
            continue
        clean = ip_str.strip().split("%", 1)[0]
        try:
            ips.append(ipaddress.ip_address(clean))
        except ValueError as exc:
            raise OutboundUrlValidationError("DNS resolver returned invalid IP address") from exc
    return ips


def _invoke_dns_resolver(
    dns_resolver: Callable[..., Any] | None,
    host: str,
    port: int,
    *,
    allow_unresolvable: bool = False,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if dns_resolver is None:
        try:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            if allow_unresolvable:
                return []
            raise OutboundUrlValidationError("Failed to resolve outbound host") from exc
        ips = _extract_resolved_ips(records)
    else:
        try:
            sig = inspect.signature(dns_resolver)
            positional = [
                p
                for p in sig.parameters.values()
                if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ]
            if len(positional) == 1:
                records = dns_resolver(host)
            else:
                records = dns_resolver(host, port)
        except TypeError:
            records = dns_resolver(host)
        except OSError as exc:
            raise OutboundUrlValidationError("Failed to resolve outbound host") from exc
        ips = _extract_resolved_ips(records)
    if not ips and not allow_unresolvable:
        raise OutboundUrlValidationError("Outbound host resolved to zero IP addresses")
    return ips


def _matches_host_suffix(host: str, allowed_host_suffixes: Sequence[str]) -> bool:
    for suffix in allowed_host_suffixes:
        clean = suffix.strip().lower().lstrip(".")
        if not clean:
            continue
        if host == clean or host.endswith(f".{clean}"):
            return True
    return False


def validate_outbound_url(
    url: str,
    allowed_host_suffixes: Sequence[str] | None = None,
    dns_resolver: Callable[..., Any] | None = None,
    *,
    allow_insecure_local_for_tests: bool = False,
    require_dns_resolution: bool = True,
) -> str:
    """Validate an outbound URL against SSRF, credential smuggling, and plaintext HTTP."""
    if not isinstance(url, str) or not url or any(ch.isspace() for ch in url):
        raise OutboundUrlValidationError("Outbound URL must be a non-empty string without whitespace")

    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise OutboundUrlValidationError("Malformed outbound URL") from exc

    if parts.username is not None or parts.password is not None:
        raise OutboundUrlValidationError("Outbound URL must not contain embedded credentials")

    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not host:
        raise OutboundUrlValidationError("Outbound URL must include a hostname")

    is_local_test_host = allow_insecure_local_for_tests and host in ("127.0.0.1", "::1", "localhost")
    if is_local_test_host:
        if scheme not in ("http", "https"):
            raise OutboundUrlValidationError("Local test URL must use http or https")
    elif scheme != "https":
        raise OutboundUrlValidationError("Outbound URL must use https")

    if allowed_host_suffixes and not is_local_test_host:
        if not _matches_host_suffix(host, allowed_host_suffixes):
            raise OutboundUrlValidationError("Outbound URL host is not in allowed suffixes")

    host_no_zone = host.split("%", 1)[0]
    if _is_non_canonical_ipv4_literal(host_no_zone):
        raise OutboundUrlValidationError("Outbound URL host must not be a non-canonical IPv4 literal")

    effective_port = port or (80 if scheme == "http" else 443)

    if is_local_test_host:
        if host == "localhost" or dns_resolver is not None:
            for ip_obj in _invoke_dns_resolver(dns_resolver, host, effective_port, allow_unresolvable=False):
                if not _is_loopback_ip(ip_obj):
                    raise OutboundUrlValidationError("Local test host resolved to disallowed non-loopback IP")
        return url

    if host == "localhost" or host.endswith(".localhost"):
        raise OutboundUrlValidationError("Loopback hostname is blocked by SSRF policy")

    try:
        literal_ip = ipaddress.ip_address(host_no_zone)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_blocked_ip(literal_ip):
            raise OutboundUrlValidationError("Outbound IP address is blocked by SSRF policy")
        return url

    for ip_obj in _invoke_dns_resolver(
        dns_resolver,
        host,
        effective_port,
        allow_unresolvable=not require_dns_resolution and dns_resolver is None,
    ):
        if _is_blocked_ip(ip_obj):
            raise OutboundUrlValidationError("Outbound hostname resolved to a blocked IP address")

    return url


def is_valid_scm_base_url(
    url: str,
    *,
    allow_insecure_local_for_tests: bool = False,
    dns_resolver: Callable[..., Any] | None = None,
) -> bool:
    """Return True iff `url` is a safe HTTPS SCM base URL (or loopback in test mode)."""
    if not isinstance(url, str) or not url or any(ch.isspace() for ch in url):
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.query or parts.fragment:
        return False
    host = (parts.hostname or "").lower()
    if not host:
        return False
    if not (allow_insecure_local_for_tests and host in ("127.0.0.1", "::1", "localhost")):
        if host == "localhost" or host.endswith(_BLOCKED_INTERNAL_SUFFIXES):
            return False
    try:
        validate_outbound_url(
            url,
            dns_resolver=dns_resolver,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
            require_dns_resolution=dns_resolver is not None,
        )
    except OutboundUrlValidationError:
        return False
    return True


__all__ = [
    "OutboundUrlValidationError",
    "_is_blocked_ip",
    "is_valid_scm_base_url",
    "validate_outbound_url",
]
