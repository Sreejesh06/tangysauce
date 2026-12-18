"""Outbound notification channel senders (Slack, Teams, Generic Webhook, Email) and SSRF safety.

Uses Python standard library only (`ssl`, `socket`, `http.client`, `smtplib`, `email`, `hmac`,
`ipaddress`, `hashlib`, `json`). Never logs or echoes webhook URLs, secrets, SMTP credentials,
or HTTP response bodies.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import logging
import re
import smtplib
import socket
import ssl
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any
from urllib.parse import urlsplit

from config import NotificationConfig
from notifications.events import (
    MAX_ERROR_LEN,
    MAX_FIELD_LEN,
    MAX_SUMMARY_LEN,
    MAX_TITLE_LEN,
    escape_html_text,
    escape_slack_mrkdwn,
    escape_teams_text,
    sanitize_error,
    sanitize_text,
)

logger = logging.getLogger("notifications")

CONNECT_TIMEOUT_SECONDS = 5.0
TOTAL_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 64 * 1024
USER_AGENT = "TruvanAI-CloudDiscovery-Notifier/1.0"

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IPV4_COMPAT_NET = ipaddress.ip_network("::/96")
_PRIVATE_RELAY_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    _CGNAT_NET,
    ipaddress.ip_network("fc00::/7"),
)

_SIMPLE_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class ChannelDeliveryError(RuntimeError):
    """Structured delivery failure carrying retryability and a secret-free safe message."""

    def __init__(self, safe_message: str, *, retryable: bool = False) -> None:
        cleaned = sanitize_error(safe_message, max_len=MAX_ERROR_LEN) or "Delivery failed"
        super().__init__(cleaned)
        self.safe_message = cleaned
        self.retryable = bool(retryable)


# ---------------------------------------------------------------------------
# Outbound safety: URL validation, DNS resolution, IP vetting, pinned HTTPS
# ---------------------------------------------------------------------------


def _parse_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    raw = str(ip_str or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    return ipaddress.ip_address(raw)


def _try_parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return _parse_ip(host)
    except ValueError:
        return None


def _is_in_private_relay_range(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    for net in _PRIVATE_RELAY_NETS:
        if ip.version == net.version and ip in net:
            return True
    return False


def _check_ip_obj(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_hosts: bool,
) -> None:
    # Unwrap IPv6 transition/embedded IPv4 representations first.
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            _check_ip_obj(ip.ipv4_mapped, allow_private_hosts=allow_private_hosts)
            return
        if ip.sixtofour is not None:
            _check_ip_obj(ip.sixtofour, allow_private_hosts=allow_private_hosts)
            return
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            _check_ip_obj(server_ip, allow_private_hosts=allow_private_hosts)
            _check_ip_obj(client_ip, allow_private_hosts=allow_private_hosts)
            return
        # Deprecated IPv4-compatible IPv6 (::a.b.c.d) for non-:: / non-::1 addresses
        if ip in _IPV4_COMPAT_NET and int(ip) > 1:
            embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            _check_ip_obj(embedded_v4, allow_private_hosts=allow_private_hosts)
            return

    # Always blocked even when AISPM_NOTIFY_ALLOW_PRIVATE_HOSTS=true
    if ip.is_loopback:
        raise ChannelDeliveryError("Webhook host resolved to loopback address", retryable=False)
    if ip.is_link_local:
        raise ChannelDeliveryError("Webhook host resolved to link-local address", retryable=False)
    if ip.is_multicast:
        raise ChannelDeliveryError("Webhook host resolved to multicast address", retryable=False)
    if ip.is_unspecified:
        raise ChannelDeliveryError("Webhook host resolved to unspecified address", retryable=False)
    if ip.is_reserved:
        raise ChannelDeliveryError("Webhook host resolved to reserved address", retryable=False)

    # RFC1918 / ULA / CGNAT private ranges (lifted ONLY when allow_private_hosts=True)
    if _is_in_private_relay_range(ip):
        if not allow_private_hosts:
            raise ChannelDeliveryError("Webhook host resolved to private address", retryable=False)
        return

    if ip.is_private or not ip.is_global:
        raise ChannelDeliveryError("Webhook host resolved to non-global address", retryable=False)


def validate_ip_address(ip_str: str, *, allow_private_hosts: bool = False) -> None:
    """Validate that `ip_str` is allowed for outbound webhook delivery."""
    try:
        ip = _parse_ip(ip_str)
    except ValueError as exc:
        raise ChannelDeliveryError("Webhook host resolved to invalid IP address", retryable=False) from exc
    _check_ip_obj(ip, allow_private_hosts=allow_private_hosts)


def resolve_and_vet_host(
    hostname: str,
    port: int,
    *,
    allow_private_hosts: bool = False,
    resolver: Callable[[str, int], Sequence[Any]] | None = None,
) -> str:
    """Resolve `hostname`, reject if ANY address is disallowed, and return the first vetted IP."""
    literal = _try_parse_ip(hostname)
    if literal is not None:
        _check_ip_obj(literal, allow_private_hosts=allow_private_hosts)
        return str(literal)

    resolve_fn = resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    try:
        infos = list(resolve_fn(hostname, port))
    except socket.gaierror as exc:
        raise ChannelDeliveryError("DNS resolution failed for webhook host", retryable=True) from exc
    except OSError as exc:
        raise ChannelDeliveryError("DNS lookup error for webhook host", retryable=True) from exc

    if not infos:
        raise ChannelDeliveryError("DNS resolution returned no addresses", retryable=True)

    vetted_ips: list[str] = []
    for entry in infos:
        try:
            sockaddr = entry[4]
            ip_str = str(sockaddr[0])
        except (IndexError, TypeError) as exc:
            raise ChannelDeliveryError("Invalid DNS resolution result", retryable=False) from exc
        validate_ip_address(ip_str, allow_private_hosts=allow_private_hosts)
        if ip_str not in vetted_ips:
            vetted_ips.append(ip_str)

    if not vetted_ips:
        raise ChannelDeliveryError("DNS resolution returned no usable addresses", retryable=True)
    return vetted_ips[0]


def validate_webhook_url(
    url: str,
    *,
    allow_private_hosts: bool = False,
    resolver: Callable[[str, int], Sequence[Any]] | None = None,
) -> tuple[str, int, str, str]:
    """Validate an outbound webhook URL (https only) and return `(hostname, port, path, vetted_ip)`."""
    raw = str(url or "").strip()
    if not raw:
        raise ChannelDeliveryError("Webhook URL is not configured", retryable=False)
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ChannelDeliveryError("Webhook URL is malformed", retryable=False) from exc

    if parts.scheme.lower() != "https":
        raise ChannelDeliveryError("Webhook URL must use https", retryable=False)

    if parts.username or parts.password:
        raise ChannelDeliveryError("Webhook URL must not contain embedded credentials", retryable=False)

    hostname = (parts.hostname or "").strip()
    if not hostname:
        raise ChannelDeliveryError("Webhook URL is missing hostname", retryable=False)

    try:
        port = parts.port or 443
    except ValueError as exc:
        raise ChannelDeliveryError("Webhook URL has invalid port", retryable=False) from exc
    if not (1 <= port <= 65535):
        raise ChannelDeliveryError("Webhook URL port out of range", retryable=False)

    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"

    vetted_ip = resolve_and_vet_host(
        hostname,
        port,
        allow_private_hosts=allow_private_hosts,
        resolver=resolver,
    )
    return hostname, port, path, vetted_ip


class _DeadlineRawIO(io.RawIOBase):
    """RawIO adapter so `http.client` buffered reads route through `_DeadlineSocket.recv_into`."""

    def __init__(self, deadline_sock: "_DeadlineSocket") -> None:
        self._ds = deadline_sock

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        return self._ds.recv_into(b)


class _DeadlineSocket:
    """Socket wrapper enforcing a monotonic wall-clock deadline on every read and write."""

    def __init__(self, sock: Any, deadline: float) -> None:
        self._sock = sock
        self._deadline = float(deadline)

    def _apply_remaining_timeout(self) -> None:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("total request timeout exceeded")
        self._sock.settimeout(remaining)

    def recv(self, bufsize: int, flags: int = 0) -> bytes:
        self._apply_remaining_timeout()
        if flags:
            return self._sock.recv(bufsize, flags)
        return self._sock.recv(bufsize)

    def recv_into(self, buffer: Any, nbytes: int = 0, flags: int = 0) -> int:
        self._apply_remaining_timeout()
        if flags:
            return self._sock.recv_into(buffer, nbytes, flags)
        if nbytes:
            return self._sock.recv_into(buffer, nbytes)
        return self._sock.recv_into(buffer)

    def send(self, data: Any, flags: int = 0) -> int:
        self._apply_remaining_timeout()
        if flags:
            return self._sock.send(data, flags)
        return self._sock.send(data)

    def sendall(self, data: Any, flags: int = 0) -> None:
        view = memoryview(data)
        total = len(view)
        sent = 0
        while sent < total:
            self._apply_remaining_timeout()
            n = self._sock.send(view[sent:], flags) if flags else self._sock.send(view[sent:])
            if n <= 0:
                raise OSError("socket connection broken")
            sent += n

    def makefile(self, mode: str = "r", buffering: int | None = None, **kwargs: Any) -> Any:
        if "b" in mode and "r" in mode and "w" not in mode:
            raw = _DeadlineRawIO(self)
            buf_size = io.DEFAULT_BUFFER_SIZE if (buffering is None or buffering < 0) else buffering
            if buf_size == 0:
                return raw
            return io.BufferedReader(raw, buffer_size=buf_size)
        return self._sock.makefile(mode, buffering, **kwargs)

    def settimeout(self, timeout: float | None) -> None:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("total request timeout exceeded")
        effective = remaining if timeout is None else min(float(timeout), remaining)
        self._sock.settimeout(max(0.001, effective))

    def gettimeout(self) -> float:
        return max(0.0, self._deadline - time.monotonic())

    def close(self) -> None:
        self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects directly to a vetted IP while preserving SNI and Host = hostname."""

    def __init__(
        self,
        hostname: str,
        port: int,
        *,
        connect_ip: str,
        connect_timeout: float = CONNECT_TIMEOUT_SECONDS,
        total_timeout: float = TOTAL_TIMEOUT_SECONDS,
        context: ssl.SSLContext | None = None,
        socket_connector: Callable[[str, int, float], socket.socket] | None = None,
    ) -> None:
        ssl_ctx = context if context is not None else ssl.create_default_context()
        super().__init__(host=hostname, port=port, timeout=connect_timeout, context=ssl_ctx)
        self._connect_ip = connect_ip
        self._connect_timeout = float(connect_timeout)
        self._total_timeout = float(total_timeout)
        self._socket_connector = socket_connector
        self._deadline: float = time.monotonic() + self._total_timeout

    def connect(self) -> None:
        self._deadline = time.monotonic() + self._total_timeout
        connect_budget = min(self._connect_timeout, max(0.05, self._deadline - time.monotonic()))
        if self._socket_connector is not None:
            raw_sock = self._socket_connector(self._connect_ip, self.port, connect_budget)
        else:
            raw_sock = socket.create_connection((self._connect_ip, self.port), timeout=connect_budget)
        try:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("total request timeout exceeded")
            raw_sock.settimeout(remaining)
            wrapped = self._context.wrap_socket(raw_sock, server_hostname=self.host)
            self.sock = _DeadlineSocket(wrapped, self._deadline)
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise

    def remaining_timeout(self) -> float:
        return self._deadline - time.monotonic()


def _default_https_connector(
    *,
    ip: str,
    port: int,
    server_hostname: str,
    method: str,
    path: str,
    headers: Mapping[str, str],
    body: bytes,
    connect_timeout: float,
    total_timeout: float,
) -> tuple[int, bytes]:
    conn = _PinnedHTTPSConnection(
        server_hostname,
        port,
        connect_ip=ip,
        connect_timeout=connect_timeout,
        total_timeout=total_timeout,
    )
    try:
        conn.request(method, path, body=body, headers=dict(headers))
        remaining = conn.remaining_timeout()
        if remaining <= 0:
            raise socket.timeout("total request timeout exceeded")
        if conn.sock is not None:
            conn.sock.settimeout(remaining)
        resp = conn.getresponse()
        remaining = conn.remaining_timeout()
        if remaining <= 0:
            raise socket.timeout("total request timeout exceeded")
        if conn.sock is not None:
            conn.sock.settimeout(remaining)
        raw_resp = resp.read(MAX_RESPONSE_BYTES)
        return int(resp.status), raw_resp
    finally:
        try:
            conn.close()
        except OSError:
            pass


def post_webhook_json(
    url: str,
    body_bytes: bytes,
    *,
    headers: Mapping[str, str] | None = None,
    allow_private_hosts: bool = False,
    secrets: Sequence[str] = (),
    resolver: Callable[[str, int], Sequence[Any]] | None = None,
    connector: Callable[..., tuple[int, bytes]] | None = None,
    connect_timeout: float = CONNECT_TIMEOUT_SECONDS,
    total_timeout: float = TOTAL_TIMEOUT_SECONDS,
) -> int:
    """POST JSON bytes to an outbound webhook URL with full SSRF/TLS/redirect/size safety."""
    hostname, port, path, vetted_ip = validate_webhook_url(
        url,
        allow_private_hosts=allow_private_hosts,
        resolver=resolver,
    )
    host_hdr = f"[{hostname}]" if ":" in hostname else hostname
    if port != 443:
        host_hdr = f"{host_hdr}:{port}"
    req_headers: dict[str, str] = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": USER_AGENT,
        "Host": host_hdr,
    }
    if headers:
        req_headers.update(headers)

    transport = connector or _default_https_connector
    try:
        status, _resp_body = transport(
            ip=vetted_ip,
            port=port,
            server_hostname=hostname,
            method="POST",
            path=path,
            headers=req_headers,
            body=body_bytes,
            connect_timeout=connect_timeout,
            total_timeout=total_timeout,
        )
    except ChannelDeliveryError:
        raise
    except ssl.SSLCertVerificationError as exc:
        raise ChannelDeliveryError("TLS certificate verification failed", retryable=False) from exc
    except (socket.timeout, TimeoutError) as exc:
        raise ChannelDeliveryError("Webhook request timed out", retryable=True) from exc
    except (OSError, http.client.HTTPException) as exc:
        safe = sanitize_error(f"Webhook transport error: {type(exc).__name__}", secrets=secrets)
        raise ChannelDeliveryError(safe, retryable=True) from exc

    if 200 <= status < 300:
        return status
    if 300 <= status < 400:
        raise ChannelDeliveryError(f"HTTP {status} redirect refused", retryable=False)
    if 400 <= status < 500:
        raise ChannelDeliveryError(f"HTTP {status}", retryable=False)
    if status >= 500:
        raise ChannelDeliveryError(f"HTTP {status}", retryable=True)
    raise ChannelDeliveryError(f"Unexpected HTTP {status}", retryable=False)


# ---------------------------------------------------------------------------
# Payload builders per channel
# ---------------------------------------------------------------------------


def _event_facts(event: Mapping[str, Any]) -> list[tuple[str, str]]:
    subject = event.get("subject") if isinstance(event.get("subject"), Mapping) else {}
    details = event.get("details") if isinstance(event.get("details"), Mapping) else {}
    facts: list[tuple[str, str]] = [
        ("Trigger", str(event.get("trigger") or "")),
        ("Severity", str(event.get("severity") or "").upper()),
        ("Workload", str(subject.get("name") or "")),
    ]
    if subject.get("cloud"):
        facts.append(("Cloud", str(subject["cloud"])))
    if subject.get("account_ref"):
        facts.append(("Account", str(subject["account_ref"])))
    if subject.get("region"):
        facts.append(("Region", str(subject["region"])))
    if subject.get("governance_state"):
        facts.append(("State", str(subject["governance_state"])))
    if subject.get("owner"):
        facts.append(("Owner", str(subject["owner"])))
    if details.get("grace_ends_at"):
        facts.append(("Grace Ends", str(details["grace_ends_at"])))
    if details.get("missed_scans"):
        facts.append(("Missed Scans", str(details["missed_scans"])))
    drift_fields = details.get("drift_fields")
    if isinstance(drift_fields, list) and drift_fields:
        drift_desc = "; ".join(
            f"{d.get('field', '')}: {d.get('declared', '')} -> {d.get('observed', '')}"
            for d in drift_fields[:10]
            if isinstance(d, Mapping)
        )
        if drift_desc:
            facts.append(("Drift", drift_desc))
    return facts


def build_slack_payload(event: Mapping[str, Any]) -> dict[str, Any]:
    """Build Slack incoming webhook payload (`{"text": ..., "blocks": [...]}`) with mrkdwn escaping."""
    severity = escape_slack_mrkdwn(str(event.get("severity") or "info").upper(), max_len=32)
    title = escape_slack_mrkdwn(event.get("title") or "AI Governance Event", max_len=MAX_TITLE_LEN)
    summary = escape_slack_mrkdwn(event.get("summary") or "", max_len=MAX_SUMMARY_LEN)

    fact_fields = [
        {
            "type": "mrkdwn",
            "text": f"*{escape_slack_mrkdwn(k, max_len=40)}:*\n{escape_slack_mrkdwn(v, max_len=MAX_FIELD_LEN)}",
            "verbatim": True,
        }
        for k, v in _event_facts(event)[:10]
        if v
    ]

    blocks: list[dict[str, Any]] = [
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*[{severity}] {title}*\n{summary}",
                "verbatim": True,
            },
        }
    ]
    if fact_fields:
        blocks.append({"type": "section", "fields": fact_fields})

    studio_url = sanitize_text(event.get("studio_url"), max_len=512)
    if studio_url:
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"<{studio_url}|Open in Truvan Studio>",
                        "verbatim": True,
                    }
                ],
            }
        )

    return {
        "text": f"[{severity}] {title}",
        "blocks": blocks,
    }


def build_teams_payload(event: Mapping[str, Any]) -> dict[str, Any]:
    """Build Microsoft Teams Workflows Adaptive Card 1.4 webhook payload."""
    severity = escape_teams_text(str(event.get("severity") or "info").upper(), max_len=32)
    title = escape_teams_text(event.get("title") or "AI Governance Event", max_len=MAX_TITLE_LEN)
    summary = escape_teams_text(event.get("summary") or "", max_len=MAX_SUMMARY_LEN)

    facts = [
        {
            "title": escape_teams_text(k, max_len=40),
            "value": escape_teams_text(v, max_len=MAX_FIELD_LEN),
        }
        for k, v in _event_facts(event)
        if v
    ]

    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": [
            {
                "type": "TextBlock",
                "text": f"[{severity}] {title}",
                "weight": "Bolder",
                "size": "Medium",
                "wrap": True,
            },
            {
                "type": "TextBlock",
                "text": summary,
                "wrap": True,
            },
            {
                "type": "FactSet",
                "facts": facts,
            },
        ],
    }

    studio_url = sanitize_text(event.get("studio_url"), max_len=512)
    if studio_url:
        card["actions"] = [
            {
                "type": "Action.OpenUrl",
                "title": "Open in Truvan Studio",
                "url": studio_url,
            }
        ]

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": card,
            }
        ],
    }


def build_webhook_payload(event: Mapping[str, Any]) -> dict[str, Any]:
    """Build generic webhook JSON envelope (`truvan.notification.v1`)."""
    return {
        "schema": "truvan.notification.v1",
        "event": dict(event),
    }


def sign_webhook_payload(secret: str, timestamp: str, raw_body: bytes) -> str:
    """Compute `"sha256=" + hex(HMAC-SHA256(secret, timestamp + "." + raw_body))`."""
    signing_input = f"{timestamp}.".encode("utf-8") + raw_body
    digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def is_valid_email_address(value: str) -> bool:
    cleaned = str(value or "").strip()
    if not cleaned or len(cleaned) > 254:
        return False
    if any(ch in cleaned for ch in ("\r", "\n", " ", ",", ";", "<", ">")):
        return False
    return bool(_SIMPLE_EMAIL_RE.match(cleaned))


def resolve_email_recipients(cfg: NotificationConfig, event: Mapping[str, Any]) -> list[str]:
    """Build deduplicated recipient list from `AISPM_NOTIFY_SMTP_TO` and optionally record owner email."""
    recipients: list[str] = []
    seen_low: set[str] = set()
    for addr in cfg.smtp_to:
        if is_valid_email_address(addr):
            low = addr.lower()
            if low not in seen_low:
                seen_low.add(low)
                recipients.append(addr)

    if cfg.email_owners:
        subject = event.get("subject") if isinstance(event.get("subject"), Mapping) else {}
        owner = str(subject.get("owner") or "").strip()
        if is_valid_email_address(owner):
            low = owner.lower()
            if low not in seen_low:
                seen_low.add(low)
                recipients.append(owner)
    return recipients


def build_email_message(
    event: Mapping[str, Any],
    *,
    sender: str,
    recipients: Sequence[str],
) -> EmailMessage:
    """Build a multipart email with plain text and HTML-escaped HTML parts."""
    severity = sanitize_text(str(event.get("severity") or "info").upper(), max_len=32)
    title = sanitize_text(event.get("title") or "AI Governance Event", max_len=MAX_TITLE_LEN)
    summary = sanitize_text(event.get("summary") or "", max_len=MAX_SUMMARY_LEN)
    studio_url = sanitize_text(event.get("studio_url"), max_len=512)
    facts = _event_facts(event)

    plain_lines = [
        f"[{severity}] {title}",
        "",
        summary,
        "",
        *[f"{k}: {sanitize_text(v, max_len=MAX_FIELD_LEN)}" for k, v in facts if v],
    ]
    if studio_url:
        plain_lines.extend(["", f"View in Truvan Studio: {studio_url}"])
    plain_body = "\n".join(plain_lines)

    html_rows = "".join(
        "<tr>"
        f"<th align=\"left\" style=\"padding:4px 10px 4px 0;color:#555;\">{escape_html_text(k, max_len=40)}</th>"
        f"<td style=\"padding:4px 0;\">{escape_html_text(v, max_len=MAX_FIELD_LEN)}</td>"
        "</tr>"
        for k, v in facts
        if v
    )
    link_html = (
        f'<p><a href="{escape_html_text(studio_url, max_len=512)}">Open in Truvan Studio</a></p>'
        if studio_url
        else ""
    )
    html_body = (
        "<!doctype html><html><body style=\"font-family:sans-serif;color:#111;\">"
        f"<h2>[{escape_html_text(severity, max_len=32)}] {escape_html_text(title, max_len=MAX_TITLE_LEN)}</h2>"
        f"<p>{escape_html_text(summary, max_len=MAX_SUMMARY_LEN)}</p>"
        f"<table>{html_rows}</table>"
        f"{link_html}"
        "</body></html>"
    )

    msg = EmailMessage()
    msg["Subject"] = f"[Truvan AI] [{severity}] {title}"
    msg["From"] = sanitize_text(sender, max_len=254)
    msg["To"] = ", ".join(sanitize_text(r, max_len=254) for r in recipients)
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")
    return msg


# ---------------------------------------------------------------------------
# Per-channel senders & retry helper
# ---------------------------------------------------------------------------


def send_slack(
    event: Mapping[str, Any],
    cfg: NotificationConfig,
    *,
    resolver: Callable[[str, int], Sequence[Any]] | None = None,
    connector: Callable[..., tuple[int, bytes]] | None = None,
) -> None:
    if not cfg.slack_webhook_url:
        raise ChannelDeliveryError("Slack channel is not configured", retryable=False)
    body = json.dumps(build_slack_payload(event), separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    post_webhook_json(
        cfg.slack_webhook_url,
        body,
        allow_private_hosts=cfg.allow_private_hosts,
        secrets=cfg.secret_values(),
        resolver=resolver,
        connector=connector,
    )


def send_teams(
    event: Mapping[str, Any],
    cfg: NotificationConfig,
    *,
    resolver: Callable[[str, int], Sequence[Any]] | None = None,
    connector: Callable[..., tuple[int, bytes]] | None = None,
) -> None:
    if not cfg.teams_webhook_url:
        raise ChannelDeliveryError("Teams channel is not configured", retryable=False)
    body = json.dumps(build_teams_payload(event), separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    post_webhook_json(
        cfg.teams_webhook_url,
        body,
        allow_private_hosts=cfg.allow_private_hosts,
        secrets=cfg.secret_values(),
        resolver=resolver,
        connector=connector,
    )


def send_webhook(
    event: Mapping[str, Any],
    cfg: NotificationConfig,
    *,
    now: datetime | None = None,
    resolver: Callable[[str, int], Sequence[Any]] | None = None,
    connector: Callable[..., tuple[int, bytes]] | None = None,
) -> None:
    if not cfg.webhook_url or not cfg.webhook_secret:
        raise ChannelDeliveryError("Webhook channel is not configured", retryable=False)
    ref_now = now if now is not None else datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    ts = str(int(ref_now.timestamp()))
    raw_body = json.dumps(
        build_webhook_payload(event),
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=True,
    ).encode("utf-8")
    sig = sign_webhook_payload(cfg.webhook_secret, ts, raw_body)
    post_webhook_json(
        cfg.webhook_url,
        raw_body,
        headers={
            "X-Truvan-Timestamp": ts,
            "X-Truvan-Signature": sig,
        },
        allow_private_hosts=cfg.allow_private_hosts,
        secrets=cfg.secret_values(),
        resolver=resolver,
        connector=connector,
    )


def send_email(
    event: Mapping[str, Any],
    cfg: NotificationConfig,
    *,
    smtp_cls: Any = None,
    smtp_ssl_cls: Any = None,
) -> None:
    if not cfg.smtp_host or not cfg.smtp_from:
        raise ChannelDeliveryError("Email channel is not configured", retryable=False)
    recipients = resolve_email_recipients(cfg, event)
    if not recipients:
        raise ChannelDeliveryError("No valid email recipients configured", retryable=False)

    msg = build_email_message(event, sender=cfg.smtp_from, recipients=recipients)
    ssl_ctx = ssl.create_default_context()
    secrets = cfg.secret_values()

    try:
        if cfg.smtp_port == 465:
            cls_ssl = smtp_ssl_cls or smtplib.SMTP_SSL
            with cls_ssl(
                cfg.smtp_host,
                cfg.smtp_port,
                timeout=TOTAL_TIMEOUT_SECONDS,
                context=ssl_ctx,
            ) as client:
                client.ehlo()
                if cfg.smtp_username:
                    client.login(cfg.smtp_username, cfg.smtp_password)
                client.send_message(msg, from_addr=cfg.smtp_from, to_addrs=recipients)
        else:
            cls_smtp = smtp_cls or smtplib.SMTP
            with cls_smtp(
                cfg.smtp_host,
                cfg.smtp_port,
                timeout=TOTAL_TIMEOUT_SECONDS,
            ) as client:
                client.ehlo()
                if client.has_extn("starttls"):
                    client.starttls(context=ssl_ctx)
                    client.ehlo()
                elif not cfg.smtp_allow_plaintext:
                    raise ChannelDeliveryError(
                        "SMTP server does not support STARTTLS and plaintext is disabled",
                        retryable=False,
                    )
                if cfg.smtp_username:
                    client.login(cfg.smtp_username, cfg.smtp_password)
                client.send_message(msg, from_addr=cfg.smtp_from, to_addrs=recipients)
    except ChannelDeliveryError:
        raise
    except smtplib.SMTPAuthenticationError as exc:
        raise ChannelDeliveryError("SMTP authentication failed", retryable=False) from exc
    except ssl.SSLCertVerificationError as exc:
        raise ChannelDeliveryError("SMTP TLS certificate verification failed", retryable=False) from exc
    except (socket.timeout, TimeoutError) as exc:
        raise ChannelDeliveryError("SMTP delivery timed out", retryable=True) from exc
    except smtplib.SMTPResponseException as exc:
        code = int(getattr(exc, "smtp_code", 0) or 0)
        retryable = 400 <= code < 500
        raise ChannelDeliveryError(f"SMTP error {code}" if code else "SMTP delivery error", retryable=retryable) from exc
    except (smtplib.SMTPException, OSError) as exc:
        safe = sanitize_error(f"SMTP error: {type(exc).__name__}", secrets=secrets)
        raise ChannelDeliveryError(safe, retryable=True) from exc


def send_to_channel(
    channel: str,
    event: Mapping[str, Any],
    cfg: NotificationConfig,
    *,
    now: datetime | None = None,
    resolver: Callable[[str, int], Sequence[Any]] | None = None,
    connector: Callable[..., tuple[int, bytes]] | None = None,
    smtp_cls: Any = None,
    smtp_ssl_cls: Any = None,
) -> None:
    """Dispatch one event to a single named channel."""
    ch = str(channel or "").strip().lower()
    if ch == "slack":
        send_slack(event, cfg, resolver=resolver, connector=connector)
    elif ch == "teams":
        send_teams(event, cfg, resolver=resolver, connector=connector)
    elif ch == "webhook":
        send_webhook(event, cfg, now=now, resolver=resolver, connector=connector)
    elif ch == "email":
        send_email(event, cfg, smtp_cls=smtp_cls, smtp_ssl_cls=smtp_ssl_cls)
    else:
        raise ChannelDeliveryError(f"Unknown notification channel '{ch}'", retryable=False)


def deliver_with_retries(
    channel: str,
    event: Mapping[str, Any],
    cfg: NotificationConfig,
    *,
    max_retries: int = 2,
    backoff_base_seconds: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep,
    send_fn: Callable[[str, Mapping[str, Any], NotificationConfig], None] | None = None,
    now: datetime | None = None,
    resolver: Callable[[str, int], Sequence[Any]] | None = None,
    connector: Callable[..., tuple[int, bytes]] | None = None,
    smtp_cls: Any = None,
    smtp_ssl_cls: Any = None,
) -> tuple[bool, str]:
    """Deliver `event` to `channel` with up to `max_retries` backoff retries on 5xx / network errors.

    Never retries on 4xx, 3xx, SSRF refusals, TLS cert failures, or plaintext refusals.
    Returns `(ok, safe_error)`.
    """
    secrets = cfg.secret_values()
    attempts = 1 + max(0, int(max_retries))
    last_err = ""
    event_id = sanitize_text(event.get("event_id"), max_len=64)
    trigger = sanitize_text(event.get("trigger"), max_len=64)

    for attempt in range(attempts):
        try:
            if send_fn is not None:
                send_fn(channel, event, cfg)
            else:
                send_to_channel(
                    channel,
                    event,
                    cfg,
                    now=now,
                    resolver=resolver,
                    connector=connector,
                    smtp_cls=smtp_cls,
                    smtp_ssl_cls=smtp_ssl_cls,
                )
            logger.info(
                "notification delivered channel=%s trigger=%s event_id=%s",
                channel,
                trigger,
                event_id,
            )
            return True, ""
        except ChannelDeliveryError as exc:
            last_err = sanitize_error(exc.safe_message, secrets=secrets, max_len=MAX_ERROR_LEN)
            retryable = exc.retryable
        except Exception as exc:  # noqa: BLE001 — isolate channel failures and scrub secrets
            last_err = sanitize_error(f"{type(exc).__name__}: {exc}", secrets=secrets, max_len=MAX_ERROR_LEN)
            retryable = True

        logger.warning(
            "notification attempt failed channel=%s trigger=%s event_id=%s attempt=%d retryable=%s error=%s",
            channel,
            trigger,
            event_id,
            attempt + 1,
            retryable,
            last_err,
        )
        if not retryable or attempt + 1 >= attempts:
            break
        delay = max(0.0, float(backoff_base_seconds)) * (2**attempt)
        if delay > 0:
            sleep_fn(delay)

    return False, last_err or "Delivery failed"
