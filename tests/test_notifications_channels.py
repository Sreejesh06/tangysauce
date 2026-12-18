"""Unit tests for outbound webhook safety, channel payload formatting, SMTP TLS, retries, and secret redaction."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from config import NotificationConfig
from notifications.channels import (
    ChannelDeliveryError,
    MAX_RESPONSE_BYTES,
    _PinnedHTTPSConnection,
    build_email_message,
    build_slack_payload,
    build_teams_payload,
    deliver_with_retries,
    post_webhook_json,
    send_email,
    send_slack,
    send_teams,
    send_webhook,
)
from notifications.dispatcher import NotificationDispatcher
from notifications.events import build_sample_event
from notifications.store import NotificationStore
from registry_store import AIRegistryStore


def _addrinfo(ip: str, port: int = 443) -> tuple[Any, ...]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return (family, socket.SOCK_STREAM, 6, "", sockaddr)


def _sample_event(**overrides: Any) -> dict[str, Any]:
    ev = build_sample_event(
        studio_base_url="https://studio.truvan.example",
        now=datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc),
    )
    ev.update(overrides)
    return ev


# ---------------------------------------------------------------------------
# 1. Outbound safety (https-only, IP vetting, mixed DNS, 3xx, pinned IP + SNI)
# ---------------------------------------------------------------------------


def test_http_scheme_always_refused_even_when_private_hosts_allowed() -> None:
    called = {"connect": 0}

    def fake_connector(**_kwargs: Any) -> tuple[int, bytes]:
        called["connect"] += 1
        return 200, b"ok"

    for allow_private in (False, True):
        with pytest.raises(ChannelDeliveryError) as exc_info:
            post_webhook_json(
                "http://hooks.example.com/notify",
                b"{}",
                allow_private_hosts=allow_private,
                resolver=lambda host, port: [_addrinfo("93.184.216.34", port)],
                connector=fake_connector,
            )
        assert exc_info.value.retryable is False
        assert "hooks.example.com" not in str(exc_info.value)
    assert called["connect"] == 0


@pytest.mark.parametrize(
    "bad_ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::127.0.0.1",
        "0.0.0.0",
    ],
)
def test_disallowed_resolved_ips_are_refused(bad_ip: str) -> None:
    connected = {"count": 0}

    def fake_connector(**_kwargs: Any) -> tuple[int, bytes]:
        connected["count"] += 1
        return 200, b"ok"

    with pytest.raises(ChannelDeliveryError) as exc_info:
        post_webhook_json(
            "https://hooks.example.com/secret-path-token",
            b"{}",
            allow_private_hosts=False,
            resolver=lambda _h, port: [_addrinfo(bad_ip, port)],
            connector=fake_connector,
        )
    assert exc_info.value.retryable is False
    assert "secret-path-token" not in str(exc_info.value)
    assert connected["count"] == 0


def test_host_resolving_to_one_public_and_one_private_address_is_refused() -> None:
    connected = {"count": 0}

    def fake_connector(**_kwargs: Any) -> tuple[int, bytes]:
        connected["count"] += 1
        return 200, b"ok"

    with pytest.raises(ChannelDeliveryError) as exc_info:
        post_webhook_json(
            "https://dual.example.com/hook",
            b"{}",
            allow_private_hosts=False,
            resolver=lambda _h, port: [_addrinfo("93.184.216.34", port), _addrinfo("10.0.0.8", port)],
            connector=fake_connector,
        )
    assert exc_info.value.retryable is False
    assert connected["count"] == 0


def test_3xx_redirect_not_followed_and_recorded_failed_without_retry() -> None:
    calls = {"count": 0}

    def fake_connector(**_kwargs: Any) -> tuple[int, bytes]:
        calls["count"] += 1
        return 302, b""

    cfg = NotificationConfig(enabled=True, slack_webhook_url="https://hooks.slack.com/services/T/B/SECRET")
    ok, err = deliver_with_retries(
        "slack",
        _sample_event(),
        cfg,
        max_retries=2,
        sleep_fn=lambda _s: None,
        resolver=lambda _h, port: [_addrinfo("93.184.216.34", port)],
        connector=fake_connector,
    )
    assert ok is False
    assert calls["count"] == 1
    assert "302" in err or "redirect" in err.lower()
    assert "SECRET" not in err


def test_connection_targets_vetted_ip_with_sni_equal_to_hostname() -> None:
    seen_connector: dict[str, Any] = {}

    def fake_connector(**kwargs: Any) -> tuple[int, bytes]:
        seen_connector.update(kwargs)
        return 200, b"ok"

    status = post_webhook_json(
        "https://hooks.partner.example/v1/events",
        b'{"ok":true}',
        resolver=lambda _h, port: [_addrinfo("93.184.216.34", port)],
        connector=fake_connector,
    )
    assert status == 200
    assert seen_connector["ip"] == "93.184.216.34"
    assert seen_connector["port"] == 443
    assert seen_connector["server_hostname"] == "hooks.partner.example"
    assert seen_connector["path"] == "/v1/events"

    # Also verify _PinnedHTTPSConnection itself connects to the vetted IP and wraps TLS with SNI = hostname
    sock_calls: list[tuple[str, int, float]] = []
    sni_calls: list[str] = []

    class _FakeRawSock:
        def settimeout(self, _t: float) -> None:
            pass

        def close(self) -> None:
            pass

    class _FakeSSLContext:
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True

        def wrap_socket(self, sock: Any, *, server_hostname: str) -> Any:
            sni_calls.append(server_hostname)
            return sock

    def _fake_sock_connect(ip: str, port: int, timeout: float) -> Any:
        sock_calls.append((ip, port, timeout))
        return _FakeRawSock()

    conn = _PinnedHTTPSConnection(
        "hooks.partner.example",
        443,
        connect_ip="93.184.216.34",
        connect_timeout=5.0,
        total_timeout=10.0,
        context=_FakeSSLContext(),  # type: ignore[arg-type]
        socket_connector=_fake_sock_connect,
    )
    conn.connect()
    assert sock_calls == [("93.184.216.34", 443, 5.0)]
    assert sni_calls == ["hooks.partner.example"]


def test_default_https_connector_caps_response_read_at_64kb(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    read_sizes: list[int] = []
    secret_body = b"RESPONSE_BODY_SECRET_NEVER_LOG_" + (b"x" * (MAX_RESPONSE_BYTES + 1024))

    class _FakeResp:
        status = 200

        def read(self, amt: int = -1) -> bytes:
            read_sizes.append(amt)
            return secret_body[:amt]

    class _FakeConn:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            self.sock = None

        def request(self, *_a: Any, **_kw: Any) -> None:
            pass

        def remaining_timeout(self) -> float:
            return 9.0

        def getresponse(self) -> _FakeResp:
            return _FakeResp()

        def close(self) -> None:
            pass

    import notifications.channels as ch_mod

    monkeypatch.setattr(ch_mod, "_PinnedHTTPSConnection", _FakeConn)
    with caplog.at_level(logging.DEBUG, logger="notifications"):
        status = post_webhook_json(
            "https://hooks.partner.example/v1/events",
            b"{}",
            resolver=lambda _h, port: [_addrinfo("93.184.216.34", port)],
        )
    assert status == 200
    assert read_sizes == [MAX_RESPONSE_BYTES]
    assert "RESPONSE_BODY_SECRET_NEVER_LOG_" not in caplog.text


def test_allow_private_hosts_lifts_only_private_rule() -> None:
    seen: list[str] = []

    def fake_connector(**kwargs: Any) -> tuple[int, bytes]:
        seen.append(kwargs["ip"])
        return 200, b"ok"

    # Private RFC1918 over https -> allowed when allow_private_hosts=True
    for private_ip in ("10.1.2.3", "172.16.4.5", "192.168.10.20", "100.64.1.1"):
        status = post_webhook_json(
            "https://relay.internal/hook",
            b"{}",
            allow_private_hosts=True,
            resolver=lambda _h, port, ip=private_ip: [_addrinfo(ip, port)],
            connector=fake_connector,
        )
        assert status == 200
    assert seen == ["10.1.2.3", "172.16.4.5", "192.168.10.20", "100.64.1.1"]

    # Non-private-relay rules remain enforced: http://, link-local IMDS, loopback, unspecified
    with pytest.raises(ChannelDeliveryError):
        post_webhook_json(
            "http://relay.internal/hook",
            b"{}",
            allow_private_hosts=True,
            resolver=lambda _h, port: [_addrinfo("10.1.2.3", port)],
            connector=fake_connector,
        )
    for still_blocked in ("169.254.169.254", "127.0.0.1", "0.0.0.0", "fe80::1", "::1"):
        with pytest.raises(ChannelDeliveryError):
            post_webhook_json(
                "https://relay.internal/hook",
                b"{}",
                allow_private_hosts=True,
                resolver=lambda _h, port, ip=still_blocked: [_addrinfo(ip, port)],
                connector=fake_connector,
            )


# ---------------------------------------------------------------------------
# 2. Webhook HMAC signature, Slack/Teams payload shapes & escaping
# ---------------------------------------------------------------------------


def test_generic_webhook_hmac_signature_verifies_with_documented_recipe() -> None:
    captured: dict[str, Any] = {}

    def fake_connector(**kwargs: Any) -> tuple[int, bytes]:
        captured.update(kwargs)
        return 200, b"ok"

    secret = "whsec_test_hmac_secret_value"
    cfg = NotificationConfig(
        enabled=True,
        webhook_url="https://receiver.example.com/truvan",
        webhook_secret=secret,
    )
    fixed_now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    ev = _sample_event()
    send_webhook(
        ev,
        cfg,
        now=fixed_now,
        resolver=lambda _h, port: [_addrinfo("93.184.216.34", port)],
        connector=fake_connector,
    )

    raw_body: bytes = captured["body"]
    parsed = json.loads(raw_body.decode("utf-8"))
    assert parsed["schema"] == "truvan.notification.v1"
    assert parsed["event"]["event_id"] == ev["event_id"]

    headers = {k.lower(): v for k, v in captured["headers"].items()}
    ts = headers["x-truvan-timestamp"]
    sig = headers["x-truvan-signature"]
    assert ts == str(int(fixed_now.timestamp()))
    expected_digest = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.".encode("utf-8") + raw_body,
        hashlib.sha256,
    ).hexdigest()
    assert sig == f"sha256={expected_digest}"


def test_webhook_channel_requires_secret_to_be_configured() -> None:
    cfg_no_secret = NotificationConfig(
        enabled=True,
        webhook_url="https://receiver.example.com/truvan",
        webhook_secret="",
    )
    assert cfg_no_secret.is_channel_configured("webhook") is False


def test_slack_payload_shape_and_mrkdwn_escaping() -> None:
    ev = _sample_event()
    ev["subject"]["name"] = "bot-<!channel>-<https://evil|click>&co"
    ev["title"] = "Alert for <!channel> and <https://evil|click>"

    payload = build_slack_payload(ev)
    assert isinstance(payload.get("text"), str) and payload["text"]
    assert isinstance(payload.get("blocks"), list) and len(payload["blocks"]) >= 2

    # Every mrkdwn text object must set verbatim=True so Slack does not auto-link or parse @here/#channel
    mrkdwn_objs: list[dict[str, Any]] = []

    def _collect_mrkdwn(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "mrkdwn":
                mrkdwn_objs.append(node)
            for v in node.values():
                _collect_mrkdwn(v)
        elif isinstance(node, list):
            for item in node:
                _collect_mrkdwn(item)

    _collect_mrkdwn(payload["blocks"])
    assert len(mrkdwn_objs) >= 2
    assert all(obj.get("verbatim") is True for obj in mrkdwn_objs)

    raw = json.dumps(payload)
    assert "<!channel>" not in raw
    assert "<https://evil|click>" not in raw
    assert "&lt;!channel&gt;" in raw
    assert "&lt;https://evil|click&gt;" in raw
    assert "&amp;co" in raw


def test_teams_adaptive_card_14_payload_shape_and_escaping() -> None:
    ev = _sample_event()
    ev["subject"]["name"] = "R&D <at>everyone</at> [click](https://evil.example) *bold*"

    payload = build_teams_payload(ev)
    assert payload["type"] == "message"
    assert isinstance(payload["attachments"], list) and len(payload["attachments"]) == 1
    att = payload["attachments"][0]
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = att["content"]
    assert card["type"] == "AdaptiveCard"
    assert card["version"] == "1.4"
    assert isinstance(card["body"], list) and len(card["body"]) >= 2

    raw = json.dumps(payload)
    # Teams renders HTML entities literally: must NOT HTML-escape &, <, >
    assert "R&D" in raw
    assert "&amp;" not in raw
    assert "&lt;" not in raw
    assert "&gt;" not in raw
    # Markdown/mention control sequences are backslash-escaped
    assert "<at>everyone</at>" not in raw
    assert "[click](https://evil.example)" not in raw
    assert "*bold*" not in raw


# ---------------------------------------------------------------------------
# 3. Email: plain + escaped HTML, STARTTLS, implicit TLS, plaintext refused, owners
# ---------------------------------------------------------------------------


def test_email_has_plain_and_escaped_html_parts() -> None:
    ev = _sample_event()
    ev["subject"]["name"] = '<script>alert("xss")</script>'
    ev["details"] = {
        "drift_fields": [{"field": "owner", "declared": "<b>a</b>", "observed": "c&d"}]
    }
    msg = build_email_message(ev, sender="alerts@truvan.example", recipients=["sec@acme.com"])
    assert msg.is_multipart()
    parts = {p.get_content_type(): p.get_content() for p in msg.iter_parts()}
    assert "text/plain" in parts
    assert "text/html" in parts
    assert '<script>alert("xss")</script>' not in parts["text/html"]
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in parts["text/html"]
    assert "&lt;b&gt;a&lt;/b&gt;" in parts["text/html"]
    assert "c&amp;d" in parts["text/html"]


def test_email_uses_starttls_on_587_and_refuses_plaintext_unless_allowed() -> None:
    events_seen: list[str] = []
    sent_to: list[list[str]] = []

    class _FakeSMTPWithStartTLS:
        def __init__(self, host: str, port: int, timeout: float = 10.0) -> None:
            events_seen.append(f"connect:{host}:{port}")

        def __enter__(self) -> "_FakeSMTPWithStartTLS":
            return self

        def __exit__(self, *_args: Any) -> None:
            events_seen.append("quit")

        def ehlo(self) -> None:
            events_seen.append("ehlo")

        def has_extn(self, name: str) -> bool:
            return name.lower() == "starttls"

        def starttls(self, context: ssl.SSLContext | None = None) -> None:
            assert context is not None
            events_seen.append("starttls")

        def login(self, user: str, password: str) -> None:
            events_seen.append(f"login:{user}")

        def send_message(self, _msg: Any, from_addr: str = "", to_addrs: Any = None) -> None:
            sent_to.append(list(to_addrs or []))
            events_seen.append(f"send:{from_addr}")

    cfg = NotificationConfig(
        enabled=True,
        smtp_host="smtp.acme.example",
        smtp_port=587,
        smtp_username="notifier",
        smtp_password="smtp-super-secret-password",
        smtp_from="alerts@truvan.example",
        smtp_to=("sec@acme.com",),
        email_owners=True,
    )
    ev = _sample_event()
    ev["subject"]["owner"] = "workload-owner@acme.com"
    send_email(ev, cfg, smtp_cls=_FakeSMTPWithStartTLS)
    assert "starttls" in events_seen
    assert "login:notifier" in events_seen
    assert sent_to == [["sec@acme.com", "workload-owner@acme.com"]]

    # Now a server without STARTTLS -> refused when smtp_allow_plaintext=False
    class _FakeSMTPNoTLS(_FakeSMTPWithStartTLS):
        def has_extn(self, _name: str) -> bool:
            return False

    with pytest.raises(ChannelDeliveryError) as exc_info:
        send_email(ev, cfg, smtp_cls=_FakeSMTPNoTLS)
    assert exc_info.value.retryable is False
    assert "smtp-super-secret-password" not in str(exc_info.value)

    # Allowed when smtp_allow_plaintext=True
    sent_to.clear()
    cfg_plain = NotificationConfig(
        enabled=True,
        smtp_host="smtp.acme.example",
        smtp_port=25,
        smtp_from="alerts@truvan.example",
        smtp_to=("sec@acme.com",),
        smtp_allow_plaintext=True,
    )
    send_email(ev, cfg_plain, smtp_cls=_FakeSMTPNoTLS)
    assert sent_to == [["sec@acme.com"]]

    # Port 465 uses implicit TLS (SMTP_SSL)
    ssl_used: list[tuple[str, int]] = []

    class _FakeSMTPSSL(_FakeSMTPWithStartTLS):
        def __init__(self, host: str, port: int, timeout: float = 10.0, context: Any = None) -> None:
            assert context is not None
            ssl_used.append((host, port))

    cfg_ssl = NotificationConfig(
        enabled=True,
        smtp_host="smtp.acme.example",
        smtp_port=465,
        smtp_from="alerts@truvan.example",
        smtp_to=("sec@acme.com",),
    )
    send_email(ev, cfg_ssl, smtp_ssl_cls=_FakeSMTPSSL)
    assert ssl_used == [("smtp.acme.example", 465)]

    # Default email_owners=False does NOT send to owner; non-email/header-injected owner is ignored even when True
    sent_to.clear()
    cfg_no_owners = NotificationConfig(
        enabled=True,
        smtp_host="smtp.acme.example",
        smtp_port=587,
        smtp_from="alerts@truvan.example",
        smtp_to=("sec@acme.com",),
        email_owners=False,
    )
    send_email(ev, cfg_no_owners, smtp_cls=_FakeSMTPWithStartTLS)
    assert sent_to == [["sec@acme.com"]]

    sent_to.clear()
    ev_bad_owner = _sample_event()
    ev_bad_owner["subject"]["owner"] = "bad@acme.com\r\nBcc:evil@attacker.example"
    send_email(ev_bad_owner, cfg, smtp_cls=_FakeSMTPWithStartTLS)
    assert sent_to == [["sec@acme.com"]]


# ---------------------------------------------------------------------------
# 4. Retries (2 on 5xx, 0 on 4xx), short redacted errors, queue drop-oldest, logs
# ---------------------------------------------------------------------------


def test_retries_two_on_5xx_none_on_4xx_and_redacts_secrets_and_urls(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "whsec_never_leak_this_secret"
    secret_url = "https://hooks.example.com/hooks/SECRET_TOKEN_PATH_999"
    cfg = NotificationConfig(
        enabled=True,
        webhook_url=secret_url,
        webhook_secret=secret,
    )

    # 5xx -> 1 initial + 2 retries = 3 total attempts, then failed with short clean error
    attempts_5xx = {"n": 0}
    sleeps: list[float] = []

    def _connector_503(**_kwargs: Any) -> tuple[int, bytes]:
        attempts_5xx["n"] += 1
        return 503, f"upstream error at {secret_url} with {secret}".encode("utf-8")

    with caplog.at_level(logging.DEBUG, logger="notifications"):
        ok, err = deliver_with_retries(
            "webhook",
            _sample_event(),
            cfg,
            max_retries=2,
            backoff_base_seconds=0.1,
            sleep_fn=sleeps.append,
            resolver=lambda _h, port: [_addrinfo("93.184.216.34", port)],
            connector=_connector_503,
        )

    assert ok is False
    assert attempts_5xx["n"] == 3
    assert len(sleeps) == 2
    assert len(err) <= 200
    assert secret not in err
    assert secret_url not in err
    assert "SECRET_TOKEN_PATH_999" not in err

    # 4xx -> 1 attempt only, NO retries!
    attempts_4xx = {"n": 0}
    sleeps_4xx: list[float] = []

    def _connector_400(**_kwargs: Any) -> tuple[int, bytes]:
        attempts_4xx["n"] += 1
        return 400, b"bad request"

    ok4, err4 = deliver_with_retries(
        "webhook",
        _sample_event(),
        cfg,
        max_retries=2,
        sleep_fn=sleeps_4xx.append,
        resolver=lambda _h, port: [_addrinfo("93.184.216.34", port)],
        connector=_connector_400,
    )
    assert ok4 is False
    assert attempts_4xx["n"] == 1
    assert sleeps_4xx == []
    assert secret not in err4
    assert secret_url not in err4

    # Verify stored failure row in DB and caplog contain neither URL nor secret
    reg = AIRegistryStore(db_path=tmp_path / "retry_err.sqlite3")
    store = NotificationStore(reg)
    disp = NotificationDispatcher(
        store,
        config_loader=lambda: cfg,
        send_fn=lambda _ch, _ev, _c: (_ for _ in ()).throw(
            RuntimeError(f"boom {secret_url} {secret}")
        ),
        sleep_fn=lambda _s: None,
        sync_mode=True,
    )
    ev = _sample_event()
    store.record_delivery_result(
        "manual-ev",
        status="failed",
        channels=["webhook"],
        error=err,
    )
    # Also exercise dispatcher failure recording path via send_test
    res = disp.send_test("webhook", demo=False)
    assert res["status"] == "failed"
    assert secret not in res.get("error", "")
    assert secret_url not in res.get("error", "")

    # Check repr(cfg) and caplog never leak secrets or URLs
    assert secret not in repr(cfg)
    assert secret_url not in repr(cfg)
    assert secret not in caplog.text
    assert secret_url not in caplog.text


def test_bounded_queue_drops_oldest_and_counts_dropped(tmp_path: Path) -> None:
    reg = AIRegistryStore(db_path=tmp_path / "queue_drop.sqlite3")
    store = NotificationStore(reg)
    cfg = NotificationConfig(enabled=True, slack_webhook_url="https://hooks.slack.com/services/T/B/X")

    import threading

    gate = threading.Event()
    delivered_ids: list[str] = []

    def _blocked_send(_ch: str, ev: dict[str, Any], _c: NotificationConfig) -> None:
        gate.wait(timeout=3.0)
        delivered_ids.append(ev["event_id"])

    disp = NotificationDispatcher(
        store,
        config_loader=lambda: cfg,
        send_fn=_blocked_send,
        sync_mode=False,
        max_queue_size=3,
    )
    try:
        # Enqueue 6 events rapidly while worker is blocked on the 1st event
        for i in range(6):
            ev = _sample_event(event_id=f"ev-{i}")
            disp.enqueue(ev["event_id"], ev, ["slack"], cfg)
        stats_while_full = disp.queue_stats()
        assert stats_while_full["dropped"] >= 2
        gate.set()
        assert disp.wait_idle(timeout=3.0) is True
        # Newest events survived; oldest queued ones were dropped
        assert "ev-5" in delivered_ids
        assert disp.queue_stats()["pending"] == 0
    finally:
        gate.set()
        disp.stop()


def test_dribbling_slowloris_server_aborts_within_total_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading
    import time

    import notifications.channels as ch_mod

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    stop_srv = threading.Event()

    def _serve() -> None:
        try:
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(2.0)
                try:
                    conn.recv(65536)
                except OSError:
                    return
                conn.sendall(b"HTTP/1.1 200 OK\r\n")
                for i in range(10):
                    if stop_srv.wait(0.7):
                        return
                    try:
                        conn.sendall(f"X-Drip-{i}: a\r\n".encode("ascii"))
                    except OSError:
                        return
                conn.sendall(b"Content-Length: 0\r\n\r\n")
        except OSError:
            pass
        finally:
            try:
                srv.close()
            except OSError:
                pass

    t_srv = threading.Thread(target=_serve, daemon=True)
    t_srv.start()

    class _FakeCtx(ssl.SSLContext):
        def wrap_socket(self, sock: Any, server_hostname: Any = None, **_kw: Any) -> Any:
            return sock

    monkeypatch.setattr(ch_mod.ssl, "create_default_context", lambda: _FakeCtx(ssl.PROTOCOL_TLS_CLIENT))

    total_timeout = 2.0
    t0 = time.monotonic()
    try:
        with pytest.raises((socket.timeout, TimeoutError)):
            ch_mod._default_https_connector(
                ip="127.0.0.1",
                port=port,
                server_hostname="example.com",
                method="POST",
                path="/",
                headers={"Host": "example.com"},
                body=b"{}",
                connect_timeout=1.0,
                total_timeout=total_timeout,
            )
    finally:
        stop_srv.set()
        t_srv.join(timeout=2.0)

    elapsed = time.monotonic() - t0
    assert elapsed <= total_timeout + 0.5, f"Slowloris request took {elapsed:.2f}s (limit {total_timeout + 0.5:.2f}s)"
