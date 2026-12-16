"""Secrets in request query strings never reach the access log."""

from __future__ import annotations

import logging

import pytest

from redactor import (
    AccessLogSecretFilter,
    install_access_log_redaction,
    redact_url_query_secrets,
)

SECRET = "test-webhook-secret-0000000000000000"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (f"/api/events/eventgrid?code={SECRET}", "/api/events/eventgrid?code=[REDACTED]"),
        (f"/api/events/eventgrid?auto_scan=true&code={SECRET}", "/api/events/eventgrid?auto_scan=true&code=[REDACTED]"),
        (f"/x?CODE={SECRET}&limit=5", "/x?CODE=[REDACTED]&limit=5"),
        (f"/x?api-key={SECRET}&sig=abc%2Bdef&token=t1", "/x?api-key=[REDACTED]&sig=[REDACTED]&token=[REDACTED]"),
        (f"/x?client_secret={SECRET}#frag", "/x?client_secret=[REDACTED]#frag"),
        ("/api/events/eventgrid?limit=50", "/api/events/eventgrid?limit=50"),
        ("/api/health", "/api/health"),
        ("/x?code=", "/x?code="),
        ("/x?encoded=code%3Dnot-a-param", "/x?encoded=code%3Dnot-a-param"),
    ],
)
def test_redact_url_query_secrets(path, expected):
    assert redact_url_query_secrets(path) == expected


def _access_record(path: str) -> logging.LogRecord:
    # Same shape uvicorn.access emits: (client_addr, method, full_path, http_version, status_code)
    return logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1,
        '%s - "%s %s HTTP/%s" %d', ("10.0.0.1:5000", "POST", path, "1.1", 200), None,
    )


def test_filter_masks_secret_in_formatted_access_line():
    record = _access_record(f"/api/events/eventgrid?code={SECRET}")
    assert AccessLogSecretFilter().filter(record) is True  # never drops the line
    line = record.getMessage()
    assert SECRET not in line
    assert "code=[REDACTED]" in line and "POST" in line and "200" in line


def test_filter_leaves_other_records_alone():
    record = logging.LogRecord("app", logging.INFO, __file__, 1, "plain %s", ("message",), None)
    assert AccessLogSecretFilter().filter(record) is True
    assert record.getMessage() == "plain message"


def test_install_is_idempotent_and_survives_reconfiguration():
    logger = logging.getLogger("uvicorn.access")
    logger.filters = [f for f in logger.filters if not isinstance(f, AccessLogSecretFilter)]
    install_access_log_redaction()
    install_access_log_redaction()
    assert sum(isinstance(f, AccessLogSecretFilter) for f in logger.filters) == 1


def test_app_startup_installs_filter():
    from fastapi.testclient import TestClient

    import main

    logger = logging.getLogger("uvicorn.access")
    logger.filters = [f for f in logger.filters if not isinstance(f, AccessLogSecretFilter)]
    with TestClient(main.app):
        assert any(isinstance(f, AccessLogSecretFilter) for f in logger.filters)
