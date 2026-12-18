"""Tests for Stage 2 security, SSRF, redaction, and collector/SIEM functional fixes."""

from __future__ import annotations

import ipaddress
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

import config as connector_config


# ---------------------------------------------------------------------------
# 1. net_guard: zero-dependency SSRF, IPv4 literal, loopback, & SCM base URLs
# ---------------------------------------------------------------------------


def test_net_guard_has_zero_dependencies_on_integrations_or_collectors() -> None:
    import net_guard

    source = Path(net_guard.__file__).read_text(encoding="utf-8")
    assert "integrations" not in source
    assert "collectors" not in source


@pytest.mark.parametrize(
    ("ip_str", "expected"),
    [
        ("127.0.0.1", True),
        ("10.0.0.5", True),
        ("172.16.0.1", True),
        ("192.168.1.1", True),
        ("169.254.169.254", True),
        ("100.64.0.1", True),
        ("0.0.0.0", True),
        ("::1", True),
        ("::", True),
        ("fe80::1", True),
        ("fc00::1", True),
        ("::ffff:127.0.0.1", True),
        ("::ffff:169.254.169.254", True),
        ("::ffff:100.64.0.1", True),
        ("93.184.216.34", False),
        ("20.42.73.25", False),
    ],
)
def test_net_guard_is_blocked_ip(ip_str: str, expected: bool) -> None:
    from net_guard import _is_blocked_ip

    assert _is_blocked_ip(ipaddress.ip_address(ip_str)) is expected


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://0177.0.0.1/hook",
        "https://127.00.0.1/hook",
        "https://0x7f.0.0.1/hook",
        "https://0x7f000001/hook",
        "https://2130706433/hook",
        "https://127.1/hook",
        "https://999.0.0.1/hook",
        "https://api.bitbucket.org\nX-Foo: bar",
        "https://api.bitbucket.org/2.0\r\n",
        "https://user:pass@api.bitbucket.org/2.0",
    ],
)
def test_net_guard_rejects_non_canonical_ipv4_whitespace_and_userinfo(bad_url: str) -> None:
    from net_guard import OutboundUrlValidationError, validate_outbound_url

    with pytest.raises(OutboundUrlValidationError):
        validate_outbound_url(bad_url)


def test_net_guard_localhost_under_test_flag_must_resolve_only_to_loopback() -> None:
    from net_guard import OutboundUrlValidationError, validate_outbound_url

    # Pure loopback resolution succeeds under allow_insecure_local_for_tests=True
    assert (
        validate_outbound_url(
            "http://localhost:8080/hook",
            dns_resolver=lambda _h, _p=8080: ["127.0.0.1", "::1"],
            allow_insecure_local_for_tests=True,
        )
        == "http://localhost:8080/hook"
    )

    # Public or private non-loopback resolution MUST fail even with allow_insecure_local_for_tests=True
    for bad_ip in ("93.184.216.34", "10.0.0.1", "169.254.169.254", "0.0.0.0"):
        with pytest.raises(OutboundUrlValidationError):
            validate_outbound_url(
                "http://localhost:8080/hook",
                dns_resolver=lambda _h, _p=8080, _ip=bad_ip: [_ip],
                allow_insecure_local_for_tests=True,
            )

    # Mixed loopback + public IP must also fail
    with pytest.raises(OutboundUrlValidationError):
        validate_outbound_url(
            "http://localhost:8080/hook",
            dns_resolver=lambda _h, _p=8080: ["127.0.0.1", "93.184.216.34"],
            allow_insecure_local_for_tests=True,
        )


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "http://api.github.com",
        "https://169.254.169.254",
        "https://127.0.0.1",
        "https://[::1]",
        "https://[::ffff:127.0.0.1]",
        "https://0.0.0.0",
        "https://10.0.0.5",
        "https://0177.0.0.1",
        "https://2130706433",
        "https://0x7f000001",
        "https://api.bitbucket.org\nX-Foo: bar",
        "https://user:secret@api.bitbucket.org/2.0",
        "https://api.bitbucket.org/2.0?token=abc",
        "https://api.bitbucket.org/2.0#frag",
        "https://localhost/2.0",
    ],
)
def test_is_valid_scm_base_url_blocks_ssrf_and_smuggling(bad_url: str) -> None:
    from net_guard import is_valid_scm_base_url

    assert is_valid_scm_base_url(bad_url) is False


def test_is_valid_scm_base_url_allows_valid_https_and_loopback_test_mode() -> None:
    from net_guard import is_valid_scm_base_url

    assert is_valid_scm_base_url("https://api.github.com") is True
    assert is_valid_scm_base_url("https://gitlab.example.com") is True
    assert is_valid_scm_base_url("https://api.bitbucket.org/2.0") is True
    assert is_valid_scm_base_url("http://127.0.0.1:8080/2.0", allow_insecure_local_for_tests=True) is True
    assert is_valid_scm_base_url("http://localhost:8080/2.0", allow_insecure_local_for_tests=True) is True
    assert is_valid_scm_base_url("http://169.254.169.254", allow_insecure_local_for_tests=True) is False
    assert (
        is_valid_scm_base_url(
            "http://localhost:8080/2.0",
            allow_insecure_local_for_tests=True,
            dns_resolver=lambda _h, _p=8080: ["93.184.216.34"],
        )
        is False
    )


# ---------------------------------------------------------------------------
# 2. SCM providers & code_cicd.py fixes
# ---------------------------------------------------------------------------


def test_scm_providers_deduped_and_reject_ssrf_base_urls() -> None:
    from collectors.scm import bitbucket, github, gitlab

    assert not hasattr(github, "_is_valid_github_base_url")
    assert not hasattr(gitlab, "_is_valid_gitlab_base_url")
    assert not hasattr(bitbucket, "_is_valid_bitbucket_base_url")

    calls = {"count": 0}

    def _boom_handler(_req: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, json=[])

    with httpx.Client(transport=httpx.MockTransport(_boom_handler)) as client:
        for bad_url in (
            "https://169.254.169.254",
            "https://10.0.0.5",
            "https://[::ffff:127.0.0.1]",
            "https://0177.0.0.1",
            "https://api.bitbucket.org\nX-Foo: bar",
        ):
            gh = github.fetch_github_org("acme", "tok", base_url=bad_url, client=client)
            gl = gitlab.fetch_gitlab_group("acme", "tok", base_url=bad_url, client=client)
            bb = bitbucket.fetch_bitbucket_workspace("acme", token="tok", base_url=bad_url, client=client)
            for res in (gh, gl, bb):
                assert res["repos"] == []
                assert res["errors"] and res["errors"][0]["scope"] == "config"

    assert calls["count"] == 0


def test_code_cicd_validates_gitlab_base_url_and_scrubs_extra_secrets() -> None:
    from collectors.code_cicd import scan_code_and_cicd

    # Even with allow_insecure_local_for_tests=True, SSRF/non-local GitLab URLs must be rejected.
    bad_cfg = connector_config.SCMConfig(
        gitlab_groups=("ai-team",),
        gitlab_token="gl-tok-test",
        gitlab_base_url="https://169.254.169.254",
    )
    called = {"gl": 0}

    def fake_gl(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        called["gl"] += 1
        return {"provider": "gitlab", "org": "ai-team", "repos": [], "errors": [], "truncated": False}

    res_bad = scan_code_and_cicd(
        bad_cfg,
        fetchers={"gitlab": fake_gl},
        allow_insecure_local_for_tests=True,
    )
    assert called["gl"] == 0
    assert any(e["scope"] == "config:gitlab_base_url" for e in res_bad["errors"])

    # Runtime/extra secrets passed via extra_secrets must be scrubbed from errors/notes.
    runtime_secret = "bb-runtime-secret-xyz-999"
    cfg_ok = connector_config.SCMConfig(github_orgs=("acme",), github_token="gh-tok-123")

    def boom_gh(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError(f"boom leaking {runtime_secret}")

    res_scrub = scan_code_and_cicd(
        cfg_ok,
        fetchers={"github": boom_gh},
        extra_secrets=[runtime_secret],
    )
    serialized = json.dumps(res_scrub)
    assert runtime_secret not in serialized
    assert "[REDACTED]" in serialized


def test_bitbucket_null_and_empty_mainbranch_triggers_metadata_fallback() -> None:
    from collectors.scm.bitbucket import fetch_bitbucket_workspace

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/2.0/repositories/ws":
            return httpx.Response(
                200,
                json={
                    "values": [
                        {"slug": "null-mb", "full_name": "ws/null-mb", "mainbranch": None},
                        {"slug": "empty-mb", "full_name": "ws/empty-mb", "mainbranch": {}},
                    ]
                },
            )
        if path == "/2.0/repositories/ws/null-mb":
            return httpx.Response(200, json={"mainbranch": {"name": "main"}})
        if path == "/2.0/repositories/ws/empty-mb":
            return httpx.Response(200, json={"mainbranch": {"name": "develop"}})
        if path == "/2.0/repositories/ws/null-mb/refs/branches/main":
            return httpx.Response(200, json={"name": "main", "target": {"hash": "sha-null-1"}})
        if path == "/2.0/repositories/ws/empty-mb/refs/branches/develop":
            return httpx.Response(200, json={"name": "develop", "target": {"hash": "sha-empty-1"}})
        if path == "/2.0/repositories/ws/null-mb/src/sha-null-1/":
            return httpx.Response(200, json={"values": [{"path": "requirements.txt", "type": "commit_file", "size": 12}]})
        if path == "/2.0/repositories/ws/empty-mb/src/sha-empty-1/":
            return httpx.Response(200, json={"values": [{"path": "pyproject.toml", "type": "commit_file", "size": 24}]})
        if path == "/2.0/repositories/ws/null-mb/src/sha-null-1/requirements.txt":
            return httpx.Response(200, text="openai>=1.0\n")
        if path == "/2.0/repositories/ws/empty-mb/src/sha-empty-1/pyproject.toml":
            return httpx.Response(200, text='[project]\ndependencies = ["anthropic"]\n')
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = fetch_bitbucket_workspace("ws", token="tok", client=client, sleep_fn=lambda _: None)

    by_name = {r["full_name"]: r for r in res["repos"]}
    assert by_name["ws/null-mb"]["default_branch"] == "main"
    assert [f["path"] for f in by_name["ws/null-mb"]["files"]] == ["requirements.txt"]
    assert by_name["ws/empty-mb"]["default_branch"] == "develop"
    assert [f["path"] for f in by_name["ws/empty-mb"]["files"]] == ["pyproject.toml"]


def test_bitbucket_429_retry_exhaustion_on_repositories_sets_truncated_true() -> None:
    from collectors.scm.bitbucket import fetch_bitbucket_workspace

    sleeps: list[float] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": "1"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = fetch_bitbucket_workspace("ws", token="tok", client=client, sleep_fn=sleeps.append)

    assert sleeps == [1.0, 1.0, 1.0]
    assert res["truncated"] is True
    assert any(e.get("status") == 429 for e in res["errors"])


# ---------------------------------------------------------------------------
# 3. iac_core.py & cicd_scanner.py fixes
# ---------------------------------------------------------------------------


def test_iac_core_merge_preserves_left_to_right_precedence() -> None:
    from collectors.iac_core import parse_iac_files

    tf_text = """
locals {
  base_tags = {
    owner = "local-base"
    team  = "platform"
  }
  override_tags = {
    owner = "local-override"
    env   = "prod"
  }
}

resource "aws_sagemaker_endpoint" "inline_then_local" {
  name = "ep-1"
  tags = merge({ owner = "inline-base", team = "ml-inline" }, local.override_tags)
}

resource "aws_sagemaker_endpoint" "local_then_inline_multiline" {
  name = "ep-2"
  tags = merge(
    local.base_tags,
    local.override_tags,
    {
      owner = "inline-final"
    }
  )
}

resource "aws_sagemaker_endpoint" "multiline_inline_then_local" {
  name = "ep-3"
  tags = merge({
    owner = "inline-first"
    team  = "inline-team"
  }, local.override_tags)
}
"""
    decls = parse_iac_files([{"path": "main.tf", "text": tf_text}])
    by_addr = {d["address"]: d for d in decls}

    d1 = by_addr["aws_sagemaker_endpoint.inline_then_local"]
    assert d1["tags"]["owner"] == "local-override"
    assert d1["tags"]["team"] == "ml-inline"
    assert d1["tags"]["env"] == "prod"
    assert d1["owner_hint"] == "local-override"

    d2 = by_addr["aws_sagemaker_endpoint.local_then_inline_multiline"]
    assert d2["tags"]["owner"] == "inline-final"
    assert d2["tags"]["team"] == "platform"
    assert d2["tags"]["env"] == "prod"
    assert d2["owner_hint"] == "inline-final"

    d3 = by_addr["aws_sagemaker_endpoint.multiline_inline_then_local"]
    assert d3["tags"]["owner"] == "local-override"
    assert d3["tags"]["team"] == "inline-team"
    assert d3["tags"]["env"] == "prod"


def test_iac_core_detects_cyclic_locals_without_8x_unrolling() -> None:
    from collectors.iac_core import parse_iac_files

    tf_text = """
locals {
  a        = "${local.b}-x"
  b        = "${local.a}-y"
  self_ref = "${local.self_ref}-loop"
  wrapper  = "svc-${local.a}"
}

resource "aws_sagemaker_endpoint" "cyc_direct" {
  name = local.a
}

resource "aws_sagemaker_endpoint" "cyc_self" {
  name = local.self_ref
}

resource "aws_sagemaker_endpoint" "cyc_wrapped" {
  name = local.wrapper
}
"""
    decls = parse_iac_files([{"path": "cycles.tf", "text": tf_text}])
    by_addr = {d["address"]: d for d in decls}

    for addr in (
        "aws_sagemaker_endpoint.cyc_direct",
        "aws_sagemaker_endpoint.cyc_self",
        "aws_sagemaker_endpoint.cyc_wrapped",
    ):
        pat = by_addr[addr]["name_pattern"]
        assert r"\-x\-y" not in pat
        assert r"\-loop\-loop" not in pat
        assert by_addr[addr]["resolved"] is False

    assert by_addr["aws_sagemaker_endpoint.cyc_wrapped"]["name_pattern"] == "^svc\\-[A-Za-z0-9_.-]+$"


def test_iac_core_redacts_secrets_in_resolved_name_tags_and_hints() -> None:
    from collectors.iac_core import parse_iac_files

    secret_key = "sk-proj-UNMARKED_KEY_VALUE_789012"
    bearer_val = "Bearer SECRET_BEARER_IN_LOCAL"
    tf_text = f"""
variable "prefix_label" {{
  default = "aoai-{secret_key}"
}}

locals {{
  owner_label = "{bearer_val}"
  team_label  = "team-{secret_key}"
}}

resource "azurerm_cognitive_account" "aoai" {{
  name = var.prefix_label
  kind = "OpenAI"
  tags = {{
    owner = local.owner_label
    team  = local.team_label
  }}
}}
"""
    decls = parse_iac_files([{"path": "redact.tf", "text": tf_text}])
    assert len(decls) == 1
    d = decls[0]
    serialized = json.dumps(d)
    assert secret_key not in serialized
    assert "SECRET_BEARER_IN_LOCAL" not in serialized
    assert "[REDACTED]" in d["name"]
    assert "[REDACTED]" in d["owner_hint"]
    assert "[REDACTED]" in d["team_hint"]
    assert "[REDACTED]" in d["tags"]["owner"]
    assert "[REDACTED]" in d["tags"]["team"]


def test_cicd_scanner_skips_hidden_templates_before_env_scan() -> None:
    from collectors.cicd_scanner import scan_pipelines

    files = [
        {
            "path": ".gitlab-ci.yml",
            "text": (
                "include:\n"
                "  - local: /ci/base.yml\n"
                "deploy_ai:\n"
                "  extends: .ai_deploy_tmpl\n"
                "  script:\n"
                "    - !reference [.ai_snippets, install_sdk]\n"
            ),
        },
        {
            "path": "ci/base.yml",
            "text": (
                ".ai_snippets:\n"
                "  install_sdk:\n"
                "    - pip install openai\n"
                ".ai_deploy_tmpl:\n"
                "  variables:\n"
                "    OPENAI_API_KEY: $OPENAI_SECRET\n"
                "  script:\n"
                "    - echo deploy\n"
            ),
        },
    ]
    res = scan_pipelines(files, ai_context=True)
    cicd2 = [f for f in res["findings"] if f["rule_id"] == "CICD2-AI-SECRET-IN-PIPELINE"]
    assert len(cicd2) == 2
    assert all(f["job"] == "deploy_ai" and f["path"] == ".gitlab-ci.yml" for f in cicd2)
    assert not any(f["job"] == ".ai_deploy_tmpl" or f["path"] == "ci/base.yml" for f in cicd2)


# ---------------------------------------------------------------------------
# 4. cnapp_siem.py, alerts.py, siem_push.py fixes
# ---------------------------------------------------------------------------


def test_cnapp_siem_sanitize_alert_record_pops_entities_and_strips_nested_keys() -> None:
    from integrations.cnapp_siem import _sanitize_alert_record

    raw = {
        "systemAlertId": "alert-1",
        "Entities": [
            {
                "Type": "azure-resource",
                "ResourceId": "/subscriptions/sub1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/ai1",
                "SecretHint": "RAW_ENTITY_SECRET_SHOULD_NOT_LEAK",
            }
        ],
        "extendedProperties": {"secret": "top-level-ext"},
        "description": "top-level-desc",
        "detail": {
            "safe_note": "ok",
            "extendedProperties": {"prompt": "nested-prompt-secret"},
            "description": "nested-desc",
            "completion": "nested-completion",
            "messages": [{"role": "user", "content": "nested-msg"}],
            "nested_list": [
                {"properties": {"secret": "list-prop"}, "keep": "yes"},
            ],
        },
    }
    cleaned = _sanitize_alert_record(raw)
    assert "Entities" not in cleaned
    assert "entities" in cleaned
    assert "extendedProperties" not in cleaned
    assert "description" not in cleaned
    assert "extendedProperties" not in cleaned["detail"]
    assert "description" not in cleaned["detail"]
    assert "completion" not in cleaned["detail"]
    assert "messages" not in cleaned["detail"]
    assert cleaned["detail"]["safe_note"] == "ok"
    assert cleaned["detail"]["nested_list"] == [{"keep": "yes"}]
    assert "RAW_ENTITY_SECRET_SHOULD_NOT_LEAK" not in json.dumps(cleaned)


def test_alerts_redacts_title_before_storing(monkeypatch: pytest.MonkeyPatch) -> None:
    from integrations import alerts

    alerts.reset_state()
    alerts.reset_gcp_state()
    monkeypatch.setenv("AWS_ALERT_QUARANTINE_MODE", "off")
    monkeypatch.setenv("GCP_ALERT_QUARANTINE_MODE", "off")

    aws_secret = "sk-proj-ALERT_WEBHOOK_SECRET_123456"
    gcp_secret = "Bearer GCP_ALERT_BEARER_SECRET_999"

    alerts.handle_alert(
        {
            "id": "aws-1",
            "source": "guardduty",
            "severity": "high",
            "title": f"Exfil detected key={aws_secret}",
            "resource": {"kind": "lambda", "name": "fn-1", "region": "us-east-1", "account_id": "123456789012"},
        },
        aws_data={},
    )
    alerts.handle_gcp_alert(
        {
            "id": "gcp-1",
            "source": "scc",
            "severity": "high",
            "title": f"Auth leak {gcp_secret}",
            "resource": {"kind": "cloud_run", "name": "svc-1", "project_id": "my-gcp-project-1"},
        },
        gcp_data={},
    )

    aws_recent = alerts.recent_alerts()
    gcp_recent = alerts.recent_gcp_alerts()
    assert aws_secret not in json.dumps(aws_recent)
    assert "[REDACTED]" in aws_recent[0]["title"]
    assert "GCP_ALERT_BEARER_SECRET_999" not in json.dumps(gcp_recent)
    assert "[REDACTED]" in gcp_recent[0]["title"]


def test_siem_push_reexport_path_traversal_extra_secrets_and_sentinel_chunking(
    tmp_path: Path,
) -> None:
    from integrations.siem_push import (
        SentinelDcrSink,
        SiemPushValidationError,
        SiemPushWatermarkStore,
        _collect_configured_secrets,
        dispatch_test_finding,
        push_events_to_sinks,
        push_summary_to_siem,
        sanitize_ocsf_event,
        validate_outbound_url,
    )

    # Re-exported validate_outbound_url raises SiemPushValidationError and blocks 0177.0.0.1 & non-loopback localhost
    with pytest.raises(SiemPushValidationError):
        validate_outbound_url("https://0177.0.0.1/hook")
    with pytest.raises(SiemPushValidationError):
        validate_outbound_url(
            "http://localhost:8080/hook",
            dns_resolver=lambda _h, _p=8080: ["93.184.216.34"],
            allow_insecure_local_for_tests=True,
        )

    # Reject "." and ".." in DCR ID, stream name, and tenant ID
    for bad_kw in (
        {"dcr_immutable_id": ".."},
        {"dcr_immutable_id": "."},
        {"stream_name": ".."},
        {"stream_name": "."},
        {"tenant_id": ".."},
        {"tenant_id": "."},
    ):
        kwargs: dict[str, Any] = {
            "dce_url": "https://dce.eastus2-1.ingest.monitor.azure.com",
            "dcr_immutable_id": "dcr-1",
            "stream_name": "Custom-TruvanAIFindings_CL",
            "tenant_id": "tenant-1",
            "client_id": "sp-push",
            "client_secret": "push-sec",
            "dns_resolver": lambda _h, _p=443: ["20.42.73.25"],
        }
        kwargs.update(bad_kw)
        with pytest.raises(SiemPushValidationError):
            SentinelDcrSink(**kwargs)

    # extra_secrets accepted across _collect_configured_secrets, sanitize_ocsf_event,
    # push_events_to_sinks, push_summary_to_siem, and dispatch_test_finding
    non_env_secret = "whsec_NON_ENV_SECRET_999"
    assert non_env_secret in _collect_configured_secrets(extra_secrets=[non_env_secret])
    ev_clean = sanitize_ocsf_event({"message": f"leaked {non_env_secret}"}, extra_secrets=[non_env_secret])
    assert non_env_secret not in json.dumps(ev_clean)
    assert "[REDACTED]" in ev_clean["message"]

    res_push = push_events_to_sinks(
        [{"message": f"raw {non_env_secret}", "finding_info": {"uid": "u1"}}],
        enabled_sinks={},
        extra_secrets=[non_env_secret],
    )
    assert res_push["events_count"] == 0 or res_push["results"] == []

    res_sum = push_summary_to_siem(
        {"findings": []},
        enabled_sinks={},
        watermark_store=SiemPushWatermarkStore(db_path=tmp_path / "wm1.sqlite3"),
        extra_secrets=[non_env_secret],
    )
    assert res_sum["events_count"] == 0

    res_test = dispatch_test_finding(enabled_sinks={}, extra_secrets=[non_env_secret])
    assert res_test["events_count"] == 1

    # SentinelDcrSink chunks payloads to < 1 MB per HTTP POST
    posted_bodies: list[bytes] = []

    def sentinel_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/oauth2/v2.0/token"):
            return httpx.Response(200, json={"access_token": "tok-chunk-test", "expires_in": 3600})
        posted_bodies.append(request.content)
        return httpx.Response(204)

    transport = httpx.MockTransport(sentinel_handler)
    sink = SentinelDcrSink(
        dce_url="https://dce.eastus2-1.ingest.monitor.azure.com",
        dcr_immutable_id="dcr-chunk-1",
        stream_name="Custom-TruvanAIFindings_CL",
        tenant_id="tenant-chunk",
        client_id="sp-push-chunk",
        client_secret="sec-chunk",
        connector_client_id="sp-ro",
        dns_resolver=lambda _h, _p=443: ["20.42.73.25"],
        transport=transport,
        sleep_fn=lambda _: None,
    )

    # 8 events x ~200 KB each = ~1.6 MB total -> must split into >= 2 POSTs, each < 1 MB
    large_pad = "A" * 200_000
    large_events = [
        {"finding_info": {"uid": f"uid-{i}"}, "message": large_pad}
        for i in range(8)
    ]
    wm_store = SiemPushWatermarkStore(db_path=tmp_path / "wm_chunk.sqlite3")
    chunk_res = sink.push(large_events, watermark_store=wm_store)

    assert chunk_res["pushed"] == 8
    assert chunk_res["failed"] == 0
    assert len(posted_bodies) >= 2
    for body in posted_bodies:
        assert len(body) < 1_048_576
    total_delivered = sum(len(json.loads(b.decode("utf-8"))) for b in posted_bodies)
    assert total_delivered == 8
