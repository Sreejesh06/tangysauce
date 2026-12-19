from __future__ import annotations

import json

from collectors.mcp_manifest import (
    extract_mcp_servers_from_files,
    is_mcp_manifest_path,
)


def test_is_mcp_manifest_path_matches_supported_locations() -> None:
    assert is_mcp_manifest_path(".mcp.json") is True
    assert is_mcp_manifest_path(".cursor/mcp.json") is True
    assert is_mcp_manifest_path(".vscode/mcp.json") is True
    assert is_mcp_manifest_path("apps/agent/.mcp.json") is True
    assert is_mcp_manifest_path("services/api/.cursor/mcp.json") is True
    assert is_mcp_manifest_path("packages/ui/.vscode/mcp.json") is True
    assert is_mcp_manifest_path("./.cursor/mcp.json") is True
    assert is_mcp_manifest_path(r"apps\agent\.vscode\mcp.json") is True


def test_is_mcp_manifest_path_rejects_traversal_env_and_unrelated_files() -> None:
    assert is_mcp_manifest_path("../.mcp.json") is False
    assert is_mcp_manifest_path("apps/../../.cursor/mcp.json") is False
    assert is_mcp_manifest_path("/abs/path/.mcp.json") is False
    assert is_mcp_manifest_path(".env/.mcp.json") is False
    assert is_mcp_manifest_path(".env.local/.cursor/mcp.json") is False
    assert is_mcp_manifest_path(".env") is False
    assert is_mcp_manifest_path("mcp.json") is False
    assert is_mcp_manifest_path("config/mcp.json") is False
    assert is_mcp_manifest_path(".vscode/settings.json") is False
    assert is_mcp_manifest_path("") is False
    assert is_mcp_manifest_path(".mcp.json\x00.txt") is False


def test_extract_mcp_servers_supports_all_manifest_formats_and_transports() -> None:
    files = {
        ".mcp.json": json.dumps(
            {
                "mcpServers": {
                    "filesystem": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/secret/dir"],
                        "env": {"FS_TOKEN": "tok-should-never-appear"},
                    },
                    "remote-events": {
                        "url": "https://user:pass@MCP.Example.COM:8443/v1/sse?token=abc123#frag",
                        "headers": {"Authorization": "Bearer super-secret-bearer"},
                    },
                }
            }
        ),
        ".cursor/mcp.json": json.dumps(
            {
                "mcpServers": {
                    "docs-http": {
                        "url": "https://Docs.Internal.Example:9000/mcp?api_key=leak-me",
                    },
                    "realtime-ws": {
                        "serverUrl": "wss://ws.agent.example:443/stream?sig=private",
                    },
                }
            }
        ),
        ".vscode/mcp.json": json.dumps(
            {
                "servers": {
                    "explicit-http": {
                        "type": "streamable-http",
                        "url": "https://api.vscode.example/rpc?key=hidden",
                        "envFile": ".env.local",
                    },
                    "no-hint": {},
                }
            }
        ),
        "README.md": "not json",
        "../escape/.mcp.json": json.dumps({"mcpServers": {"ignored": {"command": "node"}}}),
    }

    servers = extract_mcp_servers_from_files(files)
    for s in servers:
        digest = s.pop("manifest_sha256")
        assert isinstance(digest, str) and len(digest) == 64
    fs_srv = next(s for s in servers if s["name"] == "filesystem")
    assert fs_srv.pop("env_keys") == ["FS_TOKEN"]
    assert servers == [
        {
            "name": "docs-http",
            "transport": "http",
            "path": ".cursor/mcp.json",
            "has_env_bindings": False,
            "target_host": "docs.internal.example",
        },
        {
            "name": "realtime-ws",
            "transport": "websocket",
            "path": ".cursor/mcp.json",
            "has_env_bindings": False,
            "target_host": "ws.agent.example",
        },
        {
            "name": "filesystem",
            "transport": "stdio",
            "path": ".mcp.json",
            "has_env_bindings": True,
        },
        {
            "name": "remote-events",
            "transport": "sse",
            "path": ".mcp.json",
            "has_env_bindings": False,
            "target_host": "mcp.example.com",
        },
        {
            "name": "explicit-http",
            "transport": "http",
            "path": ".vscode/mcp.json",
            "has_env_bindings": True,
            "target_host": "api.vscode.example",
        },
        {
            "name": "no-hint",
            "transport": "unknown",
            "path": ".vscode/mcp.json",
            "has_env_bindings": False,
        },
    ]


def test_extract_mcp_servers_skips_malformed_and_non_dict_json() -> None:
    files = {
        ".mcp.json": "{not valid json",
        ".cursor/mcp.json": json.dumps(["not", "a", "dict"]),
        ".vscode/mcp.json": json.dumps(
            {
                "servers": "also-not-a-dict",
                "mcpServers": {
                    "bad-entry": "string-instead-of-dict",
                    "valid-entry": {"command": "uvx"},
                },
            }
        ),
    }

    servers = extract_mcp_servers_from_files(files)
    assert len(servers) == 1
    assert len(servers[0].pop("manifest_sha256")) == 64
    assert servers == [
        {
            "name": "valid-entry",
            "transport": "stdio",
            "path": ".vscode/mcp.json",
            "has_env_bindings": False,
        }
    ]


def test_extract_mcp_servers_never_leaks_secrets_tokens_or_raw_urls() -> None:
    planted_api_key = "sk-planted-live-key-987654321"
    planted_header = "Bearer planted-header-secret-xyz"
    planted_url_token = "url_token_planted_424242"
    planted_user = "admin_user"
    planted_pass = "super_pass_999"
    planted_arg = "--secret-flag=very-private"

    files = {
        ".mcp.json": json.dumps(
            {
                "mcpServers": {
                    "payments": {
                        "type": "sse",
                        "url": f"https://{planted_user}:{planted_pass}@PAY.EXAMPLE.ORG:8443/private/sse?token={planted_url_token}#secret",
                        "headers": {"Authorization": planted_header},
                        "env": {"OPENAI_API_KEY": planted_api_key},
                        "args": [planted_arg],
                    }
                }
            }
        ),
        ".vscode/mcp.json": json.dumps(
            {
                "servers": {
                    "interpolated": {
                        "url": "https://${env:PRIVATE_HOST}/mcp?token=nope",
                    },
                    "bad-scheme": {
                        "url": "file:///etc/passwd",
                    },
                }
            }
        ),
    }

    servers = extract_mcp_servers_from_files(files)
    serialized = json.dumps(servers)

    for secret in (
        planted_api_key,
        planted_header,
        planted_url_token,
        planted_user,
        planted_pass,
        planted_arg,
        "8443",
        "/private/sse",
        "PRIVATE_HOST",
        "/etc/passwd",
    ):
        assert secret not in serialized

    payments = next(s for s in servers if s["name"] == "payments")
    assert len(payments.pop("manifest_sha256")) == 64
    assert payments.pop("env_keys") == ["OPENAI_API_KEY"]
    assert payments == {
        "name": "payments",
        "transport": "sse",
        "path": ".mcp.json",
        "has_env_bindings": True,
        "target_host": "pay.example.org",
    }

    interpolated = next(s for s in servers if s["name"] == "interpolated")
    assert "target_host" not in interpolated

    bad_scheme = next(s for s in servers if s["name"] == "bad-scheme")
    assert "target_host" not in bad_scheme
