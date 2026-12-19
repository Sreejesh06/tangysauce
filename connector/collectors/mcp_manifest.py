"""
Privacy-safe MCP manifest parser (`connector/collectors/mcp_manifest.py`).

Extracts only non-sensitive server inventory metadata from repository MCP
configuration files (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`).
Environment variable values, HTTP headers, command arguments, and raw URLs
(userinfo, ports, paths, queries, fragments) are never returned.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

_ALLOWED_URL_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_MAX_SERVER_NAME_LEN = 128
_MAX_HOST_LEN = 253

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_WHITESPACE_RE = re.compile(r"\s+")
_VALID_HOST_RE = re.compile(r"^[a-z0-9._:\-\[\]]+$")

_TRANSPORT_ALIASES: dict[str, str] = {
    "stdio": "stdio",
    "sse": "sse",
    "http": "http",
    "https": "http",
    "streamable-http": "http",
    "streamable_http": "http",
    "streamablehttp": "http",
    "ws": "websocket",
    "wss": "websocket",
    "websocket": "websocket",
}


def _normalize_rel_path(rel_path: str) -> str | None:
    if not isinstance(rel_path, str):
        return None
    if "\x00" in rel_path:
        return None
    raw = rel_path.strip().replace("\\", "/")
    if not raw or raw.startswith("/"):
        return None
    parts = [p for p in raw.split("/") if p and p != "."]
    if not parts:
        return None
    if any(p == ".." for p in parts):
        return None
    if any(p.lower().startswith(".env") for p in parts):
        return None
    return "/".join(parts)


def is_mcp_manifest_path(rel_path: str) -> bool:
    """Return True for MCP manifest config paths without matching secret `.env*` files."""
    normalized = _normalize_rel_path(rel_path)
    if normalized is None:
        return False
    parts_lower = [p.lower() for p in normalized.split("/")]
    fname = parts_lower[-1]
    if fname in {".mcp.json", "claude_desktop_config.json", "fastmcp.json"}:
        return True
    if len(parts_lower) >= 2 and tuple(parts_lower[-2:]) in {
        (".cursor", "mcp.json"),
        (".vscode", "mcp.json"),
        (".claude", "settings.json"),
    }:
        return True
    return False


def _sanitize_server_name(raw_name: Any) -> str:
    if not isinstance(raw_name, str):
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", raw_name).strip()
    cleaned = _WHITESPACE_RE.sub("-", cleaned)
    if not cleaned:
        return ""
    return cleaned[:_MAX_SERVER_NAME_LEN]


def _extract_target_host(raw_url: Any) -> tuple[str | None, str]:
    """Return `(hostname_or_none, scheme_and_path_hint)` without exposing raw URLs."""
    if not isinstance(raw_url, str):
        return None, ""
    candidate = raw_url.strip()
    if not candidate or len(candidate) > 4096:
        return None, ""
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None, ""
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_URL_SCHEMES:
        return None, ""

    host_raw = parsed.hostname
    host: str | None = None
    if host_raw:
        normalized_host = host_raw.strip().rstrip(".").lower()
        if (
            normalized_host
            and len(normalized_host) <= _MAX_HOST_LEN
            and _VALID_HOST_RE.match(normalized_host)
            and "$" not in normalized_host
            and "{" not in normalized_host
            and "}" not in normalized_host
        ):
            host = normalized_host

    path_lower = (parsed.path or "").lower()
    if scheme in {"ws", "wss"}:
        return host, "websocket"
    if path_lower.endswith("/sse") or "/sse/" in path_lower:
        return host, "sse"
    return host, "http"


def _infer_transport(cfg: Mapping[str, Any], url_transport_hint: str) -> str:
    for key in ("transport", "type"):
        raw = cfg.get(key)
        if isinstance(raw, str):
            mapped = _TRANSPORT_ALIASES.get(raw.strip().lower())
            if mapped:
                return mapped
    if url_transport_hint:
        return url_transport_hint
    command = cfg.get("command")
    if isinstance(command, str) and command.strip():
        return "stdio"
    return "unknown"


def _has_env_bindings(cfg: Mapping[str, Any]) -> bool:
    env_val = cfg.get("env")
    if isinstance(env_val, (dict, list)) and len(env_val) > 0:
        return True
    env_file = cfg.get("envFile")
    if isinstance(env_file, str) and env_file.strip():
        return True
    return False


def _env_key_names(cfg: Mapping[str, Any]) -> list[str]:
    """Return sorted environment variable key names only (never values)."""
    env_val = cfg.get("env")
    if isinstance(env_val, dict):
        return sorted(str(k).strip() for k in env_val.keys() if str(k).strip())
    if isinstance(env_val, list):
        return sorted(str(k).strip() for k in env_val if isinstance(k, str) and k.strip())
    return []


def compute_manifest_sha256(
    *,
    name: str,
    transport: str,
    target_host: str | None,
    env_keys: list[str],
) -> str:
    """Compute a deterministic privacy-safe SHA-256 hash of non-secret MCP server properties."""
    canonical = json.dumps(
        {
            "name": name,
            "transport": transport,
            "target_host": (target_host or "").lower(),
            "env_keys": sorted(env_keys),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def extract_mcp_servers_from_files(files: Mapping[str, str]) -> list[dict[str, Any]]:
    """Parse MCP manifest JSON files and return sorted privacy-safe server records."""
    if not isinstance(files, Mapping):
        return []

    seen: set[tuple[str, str, str, str]] = set()
    results: list[dict[str, Any]] = []

    for rel_path, content in files.items():
        if not isinstance(rel_path, str) or not isinstance(content, str):
            continue
        if not is_mcp_manifest_path(rel_path):
            continue
        normalized_path = _normalize_rel_path(rel_path)
        if normalized_path is None:
            continue

        try:
            doc = json.loads(content)
        except (ValueError, TypeError):
            continue
        if not isinstance(doc, dict):
            continue

        for section_key in ("mcpServers", "servers"):
            section = doc.get(section_key)
            if not isinstance(section, dict):
                continue
            for raw_name, cfg in section.items():
                if not isinstance(cfg, dict):
                    continue
                name = _sanitize_server_name(raw_name)
                if not name:
                    continue

                raw_url = cfg.get("url")
                if not isinstance(raw_url, str) or not raw_url.strip():
                    raw_url = cfg.get("serverUrl")

                target_host, url_transport_hint = _extract_target_host(raw_url)
                transport = _infer_transport(cfg, url_transport_hint)
                has_env = _has_env_bindings(cfg)
                env_keys = _env_key_names(cfg)
                manifest_sha256 = compute_manifest_sha256(
                    name=name,
                    transport=transport,
                    target_host=target_host,
                    env_keys=env_keys,
                )

                dedupe_key = (normalized_path, name, transport, target_host or "")
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)

                record: dict[str, Any] = {
                    "name": name,
                    "transport": transport,
                    "path": normalized_path,
                    "has_env_bindings": has_env,
                    "manifest_sha256": manifest_sha256,
                }
                if env_keys:
                    record["env_keys"] = env_keys
                if target_host:
                    record["target_host"] = target_host
                results.append(record)

    results.sort(
        key=lambda r: (
            r["path"],
            r["name"],
            r["transport"],
            r.get("target_host", ""),
        )
    )
    return results
