"""
Central Evidence Redactor & Reference Hasher (`connector/redactor.py`).

Sanitizes telemetry payloads, trace arguments, console logs, and raw ARM
metadata before normalization or export so secrets, API keys, bearer tokens,
PII identifiers, and raw prompt text never leak into Common Asset Records,
AI Passports, or AI-BOM outputs.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

REDACTED_TOKEN = "[REDACTED]"

_BEARER_RE = re.compile(r"(?i)\bBearer\s+(?!\[REDACTED\])[A-Za-z0-9._\-+/=]{8,}")
_API_KEY_RE = re.compile(
    r"\b(?:"
    r"sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_\-]{12,}|"
    r"gsk_[A-Za-z0-9_\-]{12,}|"
    r"AIza[0-9A-Za-z_\-]{16,}|"
    r"ghp_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}"
    r")\b"
)
_SSN_RE = re.compile(r"(?<![A-Za-z0-9\-])\d{3}-\d{2}-\d{4}(?![A-Za-z0-9\-])")
_CARD_GROUPED_RE = re.compile(r"(?<![A-Za-z0-9\-])\d{4}(?:[- ]\d{4}){2,3}(?![A-Za-z0-9\-])")
_CARD_COMPACT_RE = re.compile(r"(?<![A-Za-z0-9\-])\d{13,16}(?![A-Za-z0-9\-])")
_ASSIGNMENT_RE = re.compile(
    r"(?i)\b((?:client_)?secret|password|passwd|api_?key|access_?token|auth_?token|private_?key|connection_?string)"
    r"(\s*[:=]\s*)(['\"]?)(?!\[REDACTED\]|sha256:)([^\s'\",;}{]+)\3"
)

_PROMPT_KEY_RE = re.compile(r"^(?:raw_prompt|prompt|system_prompt|user_prompt|assistant_prompt)$", re.IGNORECASE)
_SECRET_KEY_RE = re.compile(
    r"^(?:secret|password|passwd|client_secret|api_key|access_token|auth_token|private_key|connection_string)$",
    re.IGNORECASE,
)


def hash_ref(value: str) -> str:
    """Return a deterministic 16-hex SHA-256 reference tag (`sha256:<16-hex>`)."""
    digest = hashlib.sha256(str(value or "").encode("utf-8")).hexdigest()[:16]
    return f"sha256:{digest}"


def redact_sensitive_text(text: str) -> tuple[str, int]:
    """Redact bearer tokens, API keys, SSN/card numbers, and secret assignments."""
    if not text:
        return text, 0

    count = 0
    redacted = text

    redacted, n = _BEARER_RE.subn(f"Bearer {REDACTED_TOKEN}", redacted)
    count += n

    redacted, n = _API_KEY_RE.subn(REDACTED_TOKEN, redacted)
    count += n

    redacted, n = _ASSIGNMENT_RE.subn(rf"\1\2{REDACTED_TOKEN}", redacted)
    count += n

    redacted, n = _SSN_RE.subn(REDACTED_TOKEN, redacted)
    count += n

    redacted, n = _CARD_GROUPED_RE.subn(REDACTED_TOKEN, redacted)
    count += n

    redacted, n = _CARD_COMPACT_RE.subn(REDACTED_TOKEN, redacted)
    count += n

    return redacted, count


def sanitize_evidence_payload(payload: Any) -> tuple[Any, int]:
    """Recursively redact sensitive strings and hash/remove sensitive dict keys."""
    if isinstance(payload, str):
        return redact_sensitive_text(payload)

    if isinstance(payload, list):
        items: list[Any] = []
        total = 0
        for item in payload:
            clean_item, c = sanitize_evidence_payload(item)
            items.append(clean_item)
            total += c
        return items, total

    if isinstance(payload, tuple):
        items_t: list[Any] = []
        total = 0
        for item in payload:
            clean_item, c = sanitize_evidence_payload(item)
            items_t.append(clean_item)
            total += c
        return tuple(items_t), total

    if isinstance(payload, dict):
        clean_dict: dict[str, Any] = {}
        total = 0
        for key, value in payload.items():
            key_str = str(key)
            if _PROMPT_KEY_RE.match(key_str):
                ref_key = f"{key_str}_ref"
                raw_text = "" if value is None else str(value)
                clean_dict[ref_key] = hash_ref(raw_text)
                total += 1
                continue

            if _SECRET_KEY_RE.match(key_str):
                if isinstance(value, (dict, list, tuple)):
                    clean_val, c = sanitize_evidence_payload(value)
                    clean_dict[key_str] = clean_val
                    total += c
                elif value in (None, ""):
                    clean_dict[key_str] = REDACTED_TOKEN
                    total += 1
                else:
                    clean_dict[key_str] = REDACTED_TOKEN
                    total += 1
                continue

            clean_val, c = sanitize_evidence_payload(value)
            clean_dict[key_str] = clean_val
            total += c
        return clean_dict, total

    return payload, 0
