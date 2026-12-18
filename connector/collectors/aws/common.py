"""Shared helpers for AWS collectors (kept separate so new collectors avoid circular imports)."""

from __future__ import annotations

import hashlib
import re
from datetime import date, datetime
from typing import Any, Callable

from collectors.aws.auth import AccessDeniedError, classify_error, record_collector_error


def iso(val: Any) -> str:
    if isinstance(val, (datetime, date)):
        return val.isoformat()
    return str(val) if val else ""


def tags_to_dict(tag_list: Any) -> dict[str, str]:
    if isinstance(tag_list, dict):
        return {str(k): str(v) for k, v in tag_list.items()}
    return {
        str(t.get("Key")): str(t.get("Value", ""))
        for t in (tag_list or [])
        if isinstance(t, dict) and t.get("Key") is not None
    }


def sha256_ref(text: str) -> str:
    """Digest used as `prompts_ref`; the prompt/instruction text itself is never stored."""
    return "sha256:" + hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def _isolated(
    name: str,
    fn: Callable[[], Any],
    errors: list[dict[str, str]],
    permission_errors: list[dict[str, str]],
    *,
    region: str,
    default: Any,
) -> Any:
    """Run one operation; an AccessDenied (or any error) is recorded, never raised."""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        c = classify_error(exc, service=name.split(":")[0], region=region)
        if isinstance(c, AccessDeniedError):
            permission_errors.append(
                {"service": name.split(":")[0], "region": region, "operation": name, "error_code": c.error_code, "message": c.message[:160]}
            )
        record_collector_error(errors, f"aws.{name}", region, c)
        return default

# Package / image-name fragments that indicate an AI/ML SDK or serving stack. Matched against NAMES only.
AI_PACKAGE_HINTS: tuple[str, ...] = (
    "openai", "anthropic", "langchain", "langgraph", "llama-index", "llama_index", "llamaindex", "transformers",
    "torch", "tensorflow", "vllm", "ollama", "huggingface", "sentence-transformers", "litellm", "crewai", "autogen",
    "tiktoken", "onnxruntime", "tritonserver", "text-generation-inference", "google-generativeai", "google-genai",
    "mistralai", "cohere", "bedrock", "sagemaker", "strands-agents", "pydantic-ai", "semantic-kernel", "mcp",
)
_GPU_FAMILY_RE = re.compile(r"^(p\d|g\d|inf\d|trn\d|dl\d)", re.I)


def ai_package_hits(names: Any) -> list[str]:
    """AI SDK / serving package names found in an iterable of package or image names (names only)."""
    hits: set[str] = set()
    for raw in names or []:
        n = str(raw or "").strip().lower()
        if not n:
            continue
        for h in AI_PACKAGE_HINTS:
            # `mcp` is short: require it as a whole token to avoid false positives.
            if (h == "mcp" and re.search(r"(^|[^a-z])mcp([^a-z]|$)", n)) or (h != "mcp" and h in n):
                hits.add(n)
                break
    return sorted(hits)


def is_gpu_instance_type(instance_type: Any) -> bool:
    """GPU / AWS Neuron (Inferentia / Trainium) instance families: p*, g*, inf*, trn*, dl*."""
    t = str(instance_type or "").strip().lower()
    return bool(t) and bool(_GPU_FAMILY_RE.match(t.split(".")[0] if "." in t else t))


def has_op(client: Any, op: str) -> bool:
    """True when the installed botocore model offers `op` (guards ops missing from older SDKs)."""
    mapping = getattr(getattr(client, "meta", None), "method_to_api_mapping", None)
    if isinstance(mapping, dict):
        return op in mapping
    return callable(getattr(client, op, None))


def api_name(client: Any, op: str) -> str:
    """`list_ai_agents` -> `ListAIAgents` (exact API name when botocore knows it)."""
    mapping = getattr(getattr(client, "meta", None), "method_to_api_mapping", None)
    if isinstance(mapping, dict) and op in mapping:
        return str(mapping[op])
    return "".join(p.capitalize() for p in op.split("_"))


def list_op(
    client: Any,
    service: str,
    op: str,
    key: str,
    region: str,
    errors: list[dict[str, str]],
    permission_errors: list[dict[str, str]],
    *,
    token: str = "nextToken",
    max_pages: int = 10,
    **kwargs: Any,
) -> list[Any]:
    """Isolated, SDK-guarded, token-paged list call. Never raises; returns [] on any failure."""
    from collectors.aws.auth import paginate_manual  # local: keeps import graph flat

    name = f"{service}:{api_name(client, op)}"
    if not has_op(client, op):
        record_collector_error(errors, f"aws.{name}", region, "operation not available in installed botocore")
        return []
    return _isolated(
        name,
        lambda: paginate_manual(client, op, key, token_param=token, token_response_key=token, service=service, region=region, max_pages=max_pages, **kwargs),
        errors, permission_errors, region=region, default=[],
    )


def get_op(
    client: Any, service: str, op: str, region: str, errors: list[dict[str, str]], permission_errors: list[dict[str, str]], **kwargs: Any,
) -> dict[str, Any]:
    """Isolated, SDK-guarded single describe/get call. Never raises; returns {} on any failure."""
    from collectors.aws.auth import call_with_retry  # local: keeps import graph flat

    name = f"{service}:{api_name(client, op)}"
    if not has_op(client, op):
        record_collector_error(errors, f"aws.{name}", region, "operation not available in installed botocore")
        return {}
    res = _isolated(name, lambda: call_with_retry(getattr(client, op), service=service, region=region, **kwargs), errors, permission_errors, region=region, default={})
    return res if isinstance(res, dict) else {}


__all__ = ["AI_PACKAGE_HINTS", "_isolated", "ai_package_hits", "api_name", "get_op", "has_op", "is_gpu_instance_type", "iso", "list_op", "sha256_ref", "tags_to_dict"]
