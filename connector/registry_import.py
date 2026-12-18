"""Pure parsing, normalization, and export logic for customer AI register imports.

Handles CSV (UTF-8 with/without BOM, comma or semicolon delimited) and JSON
(list of objects, ``{"entries": [...]}``, or CycloneDX AI-BOM ``{"components": [...]}``),
strictly allowlisting known entry fields so unknown columns (such as prompts or secrets)
are reported by name only and never stored.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Literal

MAX_IMPORT_BYTES = 5 * 1024 * 1024
MAX_IMPORT_ROWS = 20_000
DEFAULT_FIELD_MAX_LEN = 512
BUSINESS_PURPOSE_MAX_LEN = 2000

if csv.field_size_limit() < MAX_IMPORT_BYTES:
    csv.field_size_limit(MAX_IMPORT_BYTES)

ENTRY_FIELDS: tuple[str, ...] = (
    "external_id",
    "name",
    "cloud",
    "account_ref",
    "resource_id",
    "resource_type",
    "region",
    "environment",
    "owner",
    "team",
    "declared_status",
    "model",
    "business_purpose",
    "criticality",
    "data_classification",
    "cost_center",
    "external_ticket_ref",
    "platform",
)

EXPORT_COLUMNS: tuple[str, ...] = (
    "source",
    "name",
    "cloud",
    "account_ref",
    "resource_id",
    "resource_type",
    "region",
    "owner",
    "team",
    "governance_state",
    "reconciliation_status",
    "declared_status",
    "model",
    "business_purpose",
    "criticality",
    "data_classification",
    "cost_center",
    "external_ticket_ref",
    "platform",
    "first_seen_at",
    "last_seen_at",
    "drift",
)

_HEADER_ALIASES_BY_FIELD: dict[str, tuple[str, ...]] = {
    "name": (
        "name",
        "asset name",
        "system name",
        "ai system",
        "application",
        "app name",
        "agent name",
        "display name",
    ),
    "external_id": (
        "id",
        "external id",
        "external_id",
        "asset id",
        "record id",
        "sys_id",
        "inventory id",
    ),
    "cloud": ("cloud", "provider", "cloud provider"),
    "account_ref": (
        "account_ref",
        "subscription",
        "subscription id",
        "subscription name",
        "azure subscription",
        "azure subscription id",
        "account",
        "account id",
        "aws account",
        "aws account id",
        "aws account number",
        "project",
        "project id",
        "project number",
        "gcp project",
        "gcp project id",
        "gcp project number",
    ),
    "resource_id": (
        "resource id",
        "resource_id",
        "arm id",
        "arn",
        "resource name",
        "resource uri",
        "azure resource id",
    ),
    "resource_type": ("resource type", "resource_type", "type", "asset type", "service"),
    "region": ("region", "location"),
    "environment": ("environment", "env", "stage"),
    "owner": ("owner", "owner email", "business owner", "technical owner", "accountable", "contact"),
    "team": ("team", "department", "business unit", "bu", "group"),
    "declared_status": (
        "declared_status",
        "status",
        "approval status",
        "lifecycle",
        "lifecycle status",
        "state",
        "decision",
    ),
    "model": ("model", "model name", "llm", "foundation model"),
    "business_purpose": ("business purpose", "business_purpose", "purpose", "use case", "description"),
    "criticality": ("criticality", "risk tier", "tier", "risk level"),
    "data_classification": ("data classification", "data_classification", "classification", "data sensitivity"),
    "cost_center": ("cost center", "cost centre", "cost_center"),
    "external_ticket_ref": (
        "external_ticket_ref",
        "ticket",
        "ticket id",
        "change ref",
        "jira",
        "servicenow ticket",
    ),
    "platform": ("platform", "tool", "vendor", "product"),
}

_HEADER_SEP_RE = re.compile(r"[\s_\-]+")
_WHITESPACE_CTRL_RE = re.compile(r"[\r\n\t]+")
_STRIP_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _normalize_header_key(raw: str) -> str:
    cleaned = _STRIP_CTRL_RE.sub("", _WHITESPACE_CTRL_RE.sub(" ", raw)).strip().lower()
    return _HEADER_SEP_RE.sub("", cleaned)


_HEADER_MAP: dict[str, str] = {
    _normalize_header_key(alias): field
    for field, aliases in _HEADER_ALIASES_BY_FIELD.items()
    for alias in aliases
}

_CLOUD_MAP: dict[str, str] = {
    "azure": "azure",
    "microsoft azure": "azure",
    "aws": "aws",
    "amazon web services": "aws",
    "gcp": "gcp",
    "google cloud": "gcp",
    "google cloud platform": "gcp",
}

_STATUS_MAP: dict[str, str] = {
    "approved": "approved",
    "approve": "approved",
    "production": "approved",
    "live": "approved",
    "in use": "approved",
    "rejected": "rejected",
    "denied": "rejected",
    "not approved": "rejected",
    "blocked": "rejected",
    "retired": "retired",
    "decommissioned": "retired",
    "deprecated": "retired",
    "sunset": "retired",
    "planned": "planned",
    "proposed": "planned",
    "in development": "planned",
    "pilot": "planned",
    "poc": "planned",
    "active": "active",
    "under review": "under_review",
    "pending": "under_review",
    "in review": "under_review",
    "submitted": "under_review",
}

_CDX_PROPERTY_MAP: dict[str, str] = {
    "aispm:owner": "owner",
    "aispm:status": "declared_status",
    "aispm:declared_status": "declared_status",
    "aispm:cloud": "cloud",
    "aispm:tenant_ref": "account_ref",
    "aispm:account_ref": "account_ref",
    "aispm:subscription_id": "account_ref",
    "aispm:account_id": "account_ref",
    "aispm:project_id": "account_ref",
    "aispm:resource_id": "resource_id",
    "aispm:resource_type": "resource_type",
    "aispm:asset_type": "resource_type",
    "aispm:region": "region",
    "aispm:location": "region",
    "aispm:environment": "environment",
    "aispm:team": "team",
    "aispm:model": "model",
    "aispm:business_purpose": "business_purpose",
    "aispm:criticality": "criticality",
    "aispm:risk_tier": "criticality",
    "aispm:data_classification": "data_classification",
    "aispm:cost_center": "cost_center",
    "aispm:external_ticket_ref": "external_ticket_ref",
    "aispm:platform": "platform",
}

_CDX_KNOWN_STRUCTURAL_KEYS: frozenset[str] = frozenset(
    {
        "type",
        "bom-ref",
        "name",
        "group",
        "version",
        "description",
        "properties",
        "modelCard",
        "purl",
        "cpe",
        "supplier",
        "author",
        "licenses",
        "hashes",
        "externalReferences",
        "scope",
        "mime-type",
        "components",
    }
)

_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")


class ImportTooLarge(ValueError):
    """Raised when an import payload exceeds the byte or row limit."""


class ImportFormatError(ValueError):
    """Raised when an import payload cannot be parsed or uses an unsupported format."""


class ImportParseResult(dict):
    """JSON-serializable parse result supporting both dict-key and attribute access."""

    def __init__(
        self,
        *,
        rows: list[dict[str, Any]],
        column_mapping: dict[str, str],
        unknown_columns: list[str],
        row_count: int,
        accepted_count: int,
        rejected_count: int,
    ) -> None:
        super().__init__(
            rows=rows,
            column_mapping=column_mapping,
            unknown_columns=unknown_columns,
            row_count=row_count,
            accepted_count=accepted_count,
            rejected_count=rejected_count,
        )

    @property
    def rows(self) -> list[dict[str, Any]]:
        return self["rows"]

    @property
    def column_mapping(self) -> dict[str, str]:
        return self["column_mapping"]

    @property
    def unknown_columns(self) -> list[str]:
        return self["unknown_columns"]

    @property
    def row_count(self) -> int:
        return self["row_count"]

    @property
    def accepted_count(self) -> int:
        return self["accepted_count"]

    @property
    def rejected_count(self) -> int:
        return self["rejected_count"]


def _clean_header_label(raw: Any) -> str:
    if raw is None:
        return ""
    text = str(raw).lstrip("\ufeff")
    text = _STRIP_CTRL_RE.sub("", _WHITESPACE_CTRL_RE.sub(" ", text)).strip()
    return text[:DEFAULT_FIELD_MAX_LEN]


def _clean_value(raw: Any, *, max_len: int = DEFAULT_FIELD_MAX_LEN) -> str:
    if raw is None or isinstance(raw, dict):
        return ""
    if isinstance(raw, (list, tuple)):
        parts = [
            str(item)
            for item in raw
            if isinstance(item, (str, int, float)) and not isinstance(item, bool)
        ]
        text = ", ".join(p.strip() for p in parts if str(p).strip())
    elif isinstance(raw, bool):
        text = str(raw).lower()
    else:
        text = str(raw)
    text = _STRIP_CTRL_RE.sub("", text)
    text = _WHITESPACE_CTRL_RE.sub(" ", text).strip()
    if len(text) > max_len:
        text = text[:max_len]
    return text


_GUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _infer_cloud_from_account_header(header: str) -> str:
    cleaned = _normalize_header_key(header)
    if cleaned.startswith("aispm:"):
        cleaned = cleaned[len("aispm:") :]
    if cleaned.startswith("gcpproject") or cleaned == "projectnumber":
        return "gcp"
    if cleaned.startswith("awsaccount"):
        return "aws"
    if cleaned.startswith("subscription") or cleaned.startswith("azuresubscription"):
        return "azure"
    return ""


def _infer_cloud(
    resource_id: str,
    account_ref: str,
    *,
    account_ref_header: str = "",
) -> tuple[str, str]:
    rid_low = resource_id.lower()
    if rid_low.startswith("/subscriptions/"):
        return "azure", "resource_id"
    if rid_low.startswith("arn:aws"):
        return "aws", "resource_id"
    if (rid_low.startswith("//") and "googleapis.com/" in rid_low) or rid_low.startswith("projects/"):
        return "gcp", "resource_id"

    if account_ref:
        if _GUID_RE.match(account_ref):
            return "azure", "account_ref"
        hdr_cloud = _infer_cloud_from_account_header(account_ref_header)
        if hdr_cloud:
            return hdr_cloud, f"header '{account_ref_header}'"
    return "", ""


def _normalize_lookup_phrase(text: str) -> str:
    return _HEADER_SEP_RE.sub(" ", text.lower()).strip()


def normalize_entry(
    fields: dict[str, Any],
    *,
    account_ref_header: str = "",
) -> tuple[dict[str, str], list[str], list[str]]:
    """Validate and normalize a single declared AI register entry.

    Used by both bulk import and manual entry creation so both share identical
    allowlisting, sanitization, length caps, cloud/status normalization, and error rules.
    Unknown keys are dropped silently.
    """
    if not isinstance(fields, dict):
        empty = {field: "" for field in ENTRY_FIELDS}
        return empty, ["Entry must be a mapping of fields."], []

    mapped_raw: dict[str, Any] = {}
    resolved_acct_header = str(account_ref_header or "").strip()
    # Canonical keys take precedence over header aliases when both exist.
    for key, val in fields.items():
        if not isinstance(key, str):
            continue
        if key in ENTRY_FIELDS and val is not None and str(val).strip() != "":
            mapped_raw[key] = val
            if key == "account_ref" and not resolved_acct_header:
                resolved_acct_header = key

    for key, val in fields.items():
        if not isinstance(key, str):
            continue
        canonical = _HEADER_MAP.get(_normalize_header_key(key))
        if canonical and canonical not in mapped_raw:
            mapped_raw[canonical] = val
            if canonical == "account_ref" and not resolved_acct_header and val is not None and str(val).strip() != "":
                resolved_acct_header = key

    entry: dict[str, str] = {}
    for field in ENTRY_FIELDS:
        cap = BUSINESS_PURPOSE_MAX_LEN if field == "business_purpose" else DEFAULT_FIELD_MAX_LEN
        entry[field] = _clean_value(mapped_raw.get(field), max_len=cap)

    errors: list[str] = []
    warnings: list[str] = []

    if not entry["name"]:
        errors.append("Missing required field 'name'.")

    raw_cloud = entry["cloud"]
    if raw_cloud:
        cloud_norm = _CLOUD_MAP.get(_normalize_lookup_phrase(raw_cloud))
        if cloud_norm is not None:
            entry["cloud"] = cloud_norm
        else:
            entry["cloud"] = ""
            if not entry["platform"]:
                entry["platform"] = raw_cloud
    else:
        inferred_cloud, inferred_from = _infer_cloud(
            entry["resource_id"],
            entry["account_ref"],
            account_ref_header=resolved_acct_header,
        )
        if inferred_cloud:
            entry["cloud"] = inferred_cloud
            warnings.append(f"cloud inferred as {inferred_cloud} from {inferred_from}")

    raw_status = entry["declared_status"]
    if raw_status:
        status_norm = _STATUS_MAP.get(_normalize_lookup_phrase(raw_status))
        if status_norm is not None:
            entry["declared_status"] = status_norm
        else:
            entry["declared_status"] = ""
            warnings.append(f"Unrecognized declared_status '{raw_status[:64]}'; left blank.")

    return entry, errors, warnings


def _first_nonempty_csv_record(text: str, delimiter: str) -> tuple[list[str] | None, int]:
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    for rec_idx, row in enumerate(reader, start=1):
        if row and any(_clean_header_label(cell) for cell in row):
            return row, rec_idx
    return None, 0


def _detect_csv_delimiter(text: str) -> str:
    best_delim = ","
    best_score: tuple[int, int] = (-1, -1)
    last_err: csv.Error | None = None
    for delim in (",", ";"):
        try:
            header_row, _ = _first_nonempty_csv_record(text, delim)
        except csv.Error as exc:
            last_err = exc
            continue
        if not header_row:
            continue
        known = sum(
            1
            for cell in header_row
            if _HEADER_MAP.get(_normalize_header_key(_clean_header_label(cell))) is not None
        )
        score = (known, len(header_row))
        if score > best_score:
            best_score = score
            best_delim = delim
    if best_score == (-1, -1) and last_err is not None:
        raise ImportFormatError(f"Unable to parse CSV: {last_err}") from last_err
    return best_delim


def _parse_csv_rows(
    text: str,
) -> tuple[list[tuple[int, dict[str, Any]]], dict[str, str], list[str]]:
    if "\x00" in text:
        raise ImportFormatError("CSV content contains NUL bytes.")

    delimiter = _detect_csv_delimiter(text)
    try:
        reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
        raw_headers: list[str] | None = None
        header_rec_num = 0
        for rec_num, candidate in enumerate(reader, start=1):
            if candidate and any(_clean_header_label(h) for h in candidate):
                raw_headers = candidate
                header_rec_num = rec_num
                break
    except csv.Error as exc:
        raise ImportFormatError(f"Unable to parse CSV: {exc}") from exc

    if not raw_headers:
        raise ImportFormatError("CSV is missing a header row.")

    column_mapping: dict[str, str] = {}
    unknown_columns: list[str] = []
    seen_unknown: set[str] = set()
    index_to_field: list[tuple[str, str] | None] = []

    for raw_header in raw_headers:
        label = _clean_header_label(raw_header)
        if not label:
            index_to_field.append(None)
            continue
        canonical = _HEADER_MAP.get(_normalize_header_key(label))
        if canonical is not None:
            column_mapping[label] = canonical
            index_to_field.append((canonical, label))
        else:
            index_to_field.append(None)
            if label not in seen_unknown:
                seen_unknown.add(label)
                unknown_columns.append(label)

    extracted: list[tuple[int, dict[str, Any]]] = []
    data_rows = 0
    try:
        for row_num, raw_row in enumerate(reader, start=header_rec_num + 1):
            if not raw_row or all(not str(cell or "").strip() for cell in raw_row):
                continue
            data_rows += 1
            if data_rows > MAX_IMPORT_ROWS:
                raise ImportTooLarge(f"Import exceeds maximum of {MAX_IMPORT_ROWS} rows.")
            fields: dict[str, Any] = {}
            for idx, mapped in enumerate(index_to_field):
                if mapped is None or idx >= len(raw_row):
                    continue
                canonical, src_label = mapped
                val = raw_row[idx]
                if canonical not in fields or not str(fields[canonical] or "").strip():
                    fields[canonical] = val
                    if canonical == "account_ref" and str(val or "").strip():
                        fields["__account_ref_header__"] = src_label
            extracted.append((row_num, fields))
    except csv.Error as exc:
        raise ImportFormatError(f"Unable to parse CSV: {exc}") from exc

    return extracted, column_mapping, unknown_columns


def _parse_cyclonedx_components(
    components: list[Any],
) -> tuple[list[tuple[int, dict[str, Any]]], dict[str, str], list[str]]:
    if len(components) > MAX_IMPORT_ROWS:
        raise ImportTooLarge(f"Import exceeds maximum of {MAX_IMPORT_ROWS} rows.")

    column_mapping: dict[str, str] = {}
    unknown_columns: list[str] = []
    seen_unknown: set[str] = set()
    extracted: list[tuple[int, dict[str, Any]]] = []

    def _record_unknown(col: str) -> None:
        label = _clean_header_label(col)
        if label and label not in seen_unknown:
            seen_unknown.add(label)
            unknown_columns.append(label)

    for row_num, comp in enumerate(components, start=1):
        if not isinstance(comp, dict):
            extracted.append((row_num, {"__invalid_row__": True}))
            continue

        fields: dict[str, Any] = {}
        if "name" in comp:
            column_mapping["name"] = "name"
            fields["name"] = comp.get("name")
        if "bom-ref" in comp:
            column_mapping["bom-ref"] = "external_id"
            fields["external_id"] = comp.get("bom-ref")
        if "group" in comp:
            column_mapping["group"] = "team"
            fields["team"] = comp.get("group")
        if "description" in comp:
            column_mapping["description"] = "business_purpose"
            fields["business_purpose"] = comp.get("description")

        for key in comp:
            if key not in _CDX_KNOWN_STRUCTURAL_KEYS:
                canonical = _HEADER_MAP.get(_normalize_header_key(str(key)))
                if canonical:
                    label = _clean_header_label(key)
                    if label:
                        column_mapping[label] = canonical
                    if canonical not in fields or not str(fields[canonical] or "").strip():
                        fields[canonical] = comp.get(key)
                        if canonical == "account_ref" and label and str(comp.get(key) or "").strip():
                            fields["__account_ref_header__"] = label
                else:
                    _record_unknown(str(key))

        props = comp.get("properties")
        if isinstance(props, list):
            for prop in props:
                if not isinstance(prop, dict):
                    continue
                pname_raw = prop.get("name")
                if not isinstance(pname_raw, str) or not pname_raw.strip():
                    continue
                pname = _clean_header_label(pname_raw)
                canonical = _CDX_PROPERTY_MAP.get(pname.lower())
                if canonical is not None:
                    column_mapping[pname] = canonical
                    pval = prop.get("value")
                    if pval is not None and str(pval).strip() != "":
                        fields[canonical] = pval
                        if canonical == "account_ref":
                            fields["__account_ref_header__"] = pname
                else:
                    _record_unknown(pname)

        extracted.append((row_num, fields))

    return extracted, column_mapping, unknown_columns


def _parse_json_rows(
    text: str,
) -> tuple[list[tuple[int, dict[str, Any]]], dict[str, str], list[str]]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ImportFormatError(f"Invalid JSON payload: {exc}") from exc

    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        if isinstance(data.get("entries"), list):
            items = data["entries"]
        elif isinstance(data.get("components"), list):
            return _parse_cyclonedx_components(data["components"])
        else:
            raise ImportFormatError(
                "JSON import must be a list of objects, {'entries': [...]}, or CycloneDX {'components': [...]}."
            )
    else:
        raise ImportFormatError(
            "JSON import must be a list of objects, {'entries': [...]}, or CycloneDX {'components': [...]}."
        )

    if len(items) > MAX_IMPORT_ROWS:
        raise ImportTooLarge(f"Import exceeds maximum of {MAX_IMPORT_ROWS} rows.")

    column_mapping: dict[str, str] = {}
    unknown_columns: list[str] = []
    seen_unknown: set[str] = set()
    extracted: list[tuple[int, dict[str, Any]]] = []

    for row_num, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            extracted.append((row_num, {"__invalid_row__": True}))
            continue
        fields: dict[str, Any] = {}
        for raw_key, val in item.items():
            label = _clean_header_label(raw_key)
            if not label:
                continue
            canonical = _HEADER_MAP.get(_normalize_header_key(label))
            if canonical is not None:
                column_mapping[label] = canonical
                if canonical not in fields or not str(fields[canonical] or "").strip():
                    fields[canonical] = val
                    if canonical == "account_ref" and val is not None and str(val).strip():
                        fields["__account_ref_header__"] = label
            else:
                if label not in seen_unknown:
                    seen_unknown.add(label)
                    unknown_columns.append(label)
        extracted.append((row_num, fields))

    return extracted, column_mapping, unknown_columns


def parse_registry_import(
    fmt: str,
    content: str,
    *,
    filename: str = "",
) -> ImportParseResult:
    """Parse and validate a CSV or JSON AI register import without persisting anything.

    Raises:
        ImportTooLarge: if content exceeds 5 MB or 20,000 rows.
        ImportFormatError: if format is unsupported or input cannot be parsed.
    """
    _ = filename  # Reserved for caller metadata; parsing relies on explicit `fmt`.
    if not isinstance(content, str):
        raise ImportFormatError("Import content must be a text string.")

    if len(content.encode("utf-8")) > MAX_IMPORT_BYTES:
        raise ImportTooLarge(f"Import exceeds maximum size of {MAX_IMPORT_BYTES} bytes.")

    fmt_clean = str(fmt or "").strip().lower()
    if fmt_clean not in {"csv", "json"}:
        raise ImportFormatError(f"Unsupported import format: {fmt!r}. Expected 'csv' or 'json'.")

    text = content.lstrip("\ufeff")
    if not text.strip():
        raise ImportFormatError("Import content is empty.")

    if fmt_clean == "csv":
        extracted, column_mapping, unknown_columns = _parse_csv_rows(text)
    else:
        extracted, column_mapping, unknown_columns = _parse_json_rows(text)

    seen_external_ids: dict[str, int] = {}
    seen_cloud_rids: dict[tuple[str, str], int] = {}
    seen_name_accounts: dict[tuple[str, str], int] = {}

    rows_out: list[dict[str, Any]] = []
    accepted_count = 0
    rejected_count = 0

    for row_num, raw_fields in extracted:
        if raw_fields.get("__invalid_row__"):
            empty_entry = {field: "" for field in ENTRY_FIELDS}
            rows_out.append(
                {
                    "row": row_num,
                    "entry": empty_entry,
                    "errors": [f"Row {row_num}: row must be a JSON object."],
                    "warnings": [],
                }
            )
            rejected_count += 1
            continue

        acct_header = str(raw_fields.pop("__account_ref_header__", "") or "")
        entry, raw_errors, warnings = normalize_entry(raw_fields, account_ref_header=acct_header)
        errors = [f"Row {row_num}: {err}" for err in raw_errors]

        if not errors:
            ext_key = entry["external_id"].lower()
            rid_norm = entry["resource_id"].rstrip("/").lower()
            cloud_rid_key = (entry["cloud"].lower(), rid_norm)
            name_acct_key = (entry["name"].lower(), entry["account_ref"].lower())

            dup_row: int | None = None
            dup_reason = ""
            if ext_key and ext_key in seen_external_ids:
                dup_row = seen_external_ids[ext_key]
                dup_reason = "external_id"
            elif rid_norm and cloud_rid_key in seen_cloud_rids:
                dup_row = seen_cloud_rids[cloud_rid_key]
                dup_reason = "cloud+resource_id"
            elif not ext_key and not rid_norm and name_acct_key in seen_name_accounts:
                dup_row = seen_name_accounts[name_acct_key]
                dup_reason = "name+account_ref"

            if dup_row is not None:
                errors.append(
                    f"Row {row_num}: duplicate entry by {dup_reason} (matches row {dup_row})."
                )
            else:
                if ext_key:
                    seen_external_ids[ext_key] = row_num
                if rid_norm:
                    seen_cloud_rids[cloud_rid_key] = row_num
                if not ext_key and not rid_norm:
                    seen_name_accounts[name_acct_key] = row_num

        if errors:
            rejected_count += 1
        else:
            accepted_count += 1

        rows_out.append(
            {
                "row": row_num,
                "entry": entry,
                "errors": errors,
                "warnings": warnings,
            }
        )

    return ImportParseResult(
        rows=rows_out,
        column_mapping=column_mapping,
        unknown_columns=unknown_columns,
        row_count=len(rows_out),
        accepted_count=accepted_count,
        rejected_count=rejected_count,
    )


def _field_get(obj: Any, key: str, default: Any = "") -> Any:
    if isinstance(obj, dict):
        val = obj.get(key, default)
    else:
        val = getattr(obj, key, default)
    return default if val is None else val


def _format_models(obj: Any) -> str:
    models = _field_get(obj, "models", None)
    if isinstance(models, (list, tuple)):
        cleaned = [str(m).strip() for m in models if str(m or "").strip()]
        if cleaned:
            return ", ".join(cleaned)
    single = str(_field_get(obj, "model", "") or "").strip()
    return single


def _format_drift(conflicts: Any) -> str:
    if isinstance(conflicts, str):
        return conflicts.strip()
    if not isinstance(conflicts, (list, tuple)):
        return ""
    fields: list[str] = []
    seen: set[str] = set()
    for item in conflicts:
        fname = ""
        if isinstance(item, dict):
            fname = str(item.get("field") or "").strip()
        elif isinstance(item, str):
            fname = item.strip()
        if fname and fname not in seen:
            seen.add(fname)
            fields.append(fname)
    return ";".join(fields)


def build_final_registry_rows(
    records: list[Any],
    entries: list[Any],
    reconciliation_items: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Build export-ready final registry rows combining discovered records and active imported entries.

    Emits one row per discovered record (enriched with its matched entry's business fields
    when cleanly matched 1:1) plus one row per active imported entry without a resolved match.
    """
    record_items: dict[str, dict[str, Any]] = {}
    entry_items: dict[str, dict[str, Any]] = {}
    for item in reconciliation_items or []:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "").strip().lower()
        if kind == "record":
            aid = str(item.get("asset_id") or "").strip()
            if aid:
                record_items[aid] = item
        elif kind == "entry":
            eid = str(item.get("entry_id") or "").strip()
            if eid:
                entry_items[eid] = item

    active_entries: list[Any] = []
    entries_by_id: dict[str, Any] = {}
    for entry in entries or []:
        if _field_get(entry, "active", True) is False:
            continue
        active_entries.append(entry)
        eid = str(_field_get(entry, "entry_id", "") or "").strip()
        if eid:
            entries_by_id[eid] = entry

    matched_entry_ids: set[str] = set()
    rows: list[dict[str, str]] = []

    for rec in records or []:
        aid = str(_field_get(rec, "asset_id", "") or "").strip()
        rec_item = record_items.get(aid, {})
        recon_status = str(rec_item.get("reconciliation_status") or "").strip()
        matched_eid = str(rec_item.get("entry_id") or "").strip()

        matched_entry: Any = None
        if matched_eid and recon_status in {"MATCHED", "MATCHED_WITH_DRIFT"} and matched_eid in entries_by_id:
            matched_entry = entries_by_id[matched_eid]
            matched_entry_ids.add(matched_eid)

        source = "both" if matched_entry is not None else "discovered"
        obs_model = _format_models(rec)
        decl_model = str(_field_get(matched_entry, "model", "") or "").strip() if matched_entry else ""
        rec_owner = str(_field_get(rec, "owner", "") or "").strip()
        ent_owner = str(_field_get(matched_entry, "owner", "") or "").strip() if matched_entry else ""
        rec_team = str(_field_get(rec, "team", "") or "").strip()
        ent_team = str(_field_get(matched_entry, "team", "") or "").strip() if matched_entry else ""

        last_seen = str(
            _field_get(rec, "last_seen_at", "") or _field_get(rec, "updated_at", "") or ""
        ).strip()

        rows.append(
            {
                "source": source,
                "name": str(
                    _field_get(rec, "name", "")
                    or (_field_get(matched_entry, "name", "") if matched_entry else "")
                ).strip(),
                "cloud": str(
                    _field_get(rec, "cloud", "")
                    or (_field_get(matched_entry, "cloud", "") if matched_entry else "")
                ).strip(),
                "account_ref": str(
                    _field_get(rec, "account_ref", "")
                    or (_field_get(matched_entry, "account_ref", "") if matched_entry else "")
                ).strip(),
                "resource_id": str(
                    _field_get(rec, "resource_id", "")
                    or (_field_get(matched_entry, "resource_id", "") if matched_entry else "")
                ).strip(),
                "resource_type": str(
                    _field_get(rec, "resource_type", "")
                    or (_field_get(matched_entry, "resource_type", "") if matched_entry else "")
                ).strip(),
                "region": str(
                    _field_get(rec, "region", "")
                    or (_field_get(matched_entry, "region", "") if matched_entry else "")
                ).strip(),
                "owner": rec_owner or ent_owner,
                "team": rec_team or ent_team,
                "governance_state": str(
                    _field_get(rec, "governance_state", "") or rec_item.get("governance_state") or ""
                ).strip(),
                "reconciliation_status": recon_status,
                "declared_status": str(
                    _field_get(matched_entry, "declared_status", "") if matched_entry else ""
                ).strip(),
                "model": obs_model or decl_model,
                "business_purpose": str(
                    _field_get(matched_entry, "business_purpose", "") if matched_entry else ""
                ).strip(),
                "criticality": str(
                    _field_get(matched_entry, "criticality", "") if matched_entry else ""
                ).strip(),
                "data_classification": str(
                    _field_get(matched_entry, "data_classification", "") if matched_entry else ""
                ).strip(),
                "cost_center": str(
                    _field_get(matched_entry, "cost_center", "") if matched_entry else ""
                ).strip(),
                "external_ticket_ref": str(
                    _field_get(matched_entry, "external_ticket_ref", "") if matched_entry else ""
                ).strip(),
                "platform": str(
                    _field_get(matched_entry, "platform", "") if matched_entry else ""
                ).strip(),
                "first_seen_at": str(_field_get(rec, "first_seen_at", "") or "").strip(),
                "last_seen_at": last_seen,
                "drift": _format_drift(rec_item.get("attribute_conflicts")),
            }
        )

    for entry in active_entries:
        eid = str(_field_get(entry, "entry_id", "") or "").strip()
        if eid and eid in matched_entry_ids:
            continue
        ent_item = entry_items.get(eid, {})
        rows.append(
            {
                "source": "imported",
                "name": str(_field_get(entry, "name", "") or "").strip(),
                "cloud": str(_field_get(entry, "cloud", "") or "").strip(),
                "account_ref": str(_field_get(entry, "account_ref", "") or "").strip(),
                "resource_id": str(_field_get(entry, "resource_id", "") or "").strip(),
                "resource_type": str(_field_get(entry, "resource_type", "") or "").strip(),
                "region": str(_field_get(entry, "region", "") or "").strip(),
                "owner": str(_field_get(entry, "owner", "") or "").strip(),
                "team": str(_field_get(entry, "team", "") or "").strip(),
                "governance_state": str(ent_item.get("governance_state") or "").strip(),
                "reconciliation_status": str(ent_item.get("reconciliation_status") or "").strip(),
                "declared_status": str(_field_get(entry, "declared_status", "") or "").strip(),
                "model": str(_field_get(entry, "model", "") or "").strip(),
                "business_purpose": str(_field_get(entry, "business_purpose", "") or "").strip(),
                "criticality": str(_field_get(entry, "criticality", "") or "").strip(),
                "data_classification": str(_field_get(entry, "data_classification", "") or "").strip(),
                "cost_center": str(_field_get(entry, "cost_center", "") or "").strip(),
                "external_ticket_ref": str(_field_get(entry, "external_ticket_ref", "") or "").strip(),
                "platform": str(_field_get(entry, "platform", "") or "").strip(),
                "first_seen_at": str(_field_get(entry, "created_at", "") or "").strip(),
                "last_seen_at": str(_field_get(entry, "updated_at", "") or "").strip(),
                "drift": _format_drift(ent_item.get("attribute_conflicts")),
            }
        )

    return rows


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection on cells starting with = + - @ tab or CR."""
    if value is None:
        return ""
    text = str(value)
    if text and (text[0] in _FORMULA_PREFIXES or text.lstrip()[:1] in _FORMULA_PREFIXES):
        return "'" + text
    return text


def _project_export_row(row: dict[str, Any]) -> dict[str, str]:
    projected: dict[str, str] = {}
    for col in EXPORT_COLUMNS:
        raw = row.get(col, "")
        if raw is None:
            projected[col] = ""
        elif col == "drift" and isinstance(raw, (list, tuple)):
            projected[col] = _format_drift(raw)
        elif isinstance(raw, (list, tuple)):
            projected[col] = ", ".join(str(x) for x in raw if x is not None)
        else:
            projected[col] = str(raw)
    return projected


def export_final_registry(rows: list[dict[str, Any]], fmt: Literal["csv", "json"]) -> str:
    """Serialize final registry rows to formula-safe CSV or JSON (``{"rows": [...]}``)."""
    fmt_clean = str(fmt or "").strip().lower()
    clean_rows = [_project_export_row(r) for r in (rows or []) if isinstance(r, dict)]

    if fmt_clean == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\r\n")
        writer.writerow(EXPORT_COLUMNS)
        for row in clean_rows:
            writer.writerow([sanitize_csv_cell(row[col]) for col in EXPORT_COLUMNS])
        return buf.getvalue()

    if fmt_clean == "json":
        return json.dumps({"rows": clean_rows}, indent=2)

    raise ValueError(f"Unsupported export format: {fmt!r}. Expected 'csv' or 'json'.")
