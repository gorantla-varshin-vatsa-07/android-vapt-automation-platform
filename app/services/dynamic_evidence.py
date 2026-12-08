"""Dynamic Analysis Evidence Import.

The tester performs dynamic testing manually (emulator, ADB, Frida, Burp, ...)
and exports observations as JSON. This module only *validates, sanitises and
stores* that JSON. It never runs commands contained in it, never contacts a
device or tool, and never connects to the network.

Accepted document (a bare list of items is also accepted)::

    {"schema_version": "1.0", "source_tool": "logcat", "evidence": [
        {"timestamp": "2026-10-08T10:15:00Z", "source_tool": "logcat",
         "category": "logcat", "event_type": "log_line",
         "class": "com.example.LoginActivity", "method": "onLogin",
         "component": "com.example.LoginActivity",
         "data": "D/Login: password=hunter2", "screenshot": "login-01.png",
         "finding_id": 12, "rule_id": "SENSITIVE_DATA_IN_LOGS"}]}
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.analysis.sensitive import sanitize_text

CATEGORIES = {
    "runtime_permission": "Runtime permission observation",
    "logcat": "Logcat observation",
    "file_storage": "Local file storage observation",
    "sqlite": "SQLite observation",
    "shared_preferences": "SharedPreferences observation",
    "auth_session": "Authentication/session observation",
    "webview": "WebView observation",
    "network_traffic": "Network traffic observation",
}
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_ITEMS = 2000
MAX_DATA_CHARS = 20_000
_SCREENSHOT = re.compile(r"^[\w][\w .()-]{0,200}\.(png|jpg|jpeg|webp|gif)$", re.I)


class EvidenceImportError(ValueError):
    """Raised for malformed evidence. The message is safe to show to users."""


class EvidenceItemModel(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True, str_strip_whitespace=True)

    timestamp: datetime
    source_tool: str = Field(min_length=1, max_length=100)
    category: Literal["runtime_permission", "logcat", "file_storage", "sqlite", "shared_preferences",
                      "auth_session", "webview", "network_traffic"]
    event_type: str = Field(min_length=1, max_length=100)
    class_name: str | None = Field(default=None, alias="class", max_length=500)
    method: str | None = Field(default=None, max_length=300)
    component: str | None = Field(default=None, max_length=500)
    data: str = Field(min_length=1, max_length=MAX_DATA_CHARS)
    screenshot: str | None = Field(default=None, max_length=210)
    finding_id: int | None = Field(default=None, ge=1)
    rule_id: str | None = Field(default=None, max_length=100, pattern=r"^[A-Z][A-Z0-9_]*$")

    @field_validator("screenshot")
    @classmethod
    def _screenshot_is_a_plain_filename(cls, v: str | None) -> str | None:
        if v is not None and not _SCREENSHOT.match(v):
            raise ValueError("screenshot must be a plain image file name (no paths or URLs)")
        return v


class EvidenceDocumentModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["1.0"] = "1.0"
    source_tool: str | None = Field(default=None, max_length=100)
    evidence: list[dict[str, Any]] = Field(min_length=1, max_length=MAX_ITEMS)


def parse_document(raw: bytes | str) -> list[EvidenceItemModel]:
    """Validate an evidence document. Raises EvidenceImportError with a readable message."""
    if isinstance(raw, bytes):
        if len(raw) > MAX_DOCUMENT_BYTES:
            raise EvidenceImportError("Evidence file is larger than the 2 MB limit.")
        try:
            raw = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise EvidenceImportError("Evidence file must be UTF-8 encoded JSON.") from exc
    if not raw.strip():
        raise EvidenceImportError("Evidence file is empty.")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise EvidenceImportError(f"Malformed JSON: {exc.msg} (line {exc.lineno}, column {exc.colno}).") from exc
    if isinstance(doc, list):
        doc = {"evidence": doc}
    if not isinstance(doc, dict):
        raise EvidenceImportError("Evidence JSON must be an object with an 'evidence' list, or a list of items.")
    try:
        document = EvidenceDocumentModel.model_validate(doc)
    except ValidationError as exc:
        raise EvidenceImportError(_format(exc, "document")) from exc
    items: list[EvidenceItemModel] = []
    for i, raw_item in enumerate(document.evidence):
        if not isinstance(raw_item, dict):
            raise EvidenceImportError(f"evidence[{i}] must be an object.")
        merged = dict(raw_item)
        if document.source_tool and "source_tool" not in merged:
            merged["source_tool"] = document.source_tool
        try:
            items.append(EvidenceItemModel.model_validate(merged))
        except ValidationError as exc:
            raise EvidenceImportError(_format(exc, f"evidence[{i}]")) from exc
    return items


def _format(exc: ValidationError, where: str) -> str:
    parts = []
    for err in exc.errors()[:5]:
        loc = ".".join(str(x) for x in err["loc"])
        parts.append(f"{where}.{loc}: {err['msg']}" if loc else f"{where}: {err['msg']}")
    return "Invalid evidence: " + "; ".join(parts)


def to_records(items: list[EvidenceItemModel]) -> list[dict[str, Any]]:
    """Sanitise validated items into storable records (sensitive values masked)."""
    out = []
    for it in items:
        data, redactions = sanitize_text(it.data)
        out.append({
            "category": it.category, "source_tool": it.source_tool, "event_type": it.event_type,
            "observed_at": it.timestamp.isoformat(), "class_name": it.class_name, "method_name": it.method,
            "component": it.component, "data": data, "redactions": redactions,
            "screenshot_ref": it.screenshot, "finding_id": it.finding_id, "rule_ref": it.rule_id,
        })
    return out


def import_evidence(repo, project_id: int, raw: bytes | str, known_rule_ids: set[str]) -> dict[str, Any]:
    """Validate, sanitise and store a document for a project. All-or-nothing."""
    items = parse_document(raw)
    records = to_records(items)
    for i, rec in enumerate(records):
        if rec["finding_id"] is not None and repo.get_finding(project_id, rec["finding_id"]) is None:
            raise EvidenceImportError(f"evidence[{i}].finding_id {rec['finding_id']} is not a finding of this assessment.")
        if rec["rule_ref"] is not None and rec["rule_ref"] not in known_rule_ids:
            raise EvidenceImportError(f"evidence[{i}].rule_id '{rec['rule_ref']}' is not a registered rule.")
    batch = uuid.uuid4().hex[:12]
    ids = repo.add_dynamic_evidence(project_id, batch, records)
    for rec, dyn_id in zip(records, ids):
        if rec["finding_id"]:
            f = repo.get_finding(project_id, rec["finding_id"])
            repo.update_finding(rec["finding_id"], {}, {"action": "evidence_linked", "from_status": f["status"],
                                                        "to_status": f["status"],
                                                        "notes": f"Dynamic evidence #{dyn_id} imported and linked."},
                                evidence=[{"kind": "dynamic", "source_ref": f"dynamic#{dyn_id}",
                                           "summary": f"{rec['source_tool']} {rec['event_type']} at {rec['observed_at']}",
                                           "data": {"data": rec["data"][:500], "redactions": rec["redactions"]},
                                           "dynamic_evidence_id": dyn_id}])
    return {"batch": batch, "imported": len(ids), "ids": ids,
            "redacted_values": sum(len(r["redactions"]) for r in records)}
