"""Shared constants and small helpers for domain values."""
from __future__ import annotations

from datetime import datetime, timezone

STATUSES: dict[str, str] = {
    "new": "New",
    "in_progress": "In progress",
    "on_hold": "On hold",
    "review": "In review",
    "completed": "Completed",
}
DEFAULT_STATUS = "new"

SEVERITIES: dict[str, str] = {
    "info": "Info",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}

MAX_NAME_LENGTH = 200
MAX_NOTE_LENGTH = 10_000


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
