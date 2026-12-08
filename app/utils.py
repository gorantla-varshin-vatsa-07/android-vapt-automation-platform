"""Template filters."""
from __future__ import annotations


def human_size(num_bytes: int | float | None) -> str:
    if num_bytes is None:
        return "-"
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def display_time(value: str | None) -> str:
    if not value:
        return "-"
    return value.replace("T", " ").replace("+00:00", " UTC")
