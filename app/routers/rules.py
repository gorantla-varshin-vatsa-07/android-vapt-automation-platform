"""Rules & Checks: read-only view of the versioned rule catalog. Rules run only from an assessment."""
from __future__ import annotations

from fastapi import APIRouter, Request

from app.deps import render
from app.rules.registry import default_registry

router = APIRouter(tags=["rules"])
CATEGORY_LABELS = {"manifest": "Manifest", "secrets": "Secrets", "crypto": "Cryptography", "webview": "WebView",
                   "dynamic": "Dynamic evidence", "network": "Network", "storage": "Storage"}


@router.get("/rules")
def rules_page(request: Request, category: str | None = None):
    registry = default_registry()
    rules = registry.all()
    categories = sorted({r.category for r in rules})
    active = category if category in categories else None
    shown = [r for r in rules if active is None or r.category == active]
    order = {"high": 0, "medium": 1, "low": 2}
    shown.sort(key=lambda r: (r.category, order.get(r.default_severity, 3), r.id))
    return render(request, "rules.html", nav="rules", rules=shown, total=len(rules), categories=categories,
                  active_category=active, category_labels=CATEGORY_LABELS,
                  catalog_version=registry.catalog_version, owasp_source=registry.owasp_source)
