from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from app.deps import get_repo, render, workspace_summary
from app.models import STATUSES
from app.principal import owner_filter
from app.repository import Repository
from app.services import workflow

router = APIRouter(tags=["dashboard"])
SEV_KEYS = ("high", "medium", "low")


def finding_metrics(arepo, project_ids: list[int]) -> dict:
    """Totals across the given assessments, computed from stored findings only."""
    m = {"total": 0, "candidate": 0, "false_positive": 0, "awaiting_retest": 0, "retest_failed": 0, "fixed": 0,
         "verified": {k: 0 for k in SEV_KEYS}, "confirmed": {k: 0 for k in SEV_KEYS}}
    for pid in project_ids:
        for f in arepo.list_findings(pid):
            m["total"] += 1
            status, sev = f["status"], f["severity"]
            if status == "candidate":
                m["candidate"] += 1
            elif status == "false_positive":
                m["false_positive"] += 1
            else:
                if sev in m["confirmed"]:
                    m["confirmed"][sev] += 1
                if status == "verified" and sev in m["verified"]:
                    m["verified"][sev] += 1
                elif status == "remediated":
                    m["awaiting_retest"] += 1
                elif status == "retested":
                    m["fixed" if f.get("retest_result") == "fixed" else "retest_failed"] += 1
    return m


@router.get("/")
def dashboard(request: Request, status: str | None = None, repo: Repository = Depends(get_repo)):
    active = status if status in STATUSES else None
    arepo = request.app.state.arepo
    projects = repo.list_projects(active, owner_id=owner_filter())
    all_projects = projects if active is None else repo.list_projects(None, owner_id=owner_filter())
    rows = []
    for p in projects:
        stages = workflow.pipeline(repo, arepo, p["id"])
        current = next((s for s in stages if s.get("current")), None)
        rows.append({**p, "ws": workspace_summary(request, p["id"]), "next_step": current})
    return render(
        request,
        "dashboard.html",
        nav="dashboard",
        projects=rows,
        counts=repo.status_counts(owner_id=owner_filter()),
        metrics=finding_metrics(arepo, [p["id"] for p in all_projects]),
        active_status=active,
    )
