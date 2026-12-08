from __future__ import annotations

import csv
import io

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse, Response

from app.deps import get_repo, require_project
from app.models import utcnow
from app.principal import owner_filter
from app.repository import Repository

router = APIRouter(tags=["export"])

CSV_COLUMNS = ["id", "project_id", "project_name", "title", "category", "severity",
               "detail", "file_name", "created_at"]


def _export(rows: list[dict], fmt: str, basename: str, extra: dict | None = None) -> Response:
    headers = {"Content-Disposition": f'attachment; filename="{basename}.{fmt}"'}
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers=headers)
    if fmt == "json":
        payload = {"exported_at": utcnow(), **(extra or {}),
                   "results": [{k: r.get(k) for k in CSV_COLUMNS} for r in rows]}
        return JSONResponse(payload, headers=headers)
    raise HTTPException(status_code=400, detail="Unsupported export format. Use csv or json.")


@router.get("/projects/{project_id}/export")
def export_project(project_id: int, format: str = "csv", repo: Repository = Depends(get_repo)):
    project = require_project(repo, project_id)
    return _export(repo.list_results(project_id), format.lower(), f"project-{project_id}-results",
                   {"project": project})


@router.get("/export")
def export_all(format: str = "csv", repo: Repository = Depends(get_repo)):
    return _export(repo.list_results(owner_id=owner_filter()), format.lower(), "all-results")
