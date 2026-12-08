"""Request-scoped helpers shared by routers."""
from __future__ import annotations

from typing import Any

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from app.models import SEVERITIES, STATUSES
from app.principal import may_access
from app.repository import Repository
from app.services.file_processing import FileProcessor
from app.services.storage import FileStorage


def get_repo(request: Request) -> Repository:
    return request.app.state.repo


def get_storage(request: Request) -> FileStorage:
    return request.app.state.storage


def get_processor(request: Request) -> FileProcessor:
    return request.app.state.processor


def workspace_summary(request: Request, project_id: int) -> dict[str, Any]:
    """Facts for the shared assessment header, read from stored inspection records only."""
    repo = get_repo(request)
    files = repo.list_files(project_id)
    apks = [f for f in files if f["original_name"].lower().endswith(".apk")]
    summary: dict[str, Any] = {"files": len(files), "apks": len(apks), "app": None}
    for f in apks:
        insp = repo.get_inspection(project_id, f["id"], "apk_metadata") or {}
        if insp.get("status") == "ok" and insp.get("metadata"):
            m = insp["metadata"]
            summary["app"] = {"package": m.get("package_name"), "version": m.get("version_name"),
                              "version_code": m.get("version_code"), "sha256": m.get("sha256"),
                              "name": m.get("application_name"), "file_id": f["id"]}
            break
    return summary


def render(request: Request, template: str, status_code: int = 200, **context: Any) -> HTMLResponse:
    templates = request.app.state.templates
    base = {"statuses": STATUSES, "severities": SEVERITIES}
    project = context.get("project")
    if project is not None and "ws" not in context:
        context["ws"] = workspace_summary(request, project["id"])
    return templates.TemplateResponse(request, template, {**base, **context}, status_code=status_code)


def redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def require_project(repo: Repository, project_id: int) -> dict[str, Any]:
    project = repo.get_project(project_id)
    # Ownership check (cloud mode). A project owned by another user is indistinguishable
    # from a missing one, so ids cannot be probed.
    if project is None or not may_access(project):
        raise HTTPException(status_code=404, detail="Project not found.")
    return project


def require_file(repo: Repository, project_id: int, file_id: int) -> dict[str, Any]:
    record = repo.get_file(project_id, file_id)
    if record is None:
        raise HTTPException(status_code=404, detail="File not found.")
    return record


def apk_overview(request: Request, project_id: int) -> list[dict[str, Any]]:
    """Every uploaded APK with its stored inspection outcome (metadata and manifest evidence)."""
    repo = get_repo(request)
    out = []
    for f in repo.list_files(project_id):
        insp = repo.get_inspections(project_id, f["id"])
        if "apk_metadata" in insp:
            out.append({"file": f, "metadata": insp["apk_metadata"].get("metadata"),
                        "status": insp["apk_metadata"]["status"], "error": insp["apk_metadata"].get("error"),
                        "manifest": (insp.get("manifest_security_evidence") or {}).get("metadata")})
    return out


def render_project_detail(request: Request, project_id: int, status_code: int = 200,
                          **extra: Any) -> HTMLResponse:
    repo = get_repo(request)
    storage = get_storage(request)
    project = require_project(repo, project_id)
    return render(
        request,
        "project_detail.html",
        status_code=status_code,
        project=project,
        files=repo.list_files(project_id),
        notes=repo.list_notes(project_id),
        results=repo.list_results(project_id),
        history=repo.status_history(project_id),
        allowed_extensions=sorted(storage.allowed_extensions),
        max_upload_label=storage._limit_label(),
        max_upload_bytes=storage.max_bytes,
        apks=apk_overview(request, project_id),
        last_run=request.app.state.arepo.last_rule_run(project_id),
        candidates=request.app.state.arepo.list_findings(project_id),
        **extra,
    )
