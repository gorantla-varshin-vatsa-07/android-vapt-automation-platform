"""Results table. Entries are added manually for now; no analysis runs here."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request

from app.deps import get_repo, redirect, render_project_detail, require_project
from app.models import MAX_NAME_LENGTH, SEVERITIES
from app.repository import Repository

router = APIRouter(tags=["results"])


@router.post("/projects/{project_id}/results")
def add_result(request: Request, project_id: int, title: str = Form(""), category: str = Form(""),
               severity: str = Form("info"), detail: str = Form(""), file_id: str = Form(""),
               repo: Repository = Depends(get_repo)):
    require_project(repo, project_id)
    title, category, detail = title.strip(), category.strip(), detail.strip()
    error = None
    linked_file: int | None = None
    if not title:
        error = "Result title is required."
    elif len(title) > MAX_NAME_LENGTH:
        error = f"Result title must be {MAX_NAME_LENGTH} characters or fewer."
    elif severity not in SEVERITIES:
        error = f"Unknown severity '{severity}'."
    elif file_id.strip():
        if not file_id.strip().isdigit() or repo.get_file(project_id, int(file_id)) is None:
            error = "The selected file does not belong to this project."
        else:
            linked_file = int(file_id)
    if error:
        return render_project_detail(request, project_id, status_code=400, result_error=error)
    repo.add_result(project_id, title, category, severity, detail, linked_file)
    return redirect(f"/projects/{project_id}")


@router.post("/projects/{project_id}/results/{result_id}/delete")
def delete_result(project_id: int, result_id: int, repo: Repository = Depends(get_repo)):
    require_project(repo, project_id)
    repo.delete_result(project_id, result_id)
    return redirect(f"/projects/{project_id}")
