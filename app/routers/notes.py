from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request

from app.deps import get_repo, redirect, render_project_detail, require_project
from app.models import MAX_NOTE_LENGTH
from app.repository import Repository

router = APIRouter(tags=["notes"])


@router.post("/projects/{project_id}/notes")
def add_note(request: Request, project_id: int, body: str = Form(""),
             repo: Repository = Depends(get_repo)):
    require_project(repo, project_id)
    body = body.strip()
    if not body:
        return render_project_detail(request, project_id, status_code=400, note_error="Note cannot be empty.")
    if len(body) > MAX_NOTE_LENGTH:
        return render_project_detail(request, project_id, status_code=400,
                                     note_error=f"Note must be {MAX_NOTE_LENGTH} characters or fewer.")
    repo.add_note(project_id, body)
    return redirect(f"/projects/{project_id}")


@router.post("/projects/{project_id}/notes/{note_id}/delete")
def delete_note(project_id: int, note_id: int, repo: Repository = Depends(get_repo)):
    require_project(repo, project_id)
    repo.delete_note(project_id, note_id)
    return redirect(f"/projects/{project_id}")
