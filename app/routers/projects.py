from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, Request

from app.deps import get_repo, get_storage, redirect, render, render_project_detail, require_project
from app.models import MAX_NAME_LENGTH, STATUSES
from app.principal import current_owner
from app.repository import Repository
from app.services.storage import FileStorage

router = APIRouter(tags=["projects"])


@router.get("/projects/new")
def new_project_form(request: Request):
    return render(request, "project_new.html", form={}, errors=[])


@router.post("/projects")
def create_project(
    request: Request,
    name: str = Form(""),
    client: str = Form(""),
    description: str = Form(""),
    repo: Repository = Depends(get_repo),
):
    form = {"name": name.strip(), "client": client.strip(), "description": description.strip()}
    errors = []
    if not form["name"]:
        errors.append("Project name is required.")
    elif len(form["name"]) > MAX_NAME_LENGTH:
        errors.append(f"Project name must be {MAX_NAME_LENGTH} characters or fewer.")
    if len(form["client"]) > MAX_NAME_LENGTH:
        errors.append(f"Client must be {MAX_NAME_LENGTH} characters or fewer.")
    if errors:
        return render(request, "project_new.html", status_code=400, form=form, errors=errors)
    project_id = repo.create_project(form["name"], form["client"], form["description"],
                                     owner_id=current_owner())
    return redirect(f"/projects/{project_id}")


@router.get("/projects/{project_id}")
def project_detail(request: Request, project_id: int, msg: str | None = None):
    return render_project_detail(request, project_id, msg=msg)


@router.post("/projects/{project_id}/status")
def update_status(request: Request, project_id: int, status: str = Form(""),
                  repo: Repository = Depends(get_repo)):
    require_project(repo, project_id)
    if status not in STATUSES:
        return render_project_detail(request, project_id, status_code=400,
                                     status_error=f"Unknown status '{status}'.")
    changed = repo.update_status(project_id, status)
    if changed:
        return redirect(f"/projects/{project_id}?msg=" + quote(f"Status changed to {STATUSES[status]}."))
    return redirect(f"/projects/{project_id}")


@router.post("/projects/{project_id}/delete")
def delete_project(request: Request, project_id: int, repo: Repository = Depends(get_repo),
                   storage: FileStorage = Depends(get_storage)):
    require_project(repo, project_id)
    repo.delete_project(project_id)
    storage.delete_project_dir(project_id)
    request.app.state.report_store.delete_project(project_id)
    return redirect("/")
