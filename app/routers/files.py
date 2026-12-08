from __future__ import annotations

from contextlib import contextmanager
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.datastructures import UploadFile

from app.deps import (
    get_processor, get_repo, get_storage, redirect, render, render_project_detail,
    require_file, require_project,
)
from app.repository import Repository
from app.services.file_processing import FileProcessor
from app.services.manifest_evidence import INSPECTOR_NAME as MANIFEST_EVIDENCE
from app.services.storage import FileStorage, StorageReadError, UploadError

router = APIRouter(tags=["files"])


def _save_outcomes(repo: Repository, project_id: int, file_id: int, outcomes) -> None:
    for o in outcomes:
        repo.save_inspection(project_id, file_id, o.inspector, o.status, o.sha256, o.metadata, o.error)


@contextmanager
def _readable(storage, project_id: int, record: dict):
    """Local path for read-only inspection; a missing or tampered stored file is a clean 404/409."""
    try:
        with storage.local_copy(project_id, record["stored_name"], record["sha256"]) as path:
            yield path
    except StorageReadError as exc:
        raise HTTPException(status_code=409, detail=exc.strerror) from None
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="The file is missing from storage.") from None


@router.post("/projects/{project_id}/files")
async def upload_file(request: Request, project_id: int):
    repo: Repository = get_repo(request)
    storage: FileStorage = get_storage(request)
    processor: FileProcessor = get_processor(request)
    require_project(repo, project_id)
    try:
        form = await request.form()
    except Exception:
        return render_project_detail(request, project_id, status_code=400,
                                     upload_error="The upload could not be read. Please try again.")
    upload = form.get("file")
    if not isinstance(upload, UploadFile) or not (upload.filename or "").strip():
        return render_project_detail(request, project_id, status_code=400,
                                     upload_error="No file was selected.")
    try:
        stored = await storage.save(project_id, upload)
    except UploadError as exc:
        return render_project_detail(request, project_id, status_code=400, upload_error=str(exc))

    try:
        with storage.local_copy(project_id, stored.stored_name, stored.sha256) as path:
            outcomes = processor.process(stored.stored_name, path, expected_sha256=stored.sha256)
    except StorageReadError:
        storage.delete(project_id, stored.stored_name)
        return render_project_detail(request, project_id, status_code=500,
                                     upload_error="The file could not be read back from storage.")
    for inspector, outcome in zip(processor.inspectors_for(stored.stored_name), outcomes):
        if inspector.rejects_invalid and outcome.status != "ok":
            storage.delete(project_id, stored.stored_name)
            return render_project_detail(
                request, project_id, status_code=400,
                upload_error=f"'{stored.original_name}' was rejected: {outcome.error}",
            )
    file_id = repo.add_file(project_id, stored.__dict__)
    _save_outcomes(repo, project_id, file_id, outcomes)
    return redirect(f"/projects/{project_id}?msg=" + quote(f"Uploaded {stored.original_name} and recorded its SHA-256."))


@router.get("/projects/{project_id}/files/{file_id}")
def file_detail(request: Request, project_id: int, file_id: int, repo: Repository = Depends(get_repo),
                processor: FileProcessor = Depends(get_processor)):
    project = require_project(repo, project_id)
    record = require_file(repo, project_id, file_id)
    return render(request, "file_detail.html", project=project, file=record,
                  inspections=repo.get_inspections(project_id, file_id),
                  inspectable=processor.supports(record["stored_name"]))


@router.get("/projects/{project_id}/files/{file_id}/inspection")
def file_inspection_json(project_id: int, file_id: int, repo: Repository = Depends(get_repo)):
    """Structured metadata for a file: upload metadata plus every stored inspection."""
    require_project(repo, project_id)
    record = require_file(repo, project_id, file_id)
    return JSONResponse({"file": record, "inspections": repo.get_inspections(project_id, file_id)})


@router.post("/projects/{project_id}/files/{file_id}/inspect")
def reinspect_file(project_id: int, file_id: int, repo: Repository = Depends(get_repo),
                   storage: FileStorage = Depends(get_storage),
                   processor: FileProcessor = Depends(get_processor)):
    require_project(repo, project_id)
    record = require_file(repo, project_id, file_id)
    if not processor.supports(record["stored_name"]):
        raise HTTPException(status_code=400, detail="This file type has no inspector.")
    with _readable(storage, project_id, record) as path:
        outcomes = processor.process(record["stored_name"], path, expected_sha256=record["sha256"])
    _save_outcomes(repo, project_id, file_id, outcomes)
    return redirect(f"/projects/{project_id}/files/{file_id}")


@router.get("/projects/{project_id}/files/{file_id}/manifest-evidence")
def manifest_evidence_json(project_id: int, file_id: int, repo: Repository = Depends(get_repo)):
    """Stored manifest security evidence for an uploaded APK (evidence only, no findings)."""
    require_project(repo, project_id)
    require_file(repo, project_id, file_id)
    record = repo.get_inspection(project_id, file_id, MANIFEST_EVIDENCE)
    if record is None:
        raise HTTPException(status_code=404, detail="No manifest evidence for this file.")
    return JSONResponse(record)


@router.post("/projects/{project_id}/files/{file_id}/manifest-evidence")
def run_manifest_evidence(project_id: int, file_id: int, repo: Repository = Depends(get_repo),
                          storage: FileStorage = Depends(get_storage),
                          processor: FileProcessor = Depends(get_processor)):
    """(Re)run the read-only manifest evidence inspection on an already-uploaded APK."""
    require_project(repo, project_id)
    record = require_file(repo, project_id, file_id)
    inspector = processor.get(record["stored_name"], MANIFEST_EVIDENCE)
    if inspector is None:
        raise HTTPException(status_code=400, detail="Manifest evidence is only available for APK files.")
    with _readable(storage, project_id, record) as path:
        outcome = processor.run_one(inspector, path, expected_sha256=record["sha256"])
    _save_outcomes(repo, project_id, file_id, [outcome])
    return JSONResponse(repo.get_inspection(project_id, file_id, MANIFEST_EVIDENCE),
                        status_code=200 if outcome.status == "ok" else 422)


@router.get("/projects/{project_id}/files/{file_id}/download")
def download_file(project_id: int, file_id: int, repo: Repository = Depends(get_repo),
                  storage: FileStorage = Depends(get_storage)):
    require_project(repo, project_id)
    record = require_file(repo, project_id, file_id)
    if not storage.exists(project_id, record["stored_name"]):
        raise HTTPException(status_code=404, detail="The file is missing from storage.")
    return storage.download_response(project_id, record["stored_name"], record["original_name"])


@router.post("/projects/{project_id}/files/{file_id}/delete")
def delete_file(project_id: int, file_id: int, repo: Repository = Depends(get_repo),
                storage: FileStorage = Depends(get_storage)):
    require_project(repo, project_id)
    record = require_file(repo, project_id, file_id)
    repo.delete_file(project_id, file_id)
    storage.delete(project_id, record["stored_name"])
    return redirect(f"/projects/{project_id}")
