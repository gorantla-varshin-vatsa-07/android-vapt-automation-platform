"""Assessment workspace pages: pipeline overview, evidence, static analysis, dynamic import, reports."""
from __future__ import annotations

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.datastructures import UploadFile

from app.analysis.webview import webview_evidence
from app.principal import owner_filter
from app.deps import apk_overview, get_repo, get_storage, redirect, render, require_project
from app.rules.registry import default_registry
from app.services import rule_engine, workflow
from app.services.dynamic_evidence import CATEGORIES, EvidenceImportError, import_evidence
from app.services.reporting import generate_report

router = APIRouter(tags=["assessment"])
CRYPTO_CLASSES = {"Cipher", "MessageDigest", "SecretKeySpec", "IvParameterSpec", "GCMParameterSpec", "KeyGenerator",
                  "KeyPairGenerator", "Signature", "SecureRandom", "PBEKeySpec", "Mac", "SecretKeyFactory", "KeyStore"}


def _arepo(request: Request):
    return request.app.state.arepo


def _apk_overview(request: Request, project_id: int) -> list[dict]:
    return apk_overview(request, project_id)


@router.get("/projects/{project_id}/assessment")
def assessment(request: Request, project_id: int, msg: str | None = None):
    repo, arepo = get_repo(request), _arepo(request)
    project = require_project(repo, project_id)
    return render(request, "assessment.html", project=project, tab="overview",
                  stages=workflow.pipeline(repo, arepo, project_id), apks=_apk_overview(request, project_id),
                  counts=arepo.finding_counts(project_id), last_run=arepo.last_rule_run(project_id),
                  wf=arepo.workflow(project_id), reports=arepo.list_reports(project_id), msg=msg,
                  rules=default_registry().all())


RETURN_TARGETS = {"overview": "/assessment", "apk": "", "evidence": "/evidence?view=dynamic",
                  "reports": "/reports"}


def _back(project_id: int, return_to: str, msg: str | None = None) -> str:
    """Where a form returns after a POST. Only known in-app pages; never a client-supplied URL.
    Messages are fixed server text; RedirectResponse percent-encodes the URL."""
    path = f"/projects/{project_id}" + RETURN_TARGETS.get(return_to, "/assessment")
    if msg:
        path += ("&" if "?" in path else "?") + "msg=" + msg
    return path


@router.post("/projects/{project_id}/static-analysis")
def run_static(request: Request, project_id: int, return_to: str = Form("overview")):
    repo, arepo = get_repo(request), _arepo(request)
    require_project(repo, project_id)
    summary = rule_engine.run_static_analysis(repo, arepo, get_storage(request), project_id)
    msg = (f"Static analysis complete: {summary['created']} new candidate finding(s), "
           f"{summary['duplicates']} already recorded, {summary['suppressed']} signal(s) suppressed.")
    if summary["extraction"]["failed"]:
        msg += f" {len(summary['extraction']['failed'])} file(s) could not be analysed."
    if return_to == "overview":
        return redirect(f"/projects/{project_id}/assessment?msg={msg}")
    return redirect(_back(project_id, return_to, msg))


@router.post("/projects/{project_id}/rules/evaluate")
def evaluate_only(request: Request, project_id: int, return_to: str = Form("overview")):
    """Re-evaluate rules against stored evidence (for example after importing dynamic evidence)."""
    repo, arepo = get_repo(request), _arepo(request)
    require_project(repo, project_id)
    summary = rule_engine.run_rules(repo, arepo, project_id)
    msg = f"Rules evaluated: {summary['created']} new candidate(s), {summary['duplicates']} already recorded."
    if return_to == "overview":
        return redirect(f"/projects/{project_id}/assessment?msg={msg}")
    return redirect(_back(project_id, return_to, msg))


@router.get("/projects/{project_id}/rule-runs/latest")
def latest_run(request: Request, project_id: int):
    require_project(get_repo(request), project_id)
    run = _arepo(request).last_rule_run(project_id)
    if run is None:
        raise HTTPException(status_code=404, detail="No rule evaluation has run for this assessment.")
    return JSONResponse(run)


@router.post("/projects/{project_id}/workflow/dynamic")
def set_dynamic(request: Request, project_id: int, status: str = Form(""), return_to: str = Form("overview")):
    repo, arepo = get_repo(request), _arepo(request)
    require_project(repo, project_id)
    if status not in ("pending", "complete"):
        raise HTTPException(status_code=400, detail="Dynamic status must be pending or complete.")
    from app.models import utcnow
    arepo.set_workflow(project_id, dynamic_status=status,
                       dynamic_completed_at=utcnow() if status == "complete" else None)
    if return_to == "overview":
        return redirect(f"/projects/{project_id}/assessment")
    return redirect(_back(project_id, return_to, "Dynamic testing marked " + status + "."))


@router.post("/projects/{project_id}/workflow/authorization")
def set_authorization(request: Request, project_id: int, statement: str = Form(""),
                      return_to: str = Form("overview")):
    repo, arepo = get_repo(request), _arepo(request)
    require_project(repo, project_id)
    if len(statement) > 5000:
        raise HTTPException(status_code=400, detail="Authorization statement is too long.")
    arepo.set_workflow(project_id, authorization_statement=statement.strip())
    if return_to == "overview":
        return redirect(f"/projects/{project_id}/assessment?msg=Authorization statement saved.")
    return redirect(_back(project_id, return_to, "Authorization statement saved."))


EVIDENCE_VIEWS = {"static": "evidence", "dynamic": "dynamic"}


def _render_evidence(request: Request, project_id: int, status_code: int = 200, view: str | None = None, **extra):
    repo, arepo = get_repo(request), _arepo(request)
    project = require_project(repo, project_id)
    static = arepo.static_evidence(project_id)
    code_views = []
    for s in static:
        data = s.get("data") or {}
        calls = data.get("calls", [])
        crypto = [c for c in calls if c.get("name", "").split(".")[0] in CRYPTO_CLASSES
                  and c.get("method_name") in ("getInstance", "<init>", "init", "initialize", "setSeed")]
        code_views.append({"row": s, "stats": data.get("stats", {}), "warnings": data.get("warnings", []),
                           "webview": webview_evidence(data, data.get("package_name")) if data else None,
                           "crypto": crypto[:100]})
    view = view if view in EVIDENCE_VIEWS else None   # None = both sections (original page)
    findings = {f["id"]: f for f in arepo.list_findings(project_id)}
    return render(request, "evidence.html", status_code=status_code, project=project,
                  tab=EVIDENCE_VIEWS.get(view, "evidence"), view=view,
                  apks=_apk_overview(request, project_id), code_views=code_views, wf=arepo.workflow(project_id),
                  dynamic=arepo.dynamic_evidence(project_id), categories=CATEGORIES, finding_map=findings, **extra)


@router.get("/projects/{project_id}/evidence")
def evidence_page(request: Request, project_id: int, view: str | None = None, msg: str | None = None):
    return _render_evidence(request, project_id, view=view, msg=msg)


@router.post("/projects/{project_id}/dynamic-evidence")
async def import_dynamic(request: Request, project_id: int):
    repo, arepo = get_repo(request), _arepo(request)
    require_project(repo, project_id)
    try:
        form = await request.form()
    except Exception:
        return _render_evidence(request, project_id, view="dynamic", status_code=400, import_error="The upload could not be read.")
    raw: bytes | str | None = None
    upload = form.get("file")
    if isinstance(upload, UploadFile) and upload.filename:
        raw = await upload.read(2 * 1024 * 1024 + 1)
        await upload.close()
    elif (form.get("json_text") or "").strip():
        raw = str(form.get("json_text"))
    if raw is None:
        return _render_evidence(request, project_id, view="dynamic", status_code=400, import_error="Provide a JSON file or paste JSON evidence.")
    try:
        result = import_evidence(arepo, project_id, raw, set(default_registry().rules))
    except EvidenceImportError as exc:
        return _render_evidence(request, project_id, view="dynamic", status_code=400, import_error=str(exc))
    if "application/json" in request.headers.get("accept", ""):
        return JSONResponse(result)
    return _render_evidence(request, project_id, view="dynamic", import_result=result)


@router.get("/projects/{project_id}/dynamic-evidence")
def dynamic_json(request: Request, project_id: int):
    require_project(get_repo(request), project_id)
    return JSONResponse({"evidence": _arepo(request).dynamic_evidence(project_id)})


@router.get("/projects/{project_id}/files/{file_id}/webview-evidence")
def webview_json(request: Request, project_id: int, file_id: int):
    repo, arepo = get_repo(request), _arepo(request)
    require_project(repo, project_id)
    for s in arepo.static_evidence(project_id):
        if s["file_id"] == file_id and s["status"] == "ok":
            data = s["data"]
            wv = webview_evidence(data, data.get("package_name"))
            return JSONResponse({"file_id": file_id, "calls": wv["calls"], "urls": wv["urls"]})
    raise HTTPException(status_code=404, detail="No static code evidence for this file. Run static analysis first.")


CONFIRMED_STATUSES = ("verified", "remediated", "retested")


def report_readiness(repo, arepo, project_id: int) -> dict:
    """What the next report would contain, from stored records only."""
    findings = arepo.list_findings(project_id)
    confirmed = [f for f in findings if f["status"] in CONFIRMED_STATUSES]
    return {"confirmed": confirmed,
            "candidates": sum(1 for f in findings if f["status"] == "candidate"),
            "false_positives": sum(1 for f in findings if f["status"] == "false_positive"),
            "unreviewed_severity": [f for f in confirmed if not f["severity_reviewed"]],
            "stages": workflow.pipeline(repo, arepo, project_id)}


@router.get("/projects/{project_id}/reports")
def reports_page(request: Request, project_id: int, msg: str | None = None):
    """Report Generator for one assessment. Generation itself is the existing POST to this path."""
    repo, arepo = get_repo(request), _arepo(request)
    project = require_project(repo, project_id)
    return render(request, "reports.html", project=project, tab="reports", msg=msg,
                  reports=arepo.list_reports(project_id), wf=arepo.workflow(project_id),
                  ready=report_readiness(repo, arepo, project_id))


@router.get("/reports")
def reports_overview(request: Request):
    """Report Generator: choose an assessment. Lists the signed-in user's assessments only."""
    repo, arepo = get_repo(request), _arepo(request)
    rows = []
    for p in repo.list_projects(None, owner_id=owner_filter()):
        reports = arepo.list_reports(p["id"])
        counts = arepo.finding_counts(p["id"])
        rows.append({**p, "latest": reports[0] if reports else None, "report_count": len(reports),
                     "confirmed": sum(counts[s] for s in CONFIRMED_STATUSES), "candidates": counts["candidate"]})
    return render(request, "reports_all.html", nav="reports", rows=rows)


@router.post("/projects/{project_id}/reports")
def create_report(request: Request, project_id: int, return_to: str = Form("overview")):
    repo, arepo = get_repo(request), _arepo(request)
    require_project(repo, project_id)
    result = generate_report(repo, arepo, request.app.state.settings.reports_dir, project_id,
                             report_store=request.app.state.report_store)
    msg = f"Report generated ({result['findings']} confirmed finding(s))."
    if return_to == "overview":
        return redirect(f"/projects/{project_id}/assessment?msg={msg}")
    return redirect(_back(project_id, return_to, msg))


@router.get("/projects/{project_id}/reports/{report_id}")
def download_report(request: Request, project_id: int, report_id: int):
    repo, arepo = get_repo(request), _arepo(request)
    require_project(repo, project_id)
    rep = arepo.get_report(project_id, report_id)
    if rep is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    return request.app.state.report_store.download_response(project_id, rep["filename"])
