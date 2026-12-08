"""Findings: lists by status, detail, manual verification, risk, remediation and re-testing."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from app.deps import get_repo, redirect, render, require_project
from app.principal import owner_filter
from app.services.findings import STATUS_LABELS, FindingError, FindingService

router = APIRouter(tags=["findings"])


def _svc(request: Request) -> FindingService:
    return FindingService(request.app.state.arepo)


def _finding(request: Request, project_id: int, finding_id: int) -> dict:
    require_project(get_repo(request), project_id)
    f = request.app.state.arepo.get_finding(project_id, finding_id)
    if f is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return f


def _render_detail(request: Request, project_id: int, finding_id: int, status_code: int = 200, **extra):
    project = require_project(get_repo(request), project_id)
    f = _finding(request, project_id, finding_id)
    dynamic = request.app.state.arepo.dynamic_evidence(project_id)
    return render(request, "finding_detail.html", status_code=status_code, project=project, tab="findings",
                  f=f, dynamic=dynamic, status_labels=STATUS_LABELS, **extra)


SEVERITY_LABELS = {"high": "High", "medium": "Medium", "low": "Low"}
CONFIDENCE_LABELS = {"high": "High", "medium": "Medium", "low": "Low"}
RETEST_LABELS = {"fixed": "Fixed", "not_fixed": "Not Fixed"}


def _filters(severity, confidence, rule, q, retest) -> dict:
    """Validated explorer filters. Unknown values are ignored rather than trusted."""
    return {"severity": severity if severity in SEVERITY_LABELS else None,
            "confidence": confidence if confidence in CONFIDENCE_LABELS else None,
            "rule": (rule or "").strip()[:80] or None,
            "q": (q or "").strip()[:200] or None,
            "retest": retest if retest in RETEST_LABELS else None}


def apply_filters(items: list[dict], flt: dict) -> list[dict]:
    out = []
    needle = (flt["q"] or "").lower()
    for f in items:
        if flt["severity"] and f["severity"] != flt["severity"]:
            continue
        if flt["confidence"] and f["confidence"] != flt["confidence"]:
            continue
        if flt["rule"] and f["rule_id"] != flt["rule"]:
            continue
        if flt["retest"] and f.get("retest_result") != flt["retest"]:
            continue
        if needle:
            hay = " ".join(str(f.get(k) or "") for k in ("title", "affected_component", "rule_id", "description",
                                                          "masvs_ids", "mastg_ids")).lower()
            if needle not in hay and needle != f"f-{f['id']}":
                continue
        out.append(f)
    return out


def _explorer_context(flt: dict, items: list[dict]) -> dict:
    return {"filters": flt, "severity_labels": SEVERITY_LABELS, "confidence_labels": CONFIDENCE_LABELS,
            "retest_labels": RETEST_LABELS, "rule_ids": sorted({f["rule_id"] for f in items}),
            "filtered": any(flt.values())}


@router.get("/projects/{project_id}/findings")
def list_findings(request: Request, project_id: int, status: str | None = None, severity: str | None = None,
                  confidence: str | None = None, rule: str | None = None, q: str | None = None,
                  retest: str | None = None):
    project = require_project(get_repo(request), project_id)
    arepo = request.app.state.arepo
    active = status if status in STATUS_LABELS else None
    flt = _filters(severity, confidence, rule, q, retest)
    base = arepo.list_findings(project_id, active)
    return render(request, "findings.html", project=project, tab="findings", status_labels=STATUS_LABELS,
                  findings=apply_filters(base, flt), counts=arepo.finding_counts(project_id),
                  active_status=active, **_explorer_context(flt, base))


@router.get("/findings")
def explorer(request: Request, status: str | None = None, severity: str | None = None,
             confidence: str | None = None, rule: str | None = None, q: str | None = None,
             retest: str | None = None, project: str | None = None):
    """Vulnerability Explorer across every assessment the signed-in user owns (all, in local mode)."""
    repo, arepo = get_repo(request), request.app.state.arepo
    projects = repo.list_projects(None, owner_id=owner_filter())
    names = {p["id"]: p["name"] for p in projects}
    active = status if status in STATUS_LABELS else None
    project_id = int(project) if project and project.isdigit() and int(project) in names else None
    flt = _filters(severity, confidence, rule, q, retest)
    base, counts = [], {s: 0 for s in STATUS_LABELS}
    for p in projects:
        if project_id is not None and p["id"] != project_id:
            continue
        for f in arepo.list_findings(p["id"]):
            counts[f["status"]] = counts.get(f["status"], 0) + 1
            if active is None or f["status"] == active:
                base.append({**f, "project_name": p["name"]})
    order = {"high": 0, "medium": 1, "low": 2}
    base.sort(key=lambda f: (order.get(f["severity"], 3), order.get(f["confidence"], 3), f["project_id"], f["id"]))
    return render(request, "findings_all.html", nav="explorer", status_labels=STATUS_LABELS,
                  findings=apply_filters(base, flt), counts=counts, active_status=active,
                  projects=projects, active_project=project_id, **_explorer_context(flt, base))


@router.get("/projects/{project_id}/findings.json")
def findings_json(request: Request, project_id: int, status: str | None = None):
    require_project(get_repo(request), project_id)
    return JSONResponse({"findings": request.app.state.arepo.list_findings(
        project_id, status if status in STATUS_LABELS else None)})


@router.get("/projects/{project_id}/findings/{finding_id}")
def finding_detail(request: Request, project_id: int, finding_id: int, msg: str | None = None):
    return _render_detail(request, project_id, finding_id, msg=msg)


@router.get("/projects/{project_id}/findings/{finding_id}/json")
def finding_json(request: Request, project_id: int, finding_id: int):
    return JSONResponse(_finding(request, project_id, finding_id))


async def _form(request: Request) -> tuple[dict, list[int]]:
    form = await request.form()
    ids = []
    for raw in form.getlist("dynamic_ids"):
        try:
            ids.append(int(raw))
        except (TypeError, ValueError):
            raise FindingError("Invalid dynamic evidence reference.")
    return {k: str(v) for k, v in form.items() if k != "dynamic_ids"}, ids


ACTIONS = {
    "verify": lambda s, p, f, d, ids: s.verify(p, f, d.get("notes", ""), d.get("supporting_text", ""), ids),
    "false-positive": lambda s, p, f, d, ids: s.mark_false_positive(p, f, d.get("notes", ""),
                                                                  d.get("supporting_text", ""), ids),
    "reopen": lambda s, p, f, d, ids: s.reopen(p, f, d.get("notes", "")),
    "evidence": lambda s, p, f, d, ids: s.add_evidence(p, f, d.get("supporting_text", ""), ids),
    "severity": lambda s, p, f, d, ids: s.assess_risk(p, f, d.get("severity", ""), d.get("rationale", ""),
                                                     d.get("impact")),
    "remediation-note": lambda s, p, f, d, ids: s.add_remediation_note(p, f, d.get("notes", "")),
    "remediated": lambda s, p, f, d, ids: s.mark_remediated(p, f, d.get("notes", "")),
    "retest": lambda s, p, f, d, ids: s.add_retest(p, f, d.get("result", ""), d.get("notes", ""),
                                                  d.get("evidence_text", ""), ids),
}


ACTION_MESSAGES = {"verify": "Finding marked Verified.", "false-positive": "Finding marked False Positive.",
                   "reopen": "Finding re-opened as Candidate.", "evidence": "Supporting evidence added.",
                   "severity": "Severity saved.", "remediation-note": "Remediation note added.",
                   "remediated": "Finding marked Remediated.", "retest": "Re-test recorded."}


@router.post("/projects/{project_id}/findings/{finding_id}/{action}")
async def finding_action(request: Request, project_id: int, finding_id: int, action: str):
    if action not in ACTIONS:
        raise HTTPException(status_code=404, detail="Unknown action.")
    _finding(request, project_id, finding_id)
    try:
        data, ids = await _form(request)
        ACTIONS[action](_svc(request), project_id, finding_id, data, ids)
    except FindingError as exc:
        return _render_detail(request, project_id, finding_id, status_code=400, error=str(exc))
    return redirect(f"/projects/{project_id}/findings/{finding_id}?msg=" + ACTION_MESSAGES[action])
