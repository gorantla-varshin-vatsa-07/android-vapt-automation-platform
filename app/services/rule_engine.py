"""Central rule evaluation service.

1. Loads assessment evidence (APK metadata, manifest evidence, code evidence, dynamic evidence).
2. Loads the registered rules.
3. Evaluates applicable rules (rules whose evidence requirements are missing are skipped).
4. Stores *candidate* findings, de-duplicated by a stable fingerprint, with their
   evidence, rule version, confidence, affected component and OWASP mapping.

Detection logic lives in ``app.rules``; this module only orchestrates.
"""
from __future__ import annotations

from typing import Any

from app.assessment_repository import AssessmentRepository
from app.models import utcnow
from app.repository import Repository
from app.rules import AnalysisTarget, CandidateFinding, EvaluationContext, Suppression
from app.rules.registry import RuleRegistry, default_registry
from app.services.code_evidence import (
    EXTRACTOR_NAME, EXTRACTOR_VERSION, CodeEvidenceError, extract_code_evidence,
)
from app.services.storage import FileStorage  # or any backend with the same interface


def extract_static_evidence(repo: Repository, arepo: AssessmentRepository, storage: FileStorage,
                            project_id: int) -> dict[str, Any]:
    """Extract code evidence for every uploaded APK / source file (read-only)."""
    done, failed = 0, []
    for f in repo.list_files(project_id):
        try:
            # Local mode reads the stored file in place; cloud mode downloads it from private
            # Cloud Storage to a temporary file (SHA-256 verified) that is removed afterwards.
            with storage.local_copy(project_id, f["stored_name"], f["sha256"]) as path:
                data = extract_code_evidence(path, f["original_name"])
        except CodeEvidenceError as exc:
            arepo.save_static_evidence(project_id, f["id"], EXTRACTOR_NAME, EXTRACTOR_VERSION, "failed",
                                       None, None, str(exc))
            failed.append({"file": f["original_name"], "error": str(exc)})
            continue
        except OSError as exc:
            arepo.save_static_evidence(project_id, f["id"], EXTRACTOR_NAME, EXTRACTOR_VERSION, "failed",
                                       None, None, f"File could not be read: {exc.strerror}")
            failed.append({"file": f["original_name"], "error": "file could not be read"})
            continue
        if data is None:
            continue
        arepo.save_static_evidence(project_id, f["id"], EXTRACTOR_NAME, EXTRACTOR_VERSION, "ok",
                                   data["sha256"], data, None)
        done += 1
    return {"extracted": done, "failed": failed}


def build_context(repo: Repository, arepo: AssessmentRepository, project_id: int) -> EvaluationContext:
    targets: dict[int, AnalysisTarget] = {}
    for f in repo.list_files(project_id):
        insp = repo.get_inspections(project_id, f["id"])
        md = insp.get("apk_metadata")
        man = insp.get("manifest_security_evidence")
        t = AnalysisTarget(file_id=f["id"], file_name=f["original_name"], sha256=f["sha256"],
                           apk_metadata=md["metadata"] if md and md["status"] == "ok" else None,
                           manifest=man["metadata"] if man and man["status"] == "ok" else None)
        targets[f["id"]] = t
    for se in arepo.static_evidence(project_id):
        if se["status"] == "ok" and se["file_id"] in targets:
            targets[se["file_id"]].code = se["data"]
    ctx_targets = [t for t in targets.values() if t.apk_metadata or t.manifest or t.code]
    return EvaluationContext(project_id=project_id, targets=ctx_targets,
                             dynamic=arepo.dynamic_evidence(project_id))


def evaluate_rules(ctx: EvaluationContext, registry: RuleRegistry | None = None) -> dict[str, Any]:
    """Pure evaluation: returns candidates, suppressions, skipped rules and errors. No persistence."""
    registry = registry or default_registry()
    candidates: list[CandidateFinding] = []
    suppressed: list[Suppression] = []
    skipped: dict[str, str] = {}
    errors: dict[str, str] = {}
    evaluated: list[str] = []
    for rule in registry.all():
        ok, reason = ctx.satisfies(rule.evidence_requirements)
        if not ok:
            skipped[rule.id] = reason or "missing evidence"
            continue
        try:
            for out in rule.evaluate(rule, ctx):
                if isinstance(out, Suppression):
                    suppressed.append(out)
                elif isinstance(out, CandidateFinding):
                    if out.status != "candidate":
                        raise ValueError("rules may only produce candidate findings")
                    candidates.append(out)
            evaluated.append(rule.id)
        except Exception as exc:  # one faulty rule must not stop the others
            errors[rule.id] = f"{type(exc).__name__}: {exc}"
    return {"candidates": candidates, "suppressed": suppressed, "skipped": skipped, "errors": errors,
            "evaluated": evaluated, "catalog_version": registry.catalog_version}


def run_rules(repo: Repository, arepo: AssessmentRepository, project_id: int,
              registry: RuleRegistry | None = None) -> dict[str, Any]:
    started = utcnow()
    ctx = build_context(repo, arepo, project_id)
    result = evaluate_rules(ctx, registry)
    created, duplicates = [], 0
    seen: set[str] = set()
    for cf in result["candidates"]:
        if cf.fingerprint in seen:
            duplicates += 1
            continue
        seen.add(cf.fingerprint)
        fid = arepo.create_finding(project_id, cf, f"Created by rule {cf.rule_id} v{cf.rule_version}.")
        if fid is None:
            duplicates += 1
        else:
            created.append(fid)
            for ev in cf.evidence:
                if ev.dynamic_evidence_id:
                    arepo.link_dynamic_to_finding(ev.dynamic_evidence_id, fid)
    summary = {
        "created": len(created), "duplicates": duplicates, "evaluated": result["evaluated"],
        "skipped": result["skipped"], "errors": result["errors"],
        "suppressed": len(result["suppressed"]),
        "suppressed_examples": [{"rule": s.rule_id, "subject": s.subject, "reason": s.reason}
                                for s in result["suppressed"][:50]],
        "targets": [t.file_name for t in ctx.targets], "dynamic_items": len(ctx.dynamic),
    }
    arepo.add_rule_run(project_id, started, result["catalog_version"], summary)
    return summary


def run_static_analysis(repo: Repository, arepo: AssessmentRepository, storage: FileStorage,
                        project_id: int, registry: RuleRegistry | None = None) -> dict[str, Any]:
    extraction = extract_static_evidence(repo, arepo, storage, project_id)
    summary = run_rules(repo, arepo, project_id, registry)
    summary["extraction"] = extraction
    return summary
