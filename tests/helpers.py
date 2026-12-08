"""Shared helpers for the assessment-pipeline tests."""
from __future__ import annotations

import re
from pathlib import Path

from app.rules import AnalysisTarget, CandidateFinding, EvaluationContext, Suppression
from app.rules.registry import default_registry
from app.services.apk_inspector import inspect_apk
from app.services.code_evidence import extract_code_evidence
from app.services.manifest_evidence import inspect_manifest_security
from tests.apk_builder import build_apk
from tests.conftest import REAL_APK, make_project, only_file_id, upload


def apk_target(tmp_path: Path, data: bytes | None = None, name: str = "app.apk") -> AnalysisTarget:
    p = tmp_path / name
    p.write_bytes(data if data is not None else build_apk())
    md = inspect_apk(p).to_dict()
    return AnalysisTarget(1, name, md["sha256"], md, inspect_manifest_security(p), extract_code_evidence(p, name))


def real_target() -> AnalysisTarget:
    md = inspect_apk(REAL_APK).to_dict()
    return AnalysisTarget(1, REAL_APK.name, md["sha256"], md, inspect_manifest_security(REAL_APK),
                          extract_code_evidence(REAL_APK, REAL_APK.name))


def source_target(tmp_path: Path, source: str, name: str = "Sample.java") -> AnalysisTarget:
    p = tmp_path / name
    p.write_text(source)
    code = extract_code_evidence(p, name)
    return AnalysisTarget(1, name, code["sha256"], None, None, code)


def run_rule(rule_id: str, *targets: AnalysisTarget, dynamic: list | None = None):
    rule = default_registry().get(rule_id)
    ctx = EvaluationContext(1, list(targets), dynamic or [])
    out = list(rule.evaluate(rule, ctx))
    return ([o for o in out if isinstance(o, CandidateFinding)], [o for o in out if isinstance(o, Suppression)])


def candidates(rule_id: str, *targets, dynamic=None) -> list[CandidateFinding]:
    return run_rule(rule_id, *targets, dynamic=dynamic)[0]


def setup_assessment(client, apk_bytes: bytes | None = None, name: str = "app.apk") -> tuple[int, int]:
    pid = make_project(client, "Assessment")
    r = upload(client, pid, name, apk_bytes if apk_bytes is not None else build_apk())
    assert r.status_code == 303, r.text[:500]
    return pid, only_file_id(client, pid)


def run_static(client, pid: int) -> None:
    r = client.post(f"/projects/{pid}/static-analysis", follow_redirects=False)
    assert r.status_code == 303


def findings(client, pid: int, status: str | None = None) -> list[dict]:
    url = f"/projects/{pid}/findings.json" + (f"?status={status}" if status else "")
    return client.get(url).json()["findings"]


def by_rule(items: list[dict], rule_id: str) -> list[dict]:
    return [f for f in items if f["rule_id"] == rule_id]


def post(client, pid: int, fid: int, action: str, **data):
    return client.post(f"/projects/{pid}/findings/{fid}/{action}", data=data, follow_redirects=False)


def section_titles(text: str) -> list[str]:
    return re.findall(r"^(\d{1,2})\. (.+)$", text, re.M)
