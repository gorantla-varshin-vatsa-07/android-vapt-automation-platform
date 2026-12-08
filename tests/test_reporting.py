"""Phase 14: ReportLab PDF generated only from stored data."""
import io
import re

from pypdf import PdfReader

from app.services.reporting import METHODOLOGY, SECTIONS
from tests.apk_builder import build_apk, default_manifest
from tests.conftest import make_project
from tests.helpers import by_rule, findings, post, run_static, setup_assessment


def pdf_text(client, pid) -> str:
    r = client.post(f"/projects/{pid}/reports", follow_redirects=False)
    assert r.status_code == 303
    page = client.get(f"/projects/{pid}/assessment").text
    rid = re.search(rf"/projects/{pid}/reports/(\d+)", page).group(1)
    resp = client.get(f"/projects/{pid}/reports/{rid}")
    assert resp.status_code == 200 and resp.headers["content-type"] == "application/pdf"
    assert resp.content.startswith(b"%PDF")
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(resp.content)).pages)


def normalise(t: str) -> str:
    return re.sub(r"\s+", " ", t)


def test_report_contains_required_sections_and_only_confirmed_findings(client):
    pid, _ = setup_assessment(client, build_apk(default_manifest(app_attrs={"debuggable": True, "allowBackup": True})))
    run_static(client, pid)
    items = findings(client, pid)
    dbg = by_rule(items, "DEBUGGABLE")[0]
    backup = by_rule(items, "BACKUP_ENABLED")[0]
    perm = by_rule(items, "PERMISSION_REVIEW")[0]
    post(client, pid, dbg["id"], "verify", notes="run-as works on device")
    post(client, pid, dbg["id"], "severity", severity="high", rationale="Full data access with ADB")
    post(client, pid, dbg["id"], "remediated", notes="debuggable removed")
    post(client, pid, dbg["id"], "retest", result="fixed", notes="run-as now fails")
    post(client, pid, backup["id"], "false-positive", notes="No sensitive data stored")
    text = normalise(pdf_text(client, pid))
    for i, name in enumerate(SECTIONS, 1):
        assert f"{i}. {name}" in text, name
    for i, (phase, _) in enumerate(METHODOLOGY, 1):
        assert f"8.{i} {phase}" in text
    assert "Application is debuggable" in text and "com.example.demo" in text
    assert "MASVS-RESILIENCE-4" in text and "MASTG-TEST-0226" in text
    assert "Fixed" in text and "run-as now fails" in text
    assert "Application data backup is enabled" not in text   # false positive is not reported
    assert perm["title"] not in text                            # unreviewed candidate is not reported
    assert not re.search(r"CVSS(?:v?\d(?:\.\d)?)?\s*(?:base\s*)?score\s*[:=]?\s*\d", text, re.I)  # no score computed
    assert "No CVSS score is calculated" in text
    assert "1 High, 0 Medium and 0 Low" in text


def test_report_for_assessment_without_findings(client):
    pid = make_project(client, "Empty")
    text = normalise(pdf_text(client, pid))
    assert "No confirmed findings" in text and "20. References" in text


def test_report_records_are_stored(client):
    pid, _ = setup_assessment(client)
    client.post(f"/projects/{pid}/reports")
    client.post(f"/projects/{pid}/reports")
    page = client.get(f"/projects/{pid}/assessment").text
    assert len(set(re.findall(rf"/projects/{pid}/reports/(\d+)", page))) == 2


def test_missing_report_404(client):
    pid = make_project(client)
    assert client.get(f"/projects/{pid}/reports/42").status_code == 404
