"""UI redesign: new read-only pages, filters, feedback messages and honest empty states.

Every figure shown must come from stored records, so the tests compare what pages show with the
JSON APIs and the repositories.
"""
import html
import json
import re
from pathlib import Path

import pytest

from tests.conftest import REAL_APK, make_project, only_file_id, upload
from tests.helpers import by_rule, findings, post, run_static, setup_assessment

APP_DIR = Path(__file__).resolve().parent.parent / "app"


@pytest.fixture
def assessed(big_client):
    """A real Binary Eye assessment with one verified (Medium) and one false-positive finding."""
    c = big_client
    pid, fid = setup_assessment(c, REAL_APK.read_bytes(), "binaryeye.apk")
    run_static(c, pid)
    items = findings(c, pid)
    ct = by_rule(items, "CLEARTEXT_TRAFFIC")[0]
    post(c, pid, ct["id"], "verify", notes="confirmed in manifest")
    post(c, pid, ct["id"], "severity", severity="medium", rationale="user-configured URLs only")
    fp = [f for f in items if f["id"] != ct["id"]][0]
    post(c, pid, fp["id"], "false-positive", notes="not reachable")
    return c, pid, fid, ct["id"], fp["id"]


def rows(html: str, pid: int) -> set[int]:
    return {int(x) for x in re.findall(rf'href="/projects/{pid}/findings/(\d+)"', html)}


# ---- dashboard -------------------------------------------------------------------------------------
def test_dashboard_empty_state_has_no_fabricated_numbers(client):
    page = client.get("/").text
    assert "No projects yet" in page and "New assessment" in page
    values = re.findall(r'<span class="value">(\d+)</span>', page)
    assert values and set(values) == {"0"}


def test_dashboard_metrics_match_stored_findings(assessed):
    c, pid, *_ = assessed
    stored = findings(c, pid)
    page = c.get("/").text
    values = [int(v) for v in re.findall(r'<span class="value">(\d+)</span>', page)]
    candidates = sum(1 for f in stored if f["status"] == "candidate")
    verified_medium = sum(1 for f in stored if f["status"] == "verified" and f["severity"] == "medium")
    assert values[0] == 1                       # assessments
    assert values[1] == candidates              # candidates to review
    assert values[3] == verified_medium == 1    # verified medium
    assert "de.markusfisch.android.binaryeye" in page   # application column from stored metadata


# ---- APK Analysis -----------------------------------------------------------------------------------
def test_apk_analysis_page_shows_metadata_hash_and_results(assessed):
    c, pid, fid, ct, _ = assessed
    page = c.get(f"/projects/{pid}").text
    assert "Upload APK" in page and 'data-validate="upload"' in page
    assert "428c26249c706bd79610d03a1a985dcc0efd9dd5469fc9be92c703459a4d5f93" in page   # full SHA-256
    assert "Analysis results" in page and f"/projects/{pid}/findings/{ct}" in page
    assert page.count(f"/projects/{pid}/files/{fid}/download") == 1                     # one download link per file


def test_upload_and_status_changes_give_success_feedback(big_client):
    pid = make_project(big_client)
    r = upload(big_client, pid, "binaryeye.apk", REAL_APK.read_bytes())
    assert r.status_code == 303 and "msg=" in r.headers["location"]
    assert "Uploaded binaryeye.apk" in big_client.get(r.headers["location"]).text
    r = big_client.post(f"/projects/{pid}/status", data={"status": "in_progress"}, follow_redirects=True)
    assert "Status changed to In progress." in r.text


def test_static_analysis_returns_to_the_page_it_was_started_from(big_client):
    pid, _ = setup_assessment(big_client, REAL_APK.read_bytes(), "binaryeye.apk")
    r = big_client.post(f"/projects/{pid}/static-analysis", data={"return_to": "apk"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith(f"/projects/{pid}?msg=")
    assert "Static analysis complete" in big_client.get(r.headers["location"]).text


@pytest.mark.parametrize("target", ["https://evil.example/", "//evil.example", "../../etc", "unknown"])
def test_return_targets_are_whitelisted(big_client, target):
    pid = make_project(big_client)
    r = big_client.post(f"/projects/{pid}/static-analysis", data={"return_to": target}, follow_redirects=False)
    assert r.headers["location"].startswith(f"/projects/{pid}/assessment")


def test_no_static_analysis_button_without_an_apk(client):
    pid = make_project(client)
    page = client.get(f"/projects/{pid}").text
    assert "Not available yet." in page and "Run static analysis" not in page



def test_every_delete_form_asks_for_confirmation(client):
    """Stage 3: note and manual-result deletes had no confirmation (pre-existing gap)."""
    pid = make_project(client)
    client.post(f"/projects/{pid}/notes", data={"body": "temporary"})
    client.post(f"/projects/{pid}/results", data={"title": "Manual", "category": "network",
                                                   "severity": "low", "detail": "d"})
    page = client.get(f"/projects/{pid}").text
    deletes = re.findall(r'<form[^>]*action="[^"]*/delete"[^>]*>', page)
    assert len(deletes) >= 3
    assert all("data-confirm=" in form for form in deletes)

# ---- Dynamic Analysis ---------------------------------------------------------------------------------
def test_dynamic_view_separates_evidence_from_findings(assessed):
    c, pid, _, ct, _ = assessed
    doc = json.dumps([{"timestamp": "2026-10-12T10:00:00Z", "source_tool": "logcat", "category": "logcat",
                       "event_type": "log_line", "data": "D/X: password=hunter2", "finding_id": ct},
                      {"timestamp": "2026-10-12T10:01:00Z", "source_tool": "burp", "category": "network_traffic",
                       "event_type": "http_request", "data": "GET http://example.org/"}])
    r = c.post(f"/projects/{pid}/dynamic-evidence", data={"json_text": doc})
    assert r.status_code == 200 and "Imported 2 observation" in r.text
    page = c.get(f"/projects/{pid}/evidence?view=dynamic").text
    assert "Imported observations are evidence, not findings" in page
    assert "Evidence only" in page and f"F-{ct}" in page and "hunter2" not in page
    assert "Manifest security evidence" not in page            # dynamic view only
    static = c.get(f"/projects/{pid}/evidence?view=static").text
    assert "Manifest security evidence" in static and "Import dynamic evidence" not in static
    both = c.get(f"/projects/{pid}/evidence").text              # original page keeps both sections
    assert "Manifest security evidence" in both and "Import dynamic evidence" in both


def test_dynamic_status_toggle_returns_to_dynamic_view(client):
    pid = make_project(client)
    r = client.post(f"/projects/{pid}/workflow/dynamic", data={"status": "complete", "return_to": "evidence"},
                    follow_redirects=False)
    assert r.headers["location"].startswith(f"/projects/{pid}/evidence?view=dynamic")
    assert "Complete" in client.get(r.headers["location"]).text


# ---- Vulnerability Explorer ------------------------------------------------------------------------------
def test_explorer_lists_findings_across_assessments(assessed):
    c, pid, *_ = assessed
    other = make_project(c, "Second app")
    page = c.get("/findings").text
    assert rows(page, pid) == {f["id"] for f in findings(c, pid)}
    assert "Second app" in page          # in the assessment filter


@pytest.mark.parametrize("query, check", [
    ("severity=medium", lambda f: f["severity"] == "medium"),
    ("status=candidate", lambda f: f["status"] == "candidate"),
    ("confidence=high", lambda f: f["confidence"] == "high"),
    ("rule=EXPORTED_COMPONENT", lambda f: f["rule_id"] == "EXPORTED_COMPONENT"),
    ("q=cleartext", lambda f: "cleartext" in f["title"].lower()),
    ("status=verified&severity=medium", lambda f: f["status"] == "verified" and f["severity"] == "medium"),
])
def test_explorer_filters(assessed, query, check):
    c, pid, *_ = assessed
    expected = {f["id"] for f in findings(c, pid) if check(f)}
    assert expected
    assert rows(c.get(f"/findings?{query}").text, pid) == expected
    assert rows(c.get(f"/projects/{pid}/findings?{query}").text, pid) == expected


def test_explorer_ignores_invalid_filter_values(assessed):
    c, pid, *_ = assessed
    everything = {f["id"] for f in findings(c, pid)}
    assert rows(c.get("/findings?severity=critical&confidence=x&retest=maybe&project=abc").text, pid) == everything


def test_explorer_empty_state_without_assessments(client):
    assert "No assessments yet." in client.get("/findings").text


def test_explorer_empty_state_for_filters(assessed):
    c, pid, *_ = assessed
    assert "No findings match these filters." in c.get("/findings?q=zzz-not-present").text


def test_explorer_rows_show_impact_and_remediation(assessed):
    c, pid, _, ct, _ = assessed
    f = c.get(f"/projects/{pid}/findings/{ct}/json").json()
    page = c.get("/findings?q=cleartext").text
    for text in (f["impact"], f["remediation"], f["affected_component"]):
        assert text in html.unescape(page)


def test_finding_actions_confirm_success(assessed):
    c, pid, _, ct, _ = assessed
    r = post(c, pid, ct, "remediation-note", notes="Disable cleartext in the network security config")
    assert r.status_code == 303 and "msg=" in r.headers["location"]
    assert "Remediation note added." in c.get(r.headers["location"]).text


# ---- Report Generator --------------------------------------------------------------------------------------
def test_report_generator_pages_and_generation(assessed):
    c, pid, *_ = assessed
    overview = c.get("/reports").text
    assert f'href="/projects/{pid}/reports"' in overview and "None yet" in overview
    page = c.get(f"/projects/{pid}/reports").text
    assert "1</strong> will be included" in page and "No reports generated yet." in page
    assert f'action="/projects/{pid}/reports"' in page        # the existing POST route
    r = c.post(f"/projects/{pid}/reports", data={"return_to": "reports"}, follow_redirects=False)
    assert r.headers["location"].startswith(f"/projects/{pid}/reports?msg=")
    page = c.get(r.headers["location"]).text
    assert "Report generated (1 confirmed finding(s))." in page
    (rid,) = set(re.findall(rf"/projects/{pid}/reports/(\d+)", page))
    pdf = c.get(f"/projects/{pid}/reports/{rid}")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")


def test_report_generator_empty_state(client):
    assert "No assessments yet." in client.get("/reports").text


def test_report_page_for_unknown_assessment_is_404(client):
    assert client.get("/projects/999/reports").status_code == 404


# ---- Rules & Checks -------------------------------------------------------------------------------------------
def test_rules_page_lists_the_real_catalog(client):
    catalog = json.loads((APP_DIR / "rules/catalog.json").read_text())
    page = client.get("/rules").text
    for rule in catalog["rules"]:
        assert rule["id"] in page and rule["title"] in page
    assert f"catalog {catalog['catalog_version']}" in page
    assert f"{len(catalog['rules'])} versioned detection rules" in page


def test_rules_category_filter(client):
    page = client.get("/rules?category=crypto").text
    assert "ECB_MODE" in page and "DEBUGGABLE" not in page
    assert "DEBUGGABLE" in client.get("/rules?category=unknown").text


def test_rules_page_does_not_run_rules(client):
    pid = make_project(client)
    client.get("/rules")
    assert client.get(f"/projects/{pid}/rule-runs/latest").status_code == 404


# ---- front-end hygiene --------------------------------------------------------------------------------------------
def test_templates_have_no_inline_scripts_or_handlers():
    for path in (APP_DIR / "templates").glob("*.html"):
        text = path.read_text()
        for tag in re.findall(r"<script[^>]*>", text):
            assert "src=" in tag or 'type="application/json"' in tag, (path.name, tag)
        assert not re.search(r"\son(click|submit|load|change)=", text), path.name
        assert "javascript:" not in text, path.name


def test_palette_and_assets_are_served(client):
    css = client.get("/static/style.css").text
    for colour in ("#262B2B", "#E8E6E1", "#F7F6F2", "#52766C", "#C49A52", "#A94D4D"):
        assert colour in css
    assert client.get("/static/icons.svg").status_code == 200
    assert client.get("/static/app.js").status_code == 200


def test_navigation_links_resolve(assessed):
    c, pid, fid, ct, _ = assessed
    for url in ("/", "/findings", "/reports", "/rules", "/projects/new", f"/projects/{pid}/assessment",
                f"/projects/{pid}", f"/projects/{pid}/evidence?view=static", f"/projects/{pid}/evidence?view=dynamic",
                f"/projects/{pid}/findings", f"/projects/{pid}/findings/{ct}", f"/projects/{pid}/reports",
                f"/projects/{pid}/files/{fid}"):
        r = c.get(url)
        assert r.status_code == 200, url
        for link in set(re.findall(r'href="(/[^"#?]*)', r.text)):
            if link.startswith("/static/") or link.endswith("/download") or re.search(r"/reports/\d+$", link):
                continue
            assert c.get(link).status_code == 200, (url, link)
