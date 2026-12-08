"""Phase 13/15: pipeline status, pages and full integration on the real Binary Eye APK."""
import io
import json
import re

from pypdf import PdfReader

from tests.conftest import REAL_APK, make_project, upload
from tests.helpers import by_rule, findings, post, run_static


def stages(client, pid):
    page = client.get(f"/projects/{pid}/assessment").text
    return dict(re.findall(r'<li class="stage (\w+)[^"]*"[^>]*>\s*<span class="stage-name">([^<]+)</span>', page))


def names_by_state(client, pid):
    out = {}
    page = client.get(f"/projects/{pid}/assessment").text
    for state, name in re.findall(r'<li class="stage (\w+)[^"]*"[^>]*>\s*<span class="stage-name">([^<]+)</span>', page):
        out[name] = state
    return out


def test_pages_render_from_empty_state(client):
    pid = make_project(client)
    for path in ("assessment", "evidence", "findings"):
        r = client.get(f"/projects/{pid}/{path}")
        assert r.status_code == 200
    s = names_by_state(client, pid)
    assert s["Uploaded"] == "pending" and s["Dynamic Pending"] == "pending"
    assert "No findings" in client.get(f"/projects/{pid}/findings").text  # nothing fake is displayed
    assert client.get("/projects/999/assessment").status_code == 404


def test_dynamic_status_toggle(client):
    pid = make_project(client)
    client.post(f"/projects/{pid}/workflow/dynamic", data={"status": "complete"})
    assert names_by_state(client, pid)["Dynamic Complete"] == "done"
    assert client.post(f"/projects/{pid}/workflow/dynamic", data={"status": "bogus"}).status_code == 400


def test_full_workflow_with_binary_eye(big_client):
    c = big_client
    pid = make_project(c, "Binary Eye 1.75.4")
    assert upload(c, pid, REAL_APK.name, REAL_APK.read_bytes()).status_code == 303
    s = names_by_state(c, pid)
    assert s["Uploaded"] == "done" and s["Information Gathered"] == "done" and s["Static Complete"] == "pending"
    page = c.get(f"/projects/{pid}/assessment").text
    assert "Binary Eye" in page and "de.markusfisch.android.binaryeye" in page

    run_static(c, pid)
    assert names_by_state(c, pid)["Static Complete"] == "done"
    ev = c.get(f"/projects/{pid}/evidence").text
    assert "app.uses_cleartext_traffic" in ev and "MessageDigest.getInstance" in ev

    c.post(f"/projects/{pid}/dynamic-evidence", data={"json_text": json.dumps({"evidence": [{
        "timestamp": "2026-10-08T11:00:00Z", "source_tool": "logcat", "category": "logcat", "event_type": "log_line",
        "class": "de.markusfisch.android.binaryeye.activity.CameraActivity",
        "data": "D/BinaryEye: decoded content type=TEXT length=12"}]})})
    c.post(f"/projects/{pid}/workflow/dynamic", data={"status": "complete"})
    c.post(f"/projects/{pid}/rules/evaluate")
    items = findings(c, pid)
    assert not by_rule(items, "SENSITIVE_DATA_IN_LOGS")  # no sensitive value in the observation

    cleartext = by_rule(items, "CLEARTEXT_TRAFFIC")[0]
    md5 = next(f for f in by_rule(items, "WEAK_HASH") if "MD5" in f["title"])
    post(c, pid, cleartext["id"], "verify", notes="usesCleartextTraffic=true confirmed in decoded manifest")
    post(c, pid, md5["id"], "false-positive", notes="MD5 is only displayed as a content checksum to the user")
    for f in findings(c, pid, "candidate"):
        post(c, pid, f["id"], "false-positive", notes="Reviewed: expected behaviour for a barcode scanner")
    s = names_by_state(c, pid)
    assert s["Verification"] == "done" and s["Risk Assigned"] == "pending"
    post(c, pid, cleartext["id"], "severity", severity="medium", rationale="Scanned URLs may be opened over HTTP")
    post(c, pid, cleartext["id"], "remediated", notes="Set usesCleartextTraffic=false (lab change)")
    post(c, pid, cleartext["id"], "retest", result="fixed", notes="Rebuilt APK no longer permits cleartext")
    s = names_by_state(c, pid)
    assert s["Risk Assigned"] == "done" and s["Report Ready"] == "ready"

    c.post(f"/projects/{pid}/reports")
    assert names_by_state(c, pid)["Report Ready"] == "done"
    rid = re.search(rf"/projects/{pid}/reports/(\d+)", c.get(f"/projects/{pid}/assessment").text).group(1)
    pdf = c.get(f"/projects/{pid}/reports/{rid}").content
    text = " ".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)
    text = re.sub(r"\s+", " ", text)
    assert "de.markusfisch.android.binaryeye" in text and "1.75.4" in text
    assert "428c26249c706bd79610d03a1a985dcc0efd9dd5469fc9be92c703459a4d5f93" in text
    assert "Cleartext network traffic is permitted" in text and "MASTG-TEST-0235" in text
    assert "Weak hash algorithm: MD5" not in text
