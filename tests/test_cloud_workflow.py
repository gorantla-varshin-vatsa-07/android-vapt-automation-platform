"""End-to-end cloud workflow on the real Binary Eye APK, and parity with local mode.

Runs the unmodified analysis engine, rule engine, findings lifecycle and report generator through
the cloud backends (Firestore + Cloud Storage fakes, Firebase Auth fake) with process launching and
archive extraction forbidden.
"""
import io
import json
import os
import subprocess
import zipfile

import pytest
from pypdf import PdfReader

from tests.cloud_support import USER_A, alice, cloud  # noqa: F401
from tests.conftest import REAL_APK, make_project, only_file_id, upload
from tests.helpers import by_rule, findings, post, run_static, section_titles, setup_assessment


class Forbidden(AssertionError):
    pass


@pytest.fixture
def no_exec(monkeypatch):
    def boom(*a, **k):
        raise Forbidden(f"forbidden call: {a!r}")
    for name in ("Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"):
        monkeypatch.setattr(subprocess, name, boom)
    for name in ("system", "popen", "execv", "execve", "execl", "execle", "execlp", "execvp", "execvpe",
                 "spawnv", "spawnve", "spawnl", "spawnle", "posix_spawn", "posix_spawnp", "fork", "chmod"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, boom)
    monkeypatch.setattr(zipfile.ZipFile, "extract", boom)
    monkeypatch.setattr(zipfile.ZipFile, "extractall", boom)


SECRET_LOG = "D/Login: user=alice@example.org password=hunter2 api_key=AKIAIOSFODNN7EXAMPLE"


def test_full_cloud_workflow(cloud, alice, no_exec):
    # 1-5 project, private upload, SHA-256, inspection
    pid = make_project(alice, "Binary Eye 1.75.4")
    assert upload(alice, pid, "binaryeye-1.75.4.apk", REAL_APK.read_bytes()).status_code == 303
    fid = only_file_id(alice, pid)
    assert alice.post(f"/projects/{pid}/workflow/authorization",
                      data={"statement": "Authorised lab test of an open-source app."}).status_code in (200, 303)
    # 6-10 static evidence, versioned rules, candidates
    run_static(alice, pid)
    run = alice.get(f"/projects/{pid}/rule-runs/latest").json()
    assert run["catalog_version"] and run["summary"]["errors"] == {}
    items = findings(alice, pid)
    assert items and {f["status"] for f in items} == {"candidate"}            # never auto-verified
    base = f"users/{USER_A[0]}/projects/{pid}"
    assert len([p for p in cloud.docs.paths(f"{base}/findings/") if p.count("/") == 5]) == len(items)
    # re-running does not duplicate (atomic fingerprint guard)
    run_static(alice, pid)
    assert len(findings(alice, pid)) == len(items)

    cleartext = by_rule(items, "CLEARTEXT_TRAFFIC")[0]
    others = [f for f in items if f["id"] != cleartext["id"]]
    # 11 verification / false positive
    assert post(alice, pid, cleartext["id"], "verify", notes="usesCleartextTraffic=true confirmed").status_code == 303
    assert post(alice, pid, others[0]["id"], "false-positive", notes="Checksum display only").status_code == 303
    # 12 sanitised dynamic evidence linked to the finding
    doc = json.dumps({"schema_version": "1.0", "evidence": [{
        "timestamp": "2026-10-08T10:00:00Z", "source_tool": "logcat", "category": "logcat", "event_type": "log_line",
        "data": SECRET_LOG, "finding_id": cleartext["id"]}]})
    r = alice.post(f"/projects/{pid}/dynamic-evidence", data={"json_text": doc}, headers={"accept": "application/json"})
    assert r.status_code == 200 and r.json()["imported"] == 1 and r.json()["redacted_values"] >= 2
    (dyn_path,) = cloud.docs.paths(f"{base}/dynamic_evidence/")
    stored = cloud.docs.get(dyn_path)["data"]
    assert "hunter2" not in stored and "AKIAIOSFODNN7EXAMPLE" not in stored
    # 13 OWASP mapping preserved
    d = alice.get(f"/projects/{pid}/findings/{cleartext['id']}/json").json()
    assert ("MASVS-NETWORK-1", "MASTG-TEST-0235") in {(m["masvs_id"], m["mastg_id"]) for m in d["mappings"]}
    assert any(e["kind"] == "dynamic" for e in d["evidence"])
    # 14 severity, 15 remediation, 16 re-test (not fixed -> remediated -> fixed)
    assert post(alice, pid, cleartext["id"], "severity", severity="medium",
                rationale="Traffic to user-configured URLs may be sent in clear").status_code == 303
    assert post(alice, pid, cleartext["id"], "remediated", notes="Set usesCleartextTraffic=false").status_code == 303
    assert post(alice, pid, cleartext["id"], "retest", result="not_fixed", notes="Flag still set").status_code == 303
    assert post(alice, pid, cleartext["id"], "remediated", notes="Second fix").status_code == 303
    assert post(alice, pid, cleartext["id"], "retest", result="fixed", notes="Flag removed in 1.75.5").status_code == 303
    d = alice.get(f"/projects/{pid}/findings/{cleartext['id']}/json").json()
    assert (d["status"], d["retest_result"], d["severity"], d["severity_reviewed"]) == ("retested", "fixed", "medium", 1)
    assert [h["action"] for h in d["history"]][:2] == ["created", "verified"] and len(d["retests"]) == 2
    # 17-19 report generated, stored privately, downloadable by the owner
    alice.post(f"/projects/{pid}/workflow/dynamic", data={"status": "complete"})
    assert alice.post(f"/projects/{pid}/reports", follow_redirects=False).status_code == 303
    (rep_path,) = cloud.docs.paths(f"{base}/reports/")
    rep = cloud.docs.get(rep_path)
    pdf = alice.get(f"/projects/{pid}/reports/{rep['id']}").content
    text = "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages)
    assert len(section_titles(text)) >= 20 and "de.markusfisch.android.binaryeye" in text
    assert "hunter2" not in text and "AKIAIOSFODNN7EXAMPLE" not in text
    assert rep["findings_included"] == 1
    assert cloud.scratch_files() == []


def test_cloud_results_match_local_results(cloud, alice, big_client):
    client = big_client
    """Same APK, same engine: identical candidate findings in local (SQLite) and cloud (Firestore) mode."""
    pid_l, _ = setup_assessment(client, REAL_APK.read_bytes(), "binaryeye.apk")
    run_static(client, pid_l)
    pid_c = make_project(alice)
    upload(alice, pid_c, "binaryeye.apk", REAL_APK.read_bytes())
    run_static(alice, pid_c)

    def norm(items):
        keys = ("rule_id", "rule_version", "fingerprint", "title", "severity", "confidence", "affected_component",
                "masvs_ids", "mastg_ids", "status")
        return sorted(tuple(f[k] for k in keys) for f in items)

    local, remote = findings(client, pid_l), findings(alice, pid_c)
    assert local and norm(local) == norm(remote)
    fl = client.get(f"/projects/{pid_l}/findings/{local[0]['id']}/json").json()
    fc = alice.get(f"/projects/{pid_c}/findings/{[f for f in remote if f['fingerprint'] == local[0]['fingerprint']][0]['id']}/json").json()
    strip = lambda evs: [(e["kind"], e["source_ref"], e["summary"], e["data"]) for e in evs]  # noqa: E731
    assert strip(fl["evidence"]) == strip(fc["evidence"])
    assert [(m["masvs_id"], m["mastg_id"]) for m in fl["mappings"]] == [(m["masvs_id"], m["mastg_id"]) for m in fc["mappings"]]


def test_imported_commands_stay_inert(cloud, alice, no_exec):
    pid = make_project(alice)
    doc = json.dumps([{"timestamp": "2026-10-08T10:00:00Z", "source_tool": "adb", "category": "logcat",
                       "event_type": "command", "data": "$(rm -rf /); adb shell am start -n x/.Y; `reboot`"}])
    r = alice.post(f"/projects/{pid}/dynamic-evidence", data={"json_text": doc}, headers={"accept": "application/json"})
    assert r.status_code == 200
    ev = alice.get(f"/projects/{pid}/dynamic-evidence").json()["evidence"]
    assert "adb shell am start" in ev[0]["data"]          # stored verbatim as text, nothing executed


def test_malformed_dynamic_evidence_rejected_without_writes(cloud, alice):
    pid = make_project(alice)
    before = cloud.docs.paths()
    r = alice.post(f"/projects/{pid}/dynamic-evidence", data={"json_text": "{not json"})
    assert r.status_code == 400
    assert cloud.docs.paths() == before
