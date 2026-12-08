"""Phases 8, 9, 11, 12: verification, risk assessment, remediation and re-testing."""
import pytest

from tests.helpers import findings, post, run_static, setup_assessment


@pytest.fixture
def case(client):
    pid, _ = setup_assessment(client)
    run_static(client, pid)
    fid = findings(client, pid)[0]["id"]
    return client, pid, fid


def detail(client, pid, fid):
    return client.get(f"/projects/{pid}/findings/{fid}/json").json()


def test_candidate_to_verified(case):
    client, pid, fid = case
    assert post(client, pid, fid, "verify", notes="Reproduced with adb am start", supporting_text="Screenshot 3").status_code == 303
    d = detail(client, pid, fid)
    assert d["status"] == "verified"
    h = d["history"][-1]
    assert (h["action"], h["from_status"], h["to_status"], h["notes"]) == ("verified", "candidate", "verified",
                                                                          "Reproduced with adb am start")
    assert any(e["kind"] == "verification" and e["data"]["text"] == "Screenshot 3" for e in d["evidence"])


def test_candidate_to_false_positive_and_reopen(case):
    client, pid, fid = case
    post(client, pid, fid, "false-positive", notes="Component only shows public info")
    assert detail(client, pid, fid)["status"] == "false_positive"
    assert post(client, pid, fid, "remediated", notes="x").status_code == 400
    post(client, pid, fid, "reopen", notes="New information")
    assert detail(client, pid, fid)["status"] == "candidate"


@pytest.mark.parametrize("action", ["verify", "false-positive"])
def test_notes_required(case, action):
    client, pid, fid = case
    r = post(client, pid, fid, action, notes="  ")
    assert r.status_code == 400 and "notes are required" in r.text
    assert detail(client, pid, fid)["status"] == "candidate"


def test_invalid_transitions(case):
    client, pid, fid = case
    assert post(client, pid, fid, "remediated", notes="x").status_code == 400      # candidate -> remediated
    assert post(client, pid, fid, "retest", result="fixed", notes="x").status_code == 400
    post(client, pid, fid, "verify", notes="ok")
    assert post(client, pid, fid, "verify", notes="again").status_code == 400
    assert post(client, pid, fid, "false-positive", notes="x").status_code == 400
    assert post(client, pid, fid, "retest", result="fixed", notes="x").status_code == 400  # not remediated yet


def test_full_lifecycle_with_retest(case):
    client, pid, fid = case
    post(client, pid, fid, "verify", notes="Confirmed")
    assert post(client, pid, fid, "severity", severity="high", rationale="Reachable without permission",
                impact="Any app can trigger the action").status_code == 303
    post(client, pid, fid, "remediation-note", notes="Developer will set exported=false")
    post(client, pid, fid, "remediated", notes="exported=false in build 2")
    assert detail(client, pid, fid)["status"] == "remediated"
    post(client, pid, fid, "retest", result="not_fixed", notes="Still exported in build 2", evidence_text="manifest dump")
    d = detail(client, pid, fid)
    assert (d["status"], d["retest_result"]) == ("retested", "not_fixed")
    post(client, pid, fid, "remediated", notes="Fixed properly in build 3")
    post(client, pid, fid, "retest", result="fixed", notes="Not exported in build 3")
    d = detail(client, pid, fid)
    assert (d["status"], d["retest_result"]) == ("retested", "fixed")
    assert [r["result"] for r in d["retests"]] == ["not_fixed", "fixed"]
    assert post(client, pid, fid, "remediated", notes="again").status_code == 400  # fixed: nothing to remediate
    actions = [h["action"] for h in d["history"]]
    assert actions == ["created", "verified", "severity_assessed", "remediation_note", "marked_remediated",
                       "retested", "marked_remediated", "retested"]
    # Original evidence is preserved
    assert d["evidence"][0]["kind"] == "manifest" and d["impact"] == "Any app can trigger the action"


def test_retest_requires_valid_result(case):
    client, pid, fid = case
    post(client, pid, fid, "verify", notes="ok")
    post(client, pid, fid, "remediated", notes="done")
    r = post(client, pid, fid, "retest", result="maybe", notes="x")
    assert r.status_code == 400 and "Fixed or Not Fixed" in r.text


def test_severity_review(case):
    client, pid, fid = case
    before = detail(client, pid, fid)
    assert before["severity_reviewed"] == 0
    assert post(client, pid, fid, "severity", severity="critical", rationale="x").status_code == 400
    assert post(client, pid, fid, "severity", severity="low", rationale="").status_code == 400
    post(client, pid, fid, "severity", severity="low", rationale="Only exposes public screens")
    d = detail(client, pid, fid)
    assert (d["severity"], d["severity_reviewed"], d["suggested_severity"]) == ("low", 1, before["suggested_severity"])
    h = d["history"][-1]
    assert h["details"]["from_severity"] == before["severity"] and h["details"]["to_severity"] == "low"


def test_false_positive_cannot_be_risk_assessed(case):
    client, pid, fid = case
    post(client, pid, fid, "false-positive", notes="n/a")
    assert post(client, pid, fid, "severity", severity="high", rationale="x").status_code == 400


def test_supporting_dynamic_evidence_link(case):
    client, pid, fid = case
    import json
    client.post(f"/projects/{pid}/dynamic-evidence", data={"json_text": json.dumps([{
        "timestamp": "2026-10-08T10:00:00Z", "source_tool": "adb", "category": "runtime_permission",
        "event_type": "intent_sent", "data": "am start -n com.example.demo/.SyncService succeeded"}])})
    dyn_id = client.get(f"/projects/{pid}/dynamic-evidence").json()["evidence"][0]["id"]
    post(client, pid, fid, "verify", notes="Started from another app", dynamic_ids=str(dyn_id))
    d = detail(client, pid, fid)
    assert any(e["dynamic_evidence_id"] == dyn_id for e in d["evidence"])
    assert post(client, pid, fid, "evidence", supporting_text="", dynamic_ids="99999").status_code == 400


def test_supporting_evidence_is_sanitised(case):
    client, pid, fid = case
    post(client, pid, fid, "evidence", supporting_text="observed password=hunter2 in prefs")
    d = detail(client, pid, fid)
    assert "hunter2" not in str(d["evidence"])


def test_ui_distinguishes_statuses(case):
    client, pid, fid = case
    page = client.get(f"/projects/{pid}/findings/{fid}").text
    assert "fstatus-candidate" in page and "Mark Verified" in page and "Mark False Positive" in page
    post(client, pid, fid, "verify", notes="ok")
    page = client.get(f"/projects/{pid}/findings/{fid}").text
    assert "fstatus-verified" in page and "Mark Verified" not in page and "Mark Remediated" in page
    lists = {s: client.get(f"/projects/{pid}/findings?status={s}").text for s in ("verified", "candidate", "false_positive")}
    assert f"F-{fid}" in lists["verified"] and f">F-{fid}<" not in lists["candidate"]


def test_unknown_finding_and_action(client):
    pid, _ = setup_assessment(client)
    assert client.get(f"/projects/{pid}/findings/999").status_code == 404
    run_static(client, pid)
    fid = findings(client, pid)[0]["id"]
    assert post(client, pid, fid, "delete").status_code == 404
