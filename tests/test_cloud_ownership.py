"""Per-user ownership: user A can use A's resources; every route refuses A's resources to user B."""
import json

import pytest

from tests.cloud_support import USER_A, USER_B, alice, bob, cloud  # noqa: F401
from tests.conftest import REAL_APK, make_project, only_file_id, upload
from tests.helpers import findings, post, run_static


@pytest.fixture
def owned(cloud, alice):
    """Alice's fully populated project: APK, static analysis, dynamic evidence, a report."""
    pid = make_project(alice, "Alice's assessment")
    assert upload(alice, pid, "binaryeye.apk", REAL_APK.read_bytes()).status_code == 303
    fid = only_file_id(alice, pid)
    run_static(alice, pid)
    finding = findings(alice, pid)[0]["id"]
    doc = json.dumps({"schema_version": "1.0", "evidence": [{
        "timestamp": "2026-10-08T10:00:00Z", "source_tool": "logcat", "category": "logcat", "event_type": "log_line",
        "data": "D/Auth: token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlc2lnbmF0dXJl"}]})
    assert alice.post(f"/projects/{pid}/dynamic-evidence", data={"json_text": doc}).status_code == 200
    assert alice.post(f"/projects/{pid}/reports", follow_redirects=False).status_code == 303
    alice.post(f"/projects/{pid}/notes", data={"body": "kick-off"})
    return {"pid": pid, "fid": fid, "finding": finding, "report": 1, "dyn": 1}


def urls(o):
    p, f, x, r = o["pid"], o["fid"], o["finding"], o["report"]
    gets = [f"/projects/{p}", f"/projects/{p}/assessment", f"/projects/{p}/evidence", f"/projects/{p}/findings",
            f"/projects/{p}/findings.json", f"/projects/{p}/findings/{x}", f"/projects/{p}/findings/{x}/json",
            f"/projects/{p}/files/{f}", f"/projects/{p}/files/{f}/inspection", f"/projects/{p}/files/{f}/download",
            f"/projects/{p}/files/{f}/manifest-evidence", f"/projects/{p}/files/{f}/webview-evidence",
            f"/projects/{p}/dynamic-evidence", f"/projects/{p}/rule-runs/latest", f"/projects/{p}/reports/{r}",
            f"/projects/{p}/export?format=json"]
    posts = [(f"/projects/{p}/findings/{x}/verify", {"notes": "taking over"}),
             (f"/projects/{p}/findings/{x}/false-positive", {"notes": "hide it"}),
             (f"/projects/{p}/findings/{x}/severity", {"severity": "low", "rationale": "x"}),
             (f"/projects/{p}/files", None), (f"/projects/{p}/files/{f}/inspect", {}),
             (f"/projects/{p}/files/{f}/manifest-evidence", {}), (f"/projects/{p}/static-analysis", {}),
             (f"/projects/{p}/rules/evaluate", {}), (f"/projects/{p}/dynamic-evidence", {"json_text": "[]"}),
             (f"/projects/{p}/reports", {}), (f"/projects/{p}/notes", {"body": "x"}),
             (f"/projects/{p}/status", {"status": "completed"}), (f"/projects/{p}/workflow/dynamic", {"status": "complete"}),
             (f"/projects/{p}/workflow/authorization", {"statement": "x"}),
             (f"/projects/{p}/results", {"title": "x", "severity": "low"}),
             (f"/projects/{p}/files/{f}/delete", {}), (f"/projects/{p}/delete", {})]
    return gets, posts


def test_owner_can_use_every_resource(owned, alice):
    gets, _ = urls(owned)
    for url in gets:
        r = alice.get(url)
        assert r.status_code == 200, (url, r.status_code)


def test_other_user_is_denied_every_resource(owned, alice, bob, cloud):
    before_docs = {p: cloud.docs.get(p) for p in cloud.docs.paths()}
    before_objects = cloud.objects.keys()
    gets, posts = urls(owned)
    for url in gets:
        r = bob.get(url, follow_redirects=False)
        assert r.status_code in (403, 404), (url, r.status_code)
        assert USER_A[1] not in r.text and "Alice's assessment" not in r.text
    for url, data in posts:
        if data is None:
            r = bob.post(url, files={"file": ("evil.apk", REAL_APK.read_bytes())}, follow_redirects=False)
        else:
            r = bob.post(url, data=data, follow_redirects=False)
        assert r.status_code in (403, 404), (url, r.status_code)
    # Nothing of Alice's changed or disappeared, and nothing was written under her prefix.
    assert {p: cloud.docs.get(p) for p in before_docs} == before_docs
    assert cloud.objects.keys() == before_objects
    assert cloud.objects.signed == []


def test_lists_and_exports_are_owner_scoped(owned, alice, bob):
    assert "Alice&#39;s assessment" in alice.get("/").text or "Alice's assessment" in alice.get("/").text
    page = bob.get("/").text
    assert "Alice" not in page
    alice.post(f"/projects/{owned['pid']}/results", data={"title": "Alice-only result", "severity": "low"})
    assert "Alice-only result" in alice.get("/export?format=json").text
    assert "Alice-only result" not in bob.get("/export?format=json").text


def test_owner_id_comes_from_the_verified_session(cloud, bob):
    r = bob.post("/projects", data={"name": "Bob's", "owner_id": USER_A[0], "owner_uid": USER_A[0]},
                 follow_redirects=False)
    pid = int(r.headers["location"].rsplit("/", 1)[1])
    doc = cloud.docs.get(f"users/{USER_B[0]}/projects/{pid}")
    assert doc["owner_id"] == USER_B[0]
    assert cloud.docs.get(f"users/{USER_A[0]}/projects/{pid}") is None


def test_records_and_objects_live_under_the_owner(owned, cloud):
    a_prefix = f"users/{USER_A[0]}/projects/{owned['pid']}"
    assert cloud.docs.get(a_prefix)["owner_id"] == USER_A[0]
    assert all(p.startswith(f"users/{USER_A[0]}/") or p.startswith("counters/") for p in cloud.docs.paths())
    assert cloud.docs.paths(f"{a_prefix}/findings/") and cloud.docs.paths(f"{a_prefix}/dynamic_evidence/")
    assert cloud.objects.keys() and all(k.startswith(a_prefix + "/") for k in cloud.objects.keys())


def test_same_numeric_ids_do_not_cross_users(owned, alice, bob, cloud):
    """Bob's own project gets a different id; Alice's ids are simply not addressable from Bob's paths."""
    pid_b = make_project(bob, "Bob's")
    assert pid_b != owned["pid"]
    assert bob.get(f"/projects/{pid_b}/files/{owned['fid']}").status_code == 404
    assert bob.get(f"/projects/{pid_b}/findings/{owned['finding']}/json").status_code == 404
    assert bob.get(f"/projects/{pid_b}/reports/{owned['report']}").status_code == 404
    assert post(bob, pid_b, owned["finding"], "verify", notes="x").status_code == 404


def test_signed_url_minted_only_after_ownership_check(tmp_path):
    from tests.cloud_support import make_cloud, sign_in
    cloud = make_cloud(tmp_path, signed_url_downloads=True)
    with cloud.client() as a, cloud.client() as b:
        sign_in(cloud, a, USER_A)
        sign_in(cloud, b, USER_B)
        pid = make_project(a)
        upload(a, pid, "app.apk", REAL_APK.read_bytes())
        fid = only_file_id(a, pid)
        assert b.get(f"/projects/{pid}/files/{fid}/download", follow_redirects=False).status_code == 404
        assert cloud.objects.signed == []
        r = a.get(f"/projects/{pid}/files/{fid}/download", follow_redirects=False)
        assert r.status_code == 303 and "X-Goog-Expires=300" in r.headers["location"]
        assert cloud.objects.signed == [k for k in cloud.objects.keys() if "/uploads/" in k]
