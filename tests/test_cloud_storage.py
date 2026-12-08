"""Private Cloud Storage handling: object naming, integrity, ephemeral scratch files, reports."""
import gzip
import hashlib
import json

from tests.cloud_support import USER_A, alice, cloud  # noqa: F401
from tests.conftest import REAL_APK, make_project, only_file_id, upload
from tests.helpers import run_static

APK = REAL_APK.read_bytes()
SHA = hashlib.sha256(APK).hexdigest()


def _upload(alice):
    pid = make_project(alice)
    assert upload(alice, pid, "../../etc/Binary Eye.apk", APK).status_code == 303
    return pid, only_file_id(alice, pid)


def test_apk_stored_privately_with_server_generated_name(cloud, alice):
    pid, fid = _upload(alice)
    (key,) = [k for k in cloud.objects.keys() if "/uploads/" in k]
    record = cloud.docs.get(f"users/{USER_A[0]}/projects/{pid}/files/{fid}")
    assert key == f"users/{USER_A[0]}/projects/{pid}/uploads/{record['stored_name']}"
    assert record["original_name"] == "Binary Eye.apk"            # path components stripped
    assert ".." not in key and "Binary" not in key                 # user filename never in the object name
    meta = cloud.objects.metadata(key)
    assert meta["sha256"] == SHA == record["sha256"] and meta["size"] == len(APK)
    assert cloud.objects.get_bytes(key) == APK


def test_scratch_files_removed_after_upload_analysis_and_report(cloud, alice):
    pid, _ = _upload(alice)
    assert cloud.scratch_files() == []
    run_static(alice, pid)
    assert cloud.scratch_files() == []
    alice.post(f"/projects/{pid}/reports")
    assert cloud.scratch_files() == []
    assert not (cloud.settings.data_dir).exists()                 # no persistent local storage at all


def test_metadata_extracted_from_the_cloud_copy(cloud, alice):
    pid, fid = _upload(alice)
    insp = alice.get(f"/projects/{pid}/files/{fid}/inspection").json()["inspections"]
    md = insp["apk_metadata"]["metadata"]
    assert md["package_name"] == "de.markusfisch.android.binaryeye" and md["version_name"] == "1.75.4"
    assert md["sha256"] == SHA and md["sha256_matches_upload"] is True
    assert insp["manifest_security_evidence"]["status"] == "ok"


def test_tampered_object_fails_integrity_check(cloud, alice):
    pid, fid = _upload(alice)
    (key,) = [k for k in cloud.objects.keys() if "/uploads/" in k]
    cloud.objects.objects[key]["data"] = APK[:100] + bytes([APK[100] ^ 0xFF]) + APK[101:]
    r = alice.post(f"/projects/{pid}/files/{fid}/inspect", follow_redirects=False)
    assert r.status_code == 409 and "integrity" in r.text
    run_static(alice, pid)
    (doc,) = [cloud.docs.get(p) for p in cloud.docs.paths(f"users/{USER_A[0]}/projects/{pid}/static_evidence/")]
    assert doc["status"] == "failed" and "integrity" in doc["error"] and doc["data_object"] is None
    assert cloud.scratch_files() == []


def test_missing_object_is_reported_safely(cloud, alice):
    pid, fid = _upload(alice)
    for key in [k for k in cloud.objects.keys() if "/uploads/" in k]:
        cloud.objects.delete(key)
    assert alice.get(f"/projects/{pid}/files/{fid}/download").status_code == 404
    assert alice.post(f"/projects/{pid}/files/{fid}/inspect", follow_redirects=False).status_code == 409


def test_invalid_apk_rejected_and_object_removed(cloud, alice):
    pid = make_project(alice)
    r = upload(alice, pid, "fake.apk", b"PK\x03\x04 not really a zip")
    assert r.status_code == 400 and "rejected" in r.text
    assert [k for k in cloud.objects.keys() if "/uploads/" in k] == []
    assert cloud.docs.paths(f"users/{USER_A[0]}/projects/{pid}/files/") == []


def test_disallowed_extension_never_reaches_storage(cloud, alice):
    pid = make_project(alice)
    assert upload(alice, pid, "payload.exe", b"MZ...").status_code == 400
    assert cloud.objects.keys() == []


def test_large_static_evidence_kept_in_storage_with_hash(cloud, alice):
    pid, fid = _upload(alice)
    run_static(alice, pid)
    (doc,) = [cloud.docs.get(p) for p in cloud.docs.paths(f"users/{USER_A[0]}/projects/{pid}/static_evidence/")]
    assert doc["data_bytes"] > 1_048_576                  # too big for a Firestore document
    raw = gzip.decompress(cloud.objects.get_bytes(doc["data_object"]))
    assert hashlib.sha256(raw).hexdigest() == doc["data_sha256"]
    assert json.loads(raw)["sha256"] == SHA


def test_report_uploaded_privately_and_downloadable(cloud, alice):
    pid, _ = _upload(alice)
    run_static(alice, pid)
    assert alice.post(f"/projects/{pid}/reports", follow_redirects=False).status_code == 303
    (rep,) = [cloud.docs.get(p) for p in cloud.docs.paths(f"users/{USER_A[0]}/projects/{pid}/reports/")]
    key = rep["object_name"]
    assert key == f"users/{USER_A[0]}/projects/{pid}/reports/{rep['filename']}"
    pdf = cloud.objects.get_bytes(key)
    assert pdf.startswith(b"%PDF") and hashlib.sha256(pdf).hexdigest() == rep["sha256"] == cloud.objects.metadata(key)["sha256"]
    r = alice.get(f"/projects/{pid}/reports/{rep['id']}")
    assert r.status_code == 200 and r.content == pdf and r.headers["content-type"] == "application/pdf"
    assert "attachment" in r.headers["content-disposition"]


def test_deleting_file_and_project_removes_objects_and_records(cloud, alice):
    pid, fid = _upload(alice)
    run_static(alice, pid)
    alice.post(f"/projects/{pid}/reports")
    assert alice.post(f"/projects/{pid}/files/{fid}/delete", follow_redirects=False).status_code == 303
    assert [k for k in cloud.objects.keys() if "/uploads/" in k or "/evidence/" in k] == []
    assert alice.post(f"/projects/{pid}/delete", follow_redirects=False).status_code == 303
    assert cloud.objects.keys() == []
    assert cloud.docs.paths("users/") == []


def test_large_dynamic_import_is_all_or_nothing(cloud, alice, monkeypatch):
    import json as _json
    pid = make_project(alice)
    items = [{"timestamp": "2026-10-08T10:00:00Z", "source_tool": "logcat", "category": "logcat",
              "event_type": "log_line", "data": f"line {i}"} for i in range(1000)]
    real_commit, calls = cloud.docs.commit, []

    def flaky(writes):
        calls.append(len(writes))
        if len(calls) == 2:                       # second chunk fails
            raise RuntimeError("simulated Firestore outage")
        return real_commit(writes)
    monkeypatch.setattr(cloud.docs, "commit", flaky)
    from fastapi.testclient import TestClient
    from tests.cloud_support import BASE
    with TestClient(cloud.app, base_url=BASE, raise_server_exceptions=False, cookies=alice.cookies,
                    headers=dict(alice.headers)) as c:
        r = c.post(f"/projects/{pid}/dynamic-evidence", data={"json_text": _json.dumps(items)})
    assert r.status_code == 500
    monkeypatch.setattr(cloud.docs, "commit", real_commit)
    assert cloud.docs.paths(f"users/{USER_A[0]}/projects/{pid}/dynamic_evidence/") == []
