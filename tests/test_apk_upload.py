"""APK upload → inspection → database, through the HTTP app."""
import hashlib

import pytest

from tests.apk_builder import build_apk
from tests.conftest import REAL_APK, make_project, only_file_id, upload


def stored_files(settings):
    return [p for p in settings.upload_dir.rglob("*") if p.is_file()]


def test_valid_apk_is_inspected_and_stored(client, project_id):
    data = build_apk()
    assert upload(client, project_id, "demo.apk", data).status_code == 303
    fid = only_file_id(client, project_id)
    body = client.get(f"/projects/{project_id}/files/{fid}/inspection").json()
    meta = body["inspections"]["apk_metadata"]
    assert meta["status"] == "ok" and meta["error"] is None
    m = meta["metadata"]
    assert m["package_name"] == "com.example.demo" and m["version_code"] == 42
    assert m["sha256"] == hashlib.sha256(data).hexdigest() == body["file"]["sha256"] == meta["sha256"]
    assert m["sha256_matches_upload"] is True
    page = client.get(f"/projects/{project_id}/files/{fid}").text
    assert "com.example.demo" in page and "Demo App" in page


def test_inspection_persists_in_database(client, project_id):
    upload(client, project_id, "demo.apk", build_apk())
    fid = only_file_id(client, project_id)
    repo = client.app.state.repo
    rec = repo.get_inspection(project_id, fid, "apk_metadata")
    assert rec["metadata"]["min_sdk"] == 24
    with repo.db.connect() as conn:
        n = conn.execute("SELECT COUNT(*) FROM file_inspections WHERE file_id = ?", (fid,)).fetchone()[0]
    assert n == 2  # apk_metadata + manifest_security_evidence


@pytest.mark.parametrize("name,content,reason", [
    ("fake.apk", b"MZ this is a windows exe", "not a ZIP"),
    ("text.apk", b"just some text", "not a ZIP"),
    ("nomanifest.apk", None, "AndroidManifest.xml is missing"),
    ("truncated.apk", "truncated", None),
    ("badmanifest.apk", "badmanifest", "manifest"),
])
def test_invalid_or_corrupted_apk_rejected(client, project_id, settings, name, content, reason):
    import io, zipfile
    if content is None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("hello.txt", b"hi")
        content = buf.getvalue()
    elif content == "truncated":
        full = build_apk()
        content = full[: len(full) // 2]
    elif content == "badmanifest":
        content = build_apk(manifest_bytes=b"\x03\x00\x08\x00" + b"\xff" * 64)
    r = upload(client, project_id, name, content)
    assert r.status_code == 400
    assert "was rejected" in r.text
    if reason:
        assert reason in r.text
    assert stored_files(settings) == []  # nothing kept on disk
    assert client.app.state.repo.list_files(project_id) == []  # nothing in the database


def test_empty_apk_rejected(client, project_id):
    r = upload(client, project_id, "empty.apk", b"")
    assert r.status_code == 400 and "is empty" in r.text


def test_reinspect_existing_apk(client, project_id):
    upload(client, project_id, "demo.apk", build_apk())
    fid = only_file_id(client, project_id)
    r = client.post(f"/projects/{project_id}/files/{fid}/inspect", follow_redirects=False)
    assert r.status_code == 303
    assert client.get(f"/projects/{project_id}/files/{fid}/inspection").json()["inspections"]["apk_metadata"]["status"] == "ok"


def test_reinspect_records_failure_if_stored_file_is_damaged(client, project_id, settings):
    upload(client, project_id, "demo.apk", build_apk())
    fid = only_file_id(client, project_id)
    (stored,) = stored_files(settings)
    stored.write_bytes(b"damaged")
    client.post(f"/projects/{project_id}/files/{fid}/inspect")
    rec = client.get(f"/projects/{project_id}/files/{fid}/inspection").json()["inspections"]["apk_metadata"]
    assert rec["status"] == "failed" and "not a ZIP" in rec["error"]
    assert "Inspection failed" in client.get(f"/projects/{project_id}/files/{fid}").text


def test_reinspect_non_apk_is_400(client, project_id):
    upload(client, project_id, "a.txt", b"x")
    fid = only_file_id(client, project_id)
    assert client.post(f"/projects/{project_id}/files/{fid}/inspect").status_code == 400


def test_non_apk_files_are_not_inspected(client, project_id):
    upload(client, project_id, "a.zip", build_apk())  # a zip that happens to contain a manifest
    fid = only_file_id(client, project_id)
    assert client.get(f"/projects/{project_id}/files/{fid}/inspection").json()["inspections"] == {}


@pytest.mark.skipif(not REAL_APK.exists(), reason="real APK fixture not present")
def test_real_apk_upload(big_client):
    pid = make_project(big_client)
    data = REAL_APK.read_bytes()
    assert upload(big_client, pid, REAL_APK.name, data).status_code == 303
    fid = only_file_id(big_client, pid)
    m = big_client.get(f"/projects/{pid}/files/{fid}/inspection").json()["inspections"]["apk_metadata"]["metadata"]
    assert (m["package_name"], m["application_name"], m["version_name"], m["version_code"]) == (
        "de.markusfisch.android.binaryeye", "Binary Eye", "1.75.4", 179)
    assert (m["min_sdk"], m["target_sdk"]) == (21, 37)
    assert m["sha256"] == hashlib.sha256(data).hexdigest()
