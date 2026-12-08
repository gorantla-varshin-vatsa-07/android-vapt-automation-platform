import hashlib

from tests.conftest import only_file_id, upload


def test_upload_stores_file_and_metadata(client, project_id, settings):
    data = b"print('hello')\n"
    r = upload(client, project_id, "script.py", data, "text/x-python")
    assert r.status_code == 303
    fid = only_file_id(client, project_id)
    page = client.get(f"/projects/{project_id}/files/{fid}").text
    assert hashlib.sha256(data).hexdigest() in page
    assert "script.py" in page and "text/x-python" in page
    stored = list(settings.upload_dir.rglob("*.py"))
    assert len(stored) == 1 and stored[0].read_bytes() == data
    meta = client.get(f"/projects/{project_id}/files/{fid}/inspection").json()
    assert meta["file"]["size_bytes"] == len(data) and meta["inspections"] == {}


def test_download_returns_original_bytes(client, project_id):
    upload(client, project_id, "report.pdf", b"%PDF-1.4 test")
    fid = only_file_id(client, project_id)
    r = client.get(f"/projects/{project_id}/files/{fid}/download")
    assert r.status_code == 200 and r.content == b"%PDF-1.4 test"
    assert "report.pdf" in r.headers["content-disposition"]


def test_no_file_selected(client, project_id):
    r = client.post(f"/projects/{project_id}/files", data={"x": "y"})
    assert r.status_code == 400 and "No file was selected" in r.text


def test_empty_file_rejected(client, project_id, settings):
    r = upload(client, project_id, "empty.txt", b"")
    assert r.status_code == 400 and "is empty" in r.text
    assert not any(p.is_file() for p in settings.upload_dir.rglob("*"))


def test_disallowed_extension_rejected(client, project_id):
    r = upload(client, project_id, "malware.exe", b"MZ")
    assert r.status_code == 400 and "not an allowed file type" in r.text


def test_missing_extension_rejected(client, project_id):
    r = upload(client, project_id, "README", b"text")
    assert r.status_code == 400


def test_oversized_file_rejected_without_leftovers(client, project_id, settings):
    r = upload(client, project_id, "big.txt", b"a" * (settings.max_upload_bytes + 1))
    assert r.status_code == 400 and "larger than" in r.text
    assert not any(p.is_file() for p in settings.upload_dir.rglob("*"))


def test_path_traversal_name_is_sanitised(client, project_id, settings):
    r = upload(client, project_id, "../../etc/evil.txt", b"x")
    assert r.status_code == 303
    files = [p for p in settings.upload_dir.rglob("*") if p.is_file()]
    assert len(files) == 1 and settings.upload_dir in files[0].parents
    assert "evil.txt" in client.get(f"/projects/{project_id}").text


def test_compound_extension_allowed(client, project_id, settings):
    assert upload(client, project_id, "source.tar.gz", b"\x1f\x8b fake").status_code == 303
    assert list(settings.upload_dir.rglob("*.tar.gz"))


def test_stored_files_are_not_executable(client, project_id, settings):
    upload(client, project_id, "run.sh", b"#!/bin/sh\necho hi\n")
    (stored,) = [p for p in settings.upload_dir.rglob("*") if p.is_file()]
    assert stored.stat().st_mode & 0o111 == 0


def test_delete_file(client, project_id, settings):
    upload(client, project_id, "a.txt", b"abc")
    fid = only_file_id(client, project_id)
    client.post(f"/projects/{project_id}/files/{fid}/delete")
    assert client.get(f"/projects/{project_id}/files/{fid}").status_code == 404
    assert not any(p.is_file() for p in settings.upload_dir.rglob("*"))


def test_upload_to_missing_project_404(client):
    assert upload(client, 999, "a.txt", b"abc").status_code == 404


def test_file_from_other_project_is_404(client, project_id):
    from tests.conftest import make_project
    other = make_project(client, "Other")
    upload(client, project_id, "a.txt", b"abc")
    fid = only_file_id(client, project_id)
    assert client.get(f"/projects/{other}/files/{fid}").status_code == 404
