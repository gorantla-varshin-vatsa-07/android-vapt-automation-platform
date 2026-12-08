"""Storage/persistence abstraction: local adapters unchanged, cloud adapters fail closed."""
import sqlite3
from pathlib import Path

import pytest

from app.cloud.cloud_storage import CloudFileStorage, CloudReportStore
from app.cloud.firestore_repository import FirestoreAssessmentRepository, FirestoreRepository
from app.database import Database
from app.principal import NotAuthenticated, Principal, reset_principal, set_principal
from app.repository import Repository
from app.services.storage import FileStorage, LocalReportStore
from tests.cloud_fakes import InMemoryDocumentStore, InMemoryObjectStore
from tests.cloud_support import USER_A, alice, cloud  # noqa: F401
from tests.conftest import make_project, only_file_id, upload


def test_local_copy_reads_the_stored_file_in_place(client, settings, project_id):
    upload(client, project_id, "a.py", b"print(1)")
    fid = only_file_id(client, project_id)
    record = client.app.state.repo.get_file(project_id, fid)
    storage: FileStorage = client.app.state.storage
    with storage.local_copy(project_id, record["stored_name"], record["sha256"]) as path:
        assert path == storage.path_for(project_id, record["stored_name"]) and path.read_bytes() == b"print(1)"
    assert path.exists()                       # local mode never deletes the stored file


def test_local_report_store_confines_paths(tmp_path):
    store = LocalReportStore(tmp_path)
    with store.output_path(3, "assessment-3-x.pdf") as p:
        assert p.parent == (tmp_path / "project_3").resolve()
    with pytest.raises(ValueError):
        with store.output_path(3, "../../etc/passwd"):
            pass


def test_existing_sqlite_database_is_migrated_with_local_owner(tmp_path):
    db_path = tmp_path / "old.db"
    with sqlite3.connect(db_path) as conn:   # a database created by the previous version
        conn.executescript("CREATE TABLE projects (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,"
                           " client TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',"
                           " status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);"
                           "INSERT INTO projects (name, status, created_at, updated_at) VALUES ('Old', 'new', 't', 't');")
    db = Database(db_path)
    db.init()
    db.init()                                # idempotent
    repo = Repository(db)
    assert repo.get_project(1)["owner_id"] == "local"
    assert [p["name"] for p in repo.list_projects()] == ["Old"]


def test_local_mode_has_security_headers_but_no_auth(client):
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers["x-frame-options"] == "DENY" and "default-src 'self'" in r.headers["content-security-policy"]
    assert "strict-transport-security" not in r.headers          # plain-http localhost
    assert "csrf-token" not in r.text and "Sign out" not in r.text


def test_local_projects_are_owned_by_the_local_owner(client):
    pid = make_project(client)
    assert client.app.state.repo.get_project(pid)["owner_id"] == "local"


def test_cloud_data_layer_fails_closed_without_a_principal():
    docs, objects = InMemoryDocumentStore(), InMemoryObjectStore()
    repo, arepo = FirestoreRepository(docs, objects), FirestoreAssessmentRepository(docs, objects)
    for call in (lambda: repo.list_projects(), lambda: repo.create_project("x"), lambda: repo.get_project(1),
                 lambda: arepo.list_findings(1), lambda: arepo.get_report(1, 1)):
        with pytest.raises(NotAuthenticated):
            call()
    store = CloudFileStorage(objects, Path("/tmp"), 1024, frozenset({".apk"}))
    with pytest.raises(NotAuthenticated):
        store.object_name(1, "abc.apk")
    with pytest.raises(NotAuthenticated):
        CloudReportStore(objects, Path("/tmp")).object_name(1, "r.pdf")


def test_cloud_repository_rejects_spoofed_owner():
    docs, objects = InMemoryDocumentStore(), InMemoryObjectStore()
    token = set_principal(Principal(*USER_A))
    try:
        with pytest.raises(PermissionError):
            FirestoreRepository(docs, objects).create_project("x", owner_id="someone-else")
        assert docs.paths("users/") == []
    finally:
        reset_principal(token)


@pytest.mark.parametrize("name", ["../x.apk", "a/b.apk", ".hidden.apk", ""])
def test_cloud_object_names_cannot_be_steered(name):
    token = set_principal(Principal(*USER_A))
    try:
        store = CloudFileStorage(InMemoryObjectStore(), Path("/tmp"), 1024, frozenset({".apk"}))
        with pytest.raises(Exception):
            store.object_name(1, name)
        with pytest.raises(ValueError):
            CloudReportStore(InMemoryObjectStore(), Path("/tmp")).object_name(1, name or ".pdf")
    finally:
        reset_principal(token)


def test_principal_does_not_leak_between_requests(cloud, alice):
    assert alice.get("/").status_code == 200
    with cloud.client() as anon:
        assert anon.get("/").status_code == 401
    assert alice.get("/").status_code == 200
