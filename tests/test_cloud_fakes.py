"""The fakes must behave like the real services where the application depends on it."""
import pytest

from app.cloud.document_store import AlreadyExistsError, DocumentTooLargeError, Write, check_path
from app.cloud.object_store import ObjectExists, ObjectNotFound, check_key, project_prefix
from tests.cloud_fakes import InMemoryDocumentStore, InMemoryObjectStore

P = "users/u1/projects/1"


def test_batch_is_atomic_and_create_conflicts():
    s = InMemoryDocumentStore()
    s.commit([Write("create", P, {"id": 1})])
    with pytest.raises(AlreadyExistsError):
        s.commit([Write("create", f"{P}/notes/1", {"id": 1}), Write("create", P, {"id": 1})])
    assert s.get(f"{P}/notes/1") is None          # first write of the failed batch was not applied


def test_update_of_missing_document_fails_like_firestore():
    s = InMemoryDocumentStore()
    with pytest.raises(LookupError):
        s.commit([Write("update", P, {"x": 1})])


def test_document_size_limit_and_value_rules():
    s = InMemoryDocumentStore()
    with pytest.raises(DocumentTooLargeError):
        s.commit([Write("set", P, {"blob": "x" * 1_100_000})])
    with pytest.raises(ValueError, match="nested arrays"):
        s.commit([Write("set", P, {"a": [[1, 2]]})])
    with pytest.raises(TypeError):
        s.commit([Write("set", P, {"a": object()})])


@pytest.mark.parametrize("path", ["users/../projects/1", "users/u1/projects", "users//projects/1",
                                  "users/u1/projects/1/__hidden__/x", "users/a b/projects/1"])
def test_invalid_document_paths_rejected(path):
    with pytest.raises(ValueError):
        check_path(path, True)


def test_list_returns_direct_children_only_and_delete_tree():
    s = InMemoryDocumentStore()
    s.commit([Write("set", P, {"id": 1}), Write("set", f"{P}/files/1", {"id": 1}),
              Write("set", f"{P}/files/1/inspections/a", {"x": 1}), Write("set", "users/u2/projects/2", {"id": 2})])
    assert [i for i, _ in s.list(f"{P}/files")] == ["1"]
    assert [i for i, _ in s.list("users/u1/projects")] == ["1"]
    s.delete_tree(P)
    assert s.paths() == ["users/u2/projects/2"]


def test_reads_are_copies():
    s = InMemoryDocumentStore()
    s.commit([Write("set", P, {"tags": ["a"]})])
    s.get(P)["tags"].append("b")
    assert s.get(P) == {"tags": ["a"]}


def test_id_allocation_is_sequential_and_ranged():
    s = InMemoryDocumentStore()
    assert s.allocate_ids("findings") == 1
    assert s.allocate_ids("findings", 5) == 2
    assert s.allocate_ids("findings") == 7


@pytest.mark.parametrize("key", ["projects/1/uploads/a.apk", "users/u1/projects/1/uploads/../x.apk",
                                 "users/u1/projects/1/other/a.apk", "users/u1/projects/0/uploads/a.apk",
                                 "users/u 1/projects/1/uploads/a.apk", "/users/u1/projects/1/uploads/a.apk",
                                 "users/u1/projects/1/uploads/.hidden", "users/u1/projects/1/uploads//a.apk"])
def test_object_names_outside_owner_project_prefix_rejected(key):
    with pytest.raises(ValueError):
        check_key(key)


def test_object_store_never_overwrites_and_metadata_is_strings(tmp_path):
    o = InMemoryObjectStore()
    src = tmp_path / "f.apk"
    src.write_bytes(b"one")
    key = project_prefix("u1", 1) + "uploads/abc.apk"
    o.upload_file(key, src, "application/octet-stream", {"sha256": "x"})
    with pytest.raises(ObjectExists):
        o.upload_file(key, src, "application/octet-stream", {"sha256": "x"})
    with pytest.raises(TypeError):
        o.put_bytes(project_prefix("u1", 1) + "evidence/e.gz", b"", "x", {"size": 3})
    with pytest.raises(ObjectNotFound):
        o.get_bytes(project_prefix("u1", 1) + "uploads/missing.apk")


def test_prefix_delete_is_confined_to_one_project():
    o = InMemoryObjectStore()
    o.put_bytes("users/u1/projects/1/reports/a.pdf", b"a", "application/pdf", {})
    o.put_bytes("users/u1/projects/12/reports/b.pdf", b"b", "application/pdf", {})
    o.delete_prefix(project_prefix("u1", 1))
    assert o.keys() == ["users/u1/projects/12/reports/b.pdf"]       # projects/1/ does not match projects/12/
    with pytest.raises(ValueError):
        o.delete_prefix("users/u1/")
