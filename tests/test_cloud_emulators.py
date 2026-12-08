"""Real Google client adapters against the Firebase Local Emulator Suite.

Skipped unless the emulators are running. Run with:

    firebase emulators:exec --only firestore,auth,storage --project demo-assess \
        "python -m pytest tests/test_cloud_emulators.py"

This exercises the *real* google-cloud-firestore, google-cloud-storage and firebase-admin code paths
used in production (FirestoreDocumentStore, GcsObjectStore, FirebaseAuthVerifier), which the
in-memory fakes cannot. Emulators are still not Google Cloud: IAM, real bucket policies, Hosting
rewrites and Cloud Run are not covered and must be verified in a real deployment.
"""
import json
import os
import threading
import urllib.request
from datetime import timedelta

import pytest

pytestmark = pytest.mark.skipif(
    not (os.environ.get("FIRESTORE_EMULATOR_HOST") and os.environ.get("FIREBASE_AUTH_EMULATOR_HOST")),
    reason="Firebase emulators not running")

PROJECT = os.environ.get("GCLOUD_PROJECT", "demo-assess")
BUCKET = f"{PROJECT}.appspot.com"


@pytest.fixture(scope="module", autouse=True)
def _emulator_env():
    os.environ.setdefault("STORAGE_EMULATOR_HOST",
                          "http://" + os.environ.get("FIREBASE_STORAGE_EMULATOR_HOST", "127.0.0.1:9199"))
    for var in ("NO_PROXY", "no_proxy"):
        os.environ[var] = "127.0.0.1,localhost," + os.environ.get(var, "")
    yield


@pytest.fixture
def docs():
    from google.cloud import firestore

    from app.cloud.document_store import FirestoreDocumentStore
    prefix = "t" + os.urandom(4).hex() + "_"
    return FirestoreDocumentStore(firestore.Client(project=PROJECT), prefix)


@pytest.fixture
def objects():
    from google.auth.credentials import AnonymousCredentials
    from google.cloud import storage

    from app.cloud.object_store import GcsObjectStore
    client = storage.Client(project=PROJECT, credentials=AnonymousCredentials())
    return GcsObjectStore(client.bucket(BUCKET))


@pytest.fixture(scope="module")
def verifier():
    from app.cloud.auth import FirebaseAuthVerifier
    return FirebaseAuthVerifier(PROJECT)


def _sign_in(email: str, password: str) -> str:
    host = os.environ["FIREBASE_AUTH_EMULATOR_HOST"]
    url = f"http://{host}/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=demo-key"
    req = urllib.request.Request(url, data=json.dumps({"email": email, "password": password,
                                                       "returnSecureToken": True}).encode(),
                                 headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return json.load(opener.open(req))["idToken"]


def _user(email: str, verified: bool = True):
    from firebase_admin import auth
    from app.cloud.auth import FirebaseAuthVerifier
    app = FirebaseAuthVerifier(PROJECT)._app
    try:
        u = auth.get_user_by_email(email, app=app)
        auth.delete_user(u.uid, app=app)
    except auth.UserNotFoundError:
        pass
    u = auth.create_user(email=email, password="correct horse battery", email_verified=verified, app=app)
    return u.uid, _sign_in(email, "correct horse battery")


# ---- Firestore -----------------------------------------------------------------------------------
def test_firestore_adapter_semantics(docs):
    from app.cloud.document_store import AlreadyExistsError, Write
    p = "users/u1/projects/1"
    docs.commit([Write("create", p, {"id": 1, "status": "new"}), Write("create", f"{p}/notes/1", {"id": 1})])
    assert docs.get(p) == {"id": 1, "status": "new"}
    assert [i for i, _ in docs.list(f"{p}/notes")] == ["1"] and docs.count(f"{p}/notes") == 1
    assert [i for i, _ in docs.where_eq("users/u1/projects", "status", "new")] == ["1"]
    with pytest.raises(AlreadyExistsError):     # whole batch rejected
        docs.commit([Write("create", f"{p}/notes/2", {"id": 2}), Write("create", p, {"id": 1})])
    assert docs.get(f"{p}/notes/2") is None
    with pytest.raises(LookupError):
        docs.commit([Write("update", "users/u1/projects/99", {"x": 1})])
    docs.delete_tree(p)
    assert docs.get(p) is None and docs.list(f"{p}/notes") == []


def test_firestore_id_allocation_is_atomic_under_concurrency(docs):
    got, errors = [], []

    def worker():
        try:
            for _ in range(5):
                got.append(docs.allocate_ids("findings"))
        except Exception as exc:   # pragma: no cover
            errors.append(exc)
    threads = [threading.Thread(target=worker) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors and sorted(got) == list(range(1, 21))


def test_firestore_rejects_nested_arrays(docs):
    from app.cloud.document_store import Write
    with pytest.raises(Exception):
        docs.commit([Write("set", "users/u1/projects/5", {"a": [[1]]})])


# ---- Cloud Storage --------------------------------------------------------------------------------
def test_storage_adapter_semantics(objects, tmp_path):
    from app.cloud.object_store import ObjectNotFound
    key = f"users/u1/projects/{int.from_bytes(os.urandom(3), 'big') + 1}/uploads/abc.apk"
    src = tmp_path / "a.apk"
    src.write_bytes(b"PK" + os.urandom(3000))
    objects.upload_file(key, src, "application/octet-stream", {"sha256": "x", "original-name": "a.apk"})
    meta = objects.metadata(key)
    assert meta["sha256"] == "x" and meta["size"] == 3002
    dest = tmp_path / "b.apk"
    objects.download_file(key, dest)
    assert dest.read_bytes() == src.read_bytes() == objects.get_bytes(key)
    assert b"".join(objects.iter_chunks(key, 1024)) == src.read_bytes()
    prefix = key.rsplit("/uploads/", 1)[0] + "/"
    objects.put_bytes(prefix + "reports/r.pdf", b"%PDF-1.4", "application/pdf", {"sha256": "y"})
    objects.delete_prefix(prefix)
    assert objects.metadata(key) is None
    with pytest.raises(ObjectNotFound):
        objects.get_bytes(key)
    objects.delete(key)          # deleting a missing object is a no-op


def test_storage_adapter_never_overwrites(objects, tmp_path):
    from app.cloud.object_store import ObjectExists
    key = f"users/u1/projects/{int.from_bytes(os.urandom(3), 'big') + 1}/uploads/dup.apk"
    src = tmp_path / "a.apk"
    src.write_bytes(b"one")
    objects.upload_file(key, src, "application/octet-stream", {})
    src.write_bytes(b"two")
    with pytest.raises(ObjectExists):
        objects.upload_file(key, src, "application/octet-stream", {})
    assert objects.get_bytes(key) == b"one"


# ---- Firebase Authentication -------------------------------------------------------------------------
def test_auth_adapter_session_lifecycle(verifier):
    from app.cloud.auth import AuthError
    uid, id_token = _user("emu-alice@example.org")
    claims = verifier.verify_id_token(id_token)
    assert claims["uid"] == uid and claims["email_verified"] is True
    assert claims["firebase"]["sign_in_provider"] == "password"
    cookie = verifier.create_session_cookie(id_token, timedelta(hours=1))
    assert verifier.verify_session_cookie(cookie)["uid"] == uid
    with pytest.raises(AuthError):
        verifier.verify_session_cookie(cookie + "x")
    with pytest.raises(AuthError):
        verifier.verify_id_token("not-a-token")


# ---- Whole application on the real adapters ------------------------------------------------------------
def test_application_end_to_end_on_emulators(tmp_path, docs, objects, verifier):
    from fastapi.testclient import TestClient

    from app.backends import CloudServices
    from app.main import create_app
    from tests.cloud_support import BASE, cloud_settings
    from tests.conftest import REAL_APK, make_project, only_file_id, upload
    from tests.helpers import by_rule, findings, post, run_static

    alice_uid, alice_token = _user("emu-alice@example.org")
    _, bob_token = _user("emu-bob@example.org")
    _, unverified_token = _user("emu-carol@example.org", verified=False)
    settings = cloud_settings(tmp_path, gcp_project=PROJECT, storage_bucket=BUCKET,
                              allowed_emails=frozenset({"emu-alice@example.org", "emu-bob@example.org",
                                                        "emu-carol@example.org"}))
    app = create_app(settings, CloudServices(docs, objects, verifier))

    def signed_in(token):
        c = TestClient(app, base_url=BASE)
        r = c.post("/auth/session", json={"idToken": token}, headers={"Origin": BASE})
        assert r.status_code == 200, r.text
        import re
        c.headers["x-csrf-token"] = re.search(r'name="csrf-token" content="([0-9a-f]+)"', c.get("/").text).group(1)
        c.headers["origin"] = BASE
        return c

    with TestClient(app, base_url=BASE) as anon:
        assert anon.get("/").status_code == 401
        assert anon.post("/auth/session", json={"idToken": unverified_token},
                         headers={"Origin": BASE}).status_code == 403
    a, b = signed_in(alice_token), signed_in(bob_token)
    pid = make_project(a, "Emulator run")
    assert upload(a, pid, "binaryeye.apk", REAL_APK.read_bytes()).status_code == 303
    fid = only_file_id(a, pid)
    run_static(a, pid)
    items = findings(a, pid)
    assert len(items) >= 10 and {f["status"] for f in items} == {"candidate"}
    stored = docs.list(f"users/{alice_uid}/projects/{pid}/findings")
    assert len(stored) == len(items)
    ct = by_rule(items, "CLEARTEXT_TRAFFIC")[0]
    assert post(a, pid, ct["id"], "verify", notes="confirmed").status_code == 303
    assert post(a, pid, ct["id"], "severity", severity="medium", rationale="r").status_code == 303
    assert post(a, pid, ct["id"], "remediated", notes="fix").status_code == 303
    assert post(a, pid, ct["id"], "retest", result="fixed", notes="ok").status_code == 303
    assert a.post(f"/projects/{pid}/reports", follow_redirects=False).status_code == 303
    (rep_id, rep), = docs.list(f"users/{alice_uid}/projects/{pid}/reports")
    pdf = a.get(f"/projects/{pid}/reports/{rep_id}").content
    assert pdf.startswith(b"%PDF") and objects.get_bytes(rep["object_name"]) == pdf
    # Bob is denied everything of Alice's.
    for url in (f"/projects/{pid}", f"/projects/{pid}/files/{fid}/download", f"/projects/{pid}/findings.json",
                f"/projects/{pid}/reports/{rep_id}", f"/projects/{pid}/findings/{ct['id']}/json"):
        assert b.get(url).status_code == 404
    assert b.post(f"/projects/{pid}/delete").status_code == 404
    # Logout revokes the session server-side.
    old = a.cookies.get("__session")
    a.post("/auth/logout")
    with TestClient(app, base_url=BASE, cookies={"__session": old}) as stolen:
        assert stolen.get("/").status_code == 401
    docs.delete_tree(f"users/{alice_uid}/projects/{pid}")
    objects.delete_prefix(f"users/{alice_uid}/projects/{pid}/")
