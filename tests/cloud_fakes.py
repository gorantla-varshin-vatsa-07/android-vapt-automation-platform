"""In-memory stand-ins for the three cloud services, used only by the test suite.

They implement the same small interfaces as the real adapters (``FirestoreDocumentStore``,
``GcsObjectStore``, ``FirebaseAuthVerifier``) and reproduce the service behaviour the application
relies on: Firestore path rules, atomic batches, ``create`` conflicts, ``update`` of a missing
document, the 1 MiB document limit and the ban on nested arrays; Cloud Storage object-name and
prefix validation, no-overwrite uploads and string-only metadata; Firebase token and session-cookie
verification with revocation.

They contain no authorisation logic of their own, exactly like the real services when called with
the server's service account: ownership is enforced above them, in the shared repository/storage
code and the auth middleware, so the fakes cannot become a path around those checks.

Passing tests against these fakes does NOT prove a real Firebase / Cloud Run deployment works.
"""
from __future__ import annotations

import copy
import json
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from app.cloud.auth import AuthError
from app.cloud.document_store import AlreadyExistsError, DocumentTooLargeError, Write, check_path
from app.cloud.object_store import ObjectExists, ObjectNotFound, check_key, check_prefix

FIRESTORE_MAX_DOC_BYTES = 1_048_576


def _check_value(value: Any, in_array: bool = False) -> None:
    if value is None or isinstance(value, (bool, int, float, str, bytes)):
        if isinstance(value, int) and not isinstance(value, bool) and not -2**63 <= value < 2**63:
            raise ValueError("Firestore integers are 64-bit.")
        return
    if isinstance(value, (list, tuple)):
        if in_array:
            raise ValueError("Firestore does not support nested arrays.")
        for v in value:
            _check_value(v, True)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or not k:
                raise ValueError("Firestore map keys must be non-empty strings.")
            _check_value(v)
        return
    raise TypeError(f"Unsupported Firestore value type: {type(value).__name__}")


class InMemoryDocumentStore:
    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}
        self.counters: dict[str, int] = {}
        self.lock = threading.RLock()
        self.commits = 0

    @staticmethod
    def _children(docs: dict, collection: str) -> list[tuple[str, dict]]:
        prefix = collection + "/"
        return [(p[len(prefix):], d) for p, d in docs.items()
                if p.startswith(prefix) and "/" not in p[len(prefix):]]

    def get(self, path):
        check_path(path, True)
        with self.lock:
            doc = self.docs.get(path)
            return copy.deepcopy(doc) if doc is not None else None

    def list(self, collection):
        check_path(collection, False)
        with self.lock:
            return [(i, copy.deepcopy(d)) for i, d in self._children(self.docs, collection)]

    def where_eq(self, collection, field_name, value):
        return [(i, d) for i, d in self.list(collection) if d.get(field_name) == value]

    def count(self, collection):
        return len(self.list(collection))

    def commit(self, writes: list[Write]) -> None:
        if len(writes) > 500:
            raise ValueError("Too many writes for one atomic batch.")
        with self.lock:
            staged = dict(self.docs)          # apply to a copy; publish only if every write succeeds
            for w in writes:
                check_path(w.path, True)
                if w.kind != "delete":
                    _check_value(w.data)
                    size = len(w.path) + len(json.dumps(w.data, default=str).encode())
                    if size > FIRESTORE_MAX_DOC_BYTES:
                        raise DocumentTooLargeError("Record is larger than the Firestore document limit.")
                if w.kind == "create":
                    if w.path in staged:
                        raise AlreadyExistsError(w.path)
                    staged[w.path] = copy.deepcopy(w.data)
                elif w.kind == "set":
                    staged[w.path] = copy.deepcopy(w.data)
                elif w.kind == "update":
                    if w.path not in staged:
                        raise LookupError("Record not found.")
                    staged[w.path] = {**staged[w.path], **copy.deepcopy(w.data)}
                elif w.kind == "delete":
                    staged.pop(w.path, None)
                else:
                    raise ValueError(w.kind)
            self.docs = staged
            self.commits += 1

    def allocate_ids(self, name, n=1):
        check_path(name, False)
        with self.lock:
            first = self.counters.get(name, 0) + 1
            self.counters[name] = first + n - 1
            return first

    def delete_tree(self, path):
        check_path(path, True)
        with self.lock:
            self.docs = {p: d for p, d in self.docs.items() if p != path and not p.startswith(path + "/")}

    # test helpers
    def paths(self, prefix: str = "") -> list[str]:
        return sorted(p for p in self.docs if p.startswith(prefix))


class InMemoryObjectStore:
    def __init__(self) -> None:
        self.objects: dict[str, dict[str, Any]] = {}
        self.lock = threading.RLock()
        self.signed: list[str] = []

    def _put(self, key, data: bytes, content_type, metadata, if_absent):
        check_key(key)
        if any(not isinstance(k, str) or not isinstance(v, str) for k, v in metadata.items()):
            raise TypeError("Object metadata must be strings.")
        with self.lock:
            if if_absent and key in self.objects:
                raise ObjectExists(key)
            self.objects[key] = {"data": bytes(data), "content_type": content_type, "metadata": dict(metadata)}

    def upload_file(self, key, src, content_type, metadata, if_absent=True):
        self._put(key, Path(src).read_bytes(), content_type, metadata, if_absent)

    def download_file(self, key, dest):
        check_key(key)
        with self.lock:
            obj = self.objects.get(key)
        if obj is None:
            raise ObjectNotFound(key)
        with open(dest, "wb") as fh:
            fh.write(obj["data"])

    def metadata(self, key):
        check_key(key)
        obj = self.objects.get(key)
        if obj is None:
            return None
        return {**obj["metadata"], "size": len(obj["data"]), "content_type": obj["content_type"]}

    def put_bytes(self, key, data, content_type, metadata):
        self._put(key, data, content_type, metadata, False)

    def get_bytes(self, key):
        check_key(key)
        obj = self.objects.get(key)
        if obj is None:
            raise ObjectNotFound(key)
        return obj["data"]

    def iter_chunks(self, key, chunk_size=1024 * 1024):
        data = self.get_bytes(key)
        for i in range(0, len(data), chunk_size):
            yield data[i:i + chunk_size]

    def delete(self, key):
        check_key(key)
        with self.lock:
            self.objects.pop(key, None)

    def delete_prefix(self, prefix):
        check_prefix(prefix)
        with self.lock:
            for k in [k for k in self.objects if k.startswith(prefix)]:
                del self.objects[k]

    def signed_url(self, key, filename, content_type, minutes=5):
        check_key(key)
        url = f"https://storage.googleapis.com/fake-bucket/{key}?X-Goog-Expires={minutes * 60}&X-Goog-Signature=fake"
        self.signed.append(key)
        return url

    def keys(self, prefix: str = "") -> list[str]:
        return sorted(k for k in self.objects if k.startswith(prefix))


class FakeAuthVerifier:
    """Issues and verifies opaque tokens the way the Admin SDK verifies Firebase-signed ones."""

    def __init__(self) -> None:
        self.id_tokens: dict[str, dict] = {}
        self.sessions: dict[str, dict] = {}
        self.revoked_at: dict[str, float] = {}
        self.verify_calls = 0

    def issue_id_token(self, uid: str, email: str, provider: str = "password", verified: bool = True,
                       auth_age_seconds: float = 0) -> str:
        token = "idt." + secrets.token_urlsafe(32)
        now = time.time()
        self.id_tokens[token] = {"uid": uid, "sub": uid, "email": email, "email_verified": verified,
                                 "auth_time": now - auth_age_seconds, "iat": now,
                                 "firebase": {"sign_in_provider": provider}}
        return token

    def _check(self, claims: dict) -> dict:
        if claims["iat"] <= self.revoked_at.get(claims["uid"], -1):
            raise AuthError("revoked")
        return dict(claims)

    def verify_id_token(self, id_token):
        claims = self.id_tokens.get(id_token)
        if claims is None:
            raise AuthError("Sign-in could not be verified.")
        return self._check(claims)

    def create_session_cookie(self, id_token, expires_in):
        claims = self.verify_id_token(id_token)
        cookie = "sess." + secrets.token_urlsafe(48)
        self.sessions[cookie] = {**claims, "iat": time.time(), "exp": time.time() + expires_in.total_seconds()}
        return cookie

    def verify_session_cookie(self, cookie):
        self.verify_calls += 1
        claims = self.sessions.get(cookie)
        if claims is None or claims["exp"] < time.time():
            raise AuthError("Session is invalid or expired.")
        return self._check(claims)

    def revoke(self, uid):
        self.revoked_at[uid] = time.time()
