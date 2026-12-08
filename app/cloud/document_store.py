"""Minimal document-store interface used by the Firestore repositories, plus the real adapter.

The repositories (``app.cloud.firestore_repository``) talk only to this small interface, so their
persistence logic can be exercised against the in-memory fake in ``tests/cloud_fakes.py`` and
against the real Firestore (or the Firestore emulator) through ``FirestoreDocumentStore``.

Paths are slash-separated document/collection paths, e.g. ``projects/12/files/3``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Protocol

MAX_BATCH_WRITES = 500          # Firestore limit per atomic batch
_SEGMENT = re.compile(r"^[A-Za-z0-9_.\-]{1,200}$")


class AlreadyExistsError(Exception):
    """A ``create`` write targeted a document that already exists. The whole batch was rejected."""


class DocumentTooLargeError(ValueError):
    """A document would exceed Firestore's 1 MiB limit."""


@dataclass
class Write:
    kind: str                    # create | set | update | delete
    path: str
    data: dict[str, Any] = field(default_factory=dict)


def check_path(path: str, document: bool) -> str:
    parts = path.split("/")
    if any(not _SEGMENT.match(p) or p in (".", "..") or p.startswith("__") for p in parts):
        raise ValueError("Invalid document path.")
    if (len(parts) % 2 == 0) != document:
        raise ValueError("Path is not a " + ("document" if document else "collection") + " path.")
    return path


class DocumentStore(Protocol):
    def get(self, path: str) -> dict[str, Any] | None: ...
    def list(self, collection: str) -> list[tuple[str, dict[str, Any]]]: ...
    def where_eq(self, collection: str, field_name: str, value: Any) -> list[tuple[str, dict[str, Any]]]: ...
    def count(self, collection: str) -> int: ...
    def commit(self, writes: list[Write]) -> None: ...
    def allocate_ids(self, name: str, n: int = 1) -> int: ...
    def delete_tree(self, path: str) -> None: ...


class FirestoreDocumentStore:
    """Adapter over ``google.cloud.firestore.Client``.

    ``prefix`` is prepended to top-level collection names so several environments can share one
    database (for example ``staging_projects``). Authentication uses Application Default
    Credentials (the Cloud Run service account); nothing is read from files in the repository.
    """

    def __init__(self, client, prefix: str = "") -> None:
        self.client = client
        self.prefix = prefix

    @classmethod
    def from_settings(cls, settings) -> "FirestoreDocumentStore":
        from google.cloud import firestore
        client = firestore.Client(project=settings.gcp_project, database=settings.firestore_database)
        return cls(client, settings.firestore_prefix)

    def _p(self, path: str) -> str:
        return self.prefix + path

    def _doc(self, path: str):
        return self.client.document(self._p(check_path(path, True)))

    def _col(self, path: str):
        return self.client.collection(self._p(check_path(path, False)))

    def get(self, path: str) -> dict[str, Any] | None:
        snap = self._doc(path).get()
        return snap.to_dict() if snap.exists else None

    def list(self, collection: str) -> list[tuple[str, dict[str, Any]]]:
        return [(s.id, s.to_dict()) for s in self._col(collection).stream()]

    def where_eq(self, collection: str, field_name: str, value: Any) -> list[tuple[str, dict[str, Any]]]:
        from google.cloud.firestore_v1.base_query import FieldFilter
        query = self._col(collection).where(filter=FieldFilter(field_name, "==", value))
        return [(s.id, s.to_dict()) for s in query.stream()]

    def count(self, collection: str) -> int:
        result = self._col(collection).count().get()
        return int(result[0][0].value)

    def commit(self, writes: list[Write]) -> None:
        from google.api_core import exceptions as gexc
        if not writes:
            return
        if len(writes) > MAX_BATCH_WRITES:
            raise ValueError("Too many writes for one atomic batch.")
        batch = self.client.batch()
        for w in writes:
            ref = self._doc(w.path)
            if w.kind == "create":
                batch.create(ref, w.data)
            elif w.kind == "set":
                batch.set(ref, w.data)
            elif w.kind == "update":
                batch.update(ref, w.data)
            elif w.kind == "delete":
                batch.delete(ref)
            else:
                raise ValueError(f"Unknown write kind {w.kind!r}")
        try:
            batch.commit()
        except gexc.NotFound:  # update of a missing document
            raise LookupError("Record not found.") from None
        except gexc.Conflict as exc:  # ALREADY_EXISTS (AlreadyExists subclasses Conflict)
            raise AlreadyExistsError(str(exc)) from None
        except gexc.InvalidArgument as exc:
            text = str(exc).lower()
            if "maximum allowed size" in text or "too big" in text or "exceeds" in text:
                raise DocumentTooLargeError("Record is larger than the Firestore document limit.") from None
            raise

    def allocate_ids(self, name: str, n: int = 1) -> int:
        """Reserve ``n`` sequential integer ids atomically; returns the first one.

        Integer ids keep every existing URL (``/projects/{id}/findings/{id}``) unchanged.
        """
        import random
        import time

        from google.cloud import firestore
        ref = self.client.collection(self._p("counters")).document(check_path(name, False))

        def _run(txn):
            snap = ref.get(transaction=txn)
            current = int((snap.to_dict() or {}).get("value", 0)) if snap.exists else 0
            txn.set(ref, {"value": current + n})
            return current + 1

        # A counter is a single contended document; concurrent requests are retried with jittered
        # backoff instead of failing (found by the concurrency test against the Firestore emulator).
        for attempt in range(8):
            try:
                return firestore.transactional(_run)(self.client.transaction(max_attempts=10))
            except ValueError:            # "Failed to commit transaction in N attempts."
                time.sleep(min(2.0, 0.05 * (2 ** attempt)) * random.uniform(0.5, 1.5))
        raise RuntimeError("Could not allocate an id; Firestore is too contended. Retry the request.")

    def delete_tree(self, path: str) -> None:
        self.client.recursive_delete(self._doc(path))
