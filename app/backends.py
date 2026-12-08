"""Configuration-driven selection of the persistence and storage backends.

LOCAL (default):  Repository / AssessmentRepository on SQLite, FileStorage + LocalReportStore on disk.
CLOUD:            FirestoreRepository / FirestoreAssessmentRepository, CloudFileStorage +
                  CloudReportStore on a private Cloud Storage bucket, Firebase Auth verifier.

Both sets expose identical interfaces, so routers, the findings lifecycle, the rule engine, the
analysis engine and the report generator are shared and unaware of which backend is in use.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.config import Settings


@dataclass
class Backends:
    repo: Any
    arepo: Any
    storage: Any
    report_store: Any
    verifier: Any = None          # cloud only


@dataclass
class CloudServices:
    """Low-level cloud clients. Production builds them from settings; tests inject fakes."""
    docs: Any
    objects: Any
    verifier: Any


def build_local(settings: Settings) -> Backends:
    from app.assessment_repository import AssessmentRepository
    from app.database import Database
    from app.repository import Repository
    from app.services.storage import FileStorage, LocalReportStore

    settings.data_dir.mkdir(parents=True, exist_ok=True)
    db = Database(settings.db_path)
    db.init()
    return Backends(
        repo=Repository(db),
        arepo=AssessmentRepository(db),
        storage=FileStorage(settings.upload_dir, settings.max_upload_bytes, settings.allowed_extensions),
        report_store=LocalReportStore(settings.reports_dir),
    )


def build_cloud(settings: Settings, services: CloudServices | None = None) -> Backends:
    from app.cloud.cloud_storage import CloudFileStorage, CloudReportStore
    from app.cloud.firestore_repository import FirestoreAssessmentRepository, FirestoreRepository

    if services is None:
        from app.cloud.auth import FirebaseAuthVerifier
        from app.cloud.document_store import FirestoreDocumentStore
        from app.cloud.object_store import GcsObjectStore
        services = CloudServices(docs=FirestoreDocumentStore.from_settings(settings),
                                 objects=GcsObjectStore.from_settings(settings),
                                 verifier=FirebaseAuthVerifier(settings.gcp_project))
    return Backends(
        repo=FirestoreRepository(services.docs, services.objects),
        arepo=FirestoreAssessmentRepository(services.docs, services.objects),
        storage=CloudFileStorage(services.objects, settings.tmp_dir, settings.max_upload_bytes,
                                 settings.allowed_extensions, settings.signed_url_downloads),
        report_store=CloudReportStore(services.objects, settings.tmp_dir, settings.signed_url_downloads),
        verifier=services.verifier,
    )


def build_backends(settings: Settings, services: CloudServices | None = None) -> Backends:
    settings.validate()
    return build_cloud(settings, services) if settings.is_cloud else build_local(settings)
