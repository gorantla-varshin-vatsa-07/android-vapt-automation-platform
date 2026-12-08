"""Mode selection and fail-closed cloud configuration."""
import pytest

from app.assessment_repository import AssessmentRepository
from app.backends import build_backends
from app.cloud.cloud_storage import CloudFileStorage, CloudReportStore
from app.cloud.firestore_repository import FirestoreAssessmentRepository, FirestoreRepository
from app.config import ConfigError, Settings, get_settings
from app.repository import Repository
from app.services.storage import FileStorage, LocalReportStore
from tests.cloud_support import cloud_settings, make_cloud

CLOUD_ENV = {
    "ASSESS_MODE": "cloud", "GOOGLE_CLOUD_PROJECT": "demo-proj", "ASSESS_STORAGE_BUCKET": "demo-private",
    "ASSESS_FIREBASE_API_KEY": "public-key", "ASSESS_FIREBASE_AUTH_DOMAIN": "demo-proj.firebaseapp.com",
    "ASSESS_SESSION_SECRET": "x" * 40, "ASSESS_ALLOWED_EMAILS": "Alice@Example.org, bob@example.org",
}


def test_local_is_the_default(monkeypatch, tmp_path):
    for key in CLOUD_ENV:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("ASSESS_DATA_DIR", str(tmp_path))
    s = get_settings()
    assert s.mode == "local" and not s.is_cloud
    assert s.max_upload_bytes == 100 * 1024 * 1024


def test_local_backends_are_sqlite_and_filesystem(tmp_path):
    b = build_backends(Settings(data_dir=tmp_path / "d"))
    assert type(b.repo) is Repository and type(b.arepo) is AssessmentRepository
    assert type(b.storage) is FileStorage and type(b.report_store) is LocalReportStore
    assert b.verifier is None and (tmp_path / "d" / "assessments.db").is_file()


def test_cloud_backends_are_firestore_and_cloud_storage(tmp_path):
    cloud = make_cloud(tmp_path)
    st = cloud.app.state
    assert isinstance(st.repo, FirestoreRepository) and isinstance(st.arepo, FirestoreAssessmentRepository)
    assert isinstance(st.storage, CloudFileStorage) and isinstance(st.report_store, CloudReportStore)
    assert not (tmp_path / "unused-local-data").exists()   # cloud mode never creates SQLite or upload dirs


def test_cloud_env_parsing(monkeypatch):
    for k, v in CLOUD_ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("ASSESS_MAX_UPLOAD_MB", "500")
    s = get_settings()
    assert s.is_cloud and s.gcp_project == "demo-proj"
    assert s.allowed_emails == {"alice@example.org", "bob@example.org"}
    assert s.max_upload_bytes == 30 * 1024 * 1024          # capped below Cloud Run's 32 MiB request limit
    assert s.auth_providers == {"password"} and s.require_email_verified and s.cookie_secure
    assert s.effective_origins == {"https://demo-proj.web.app", "https://demo-proj.firebaseapp.com"}


@pytest.mark.parametrize("missing", ["GOOGLE_CLOUD_PROJECT", "ASSESS_STORAGE_BUCKET", "ASSESS_FIREBASE_API_KEY",
                                     "ASSESS_FIREBASE_AUTH_DOMAIN", "ASSESS_SESSION_SECRET"])
def test_cloud_mode_refuses_to_start_without_required_settings(monkeypatch, missing):
    for k, v in CLOUD_ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv(missing)
    monkeypatch.delenv("GCLOUD_PROJECT", raising=False)
    with pytest.raises(ConfigError, match=missing):
        get_settings()


@pytest.mark.parametrize("override, message", [
    ({"session_secret": "short"}, "at least 32"),
    ({"allowed_emails": frozenset(), "allowed_email_domains": frozenset()}, "never open to every"),
    ({"auth_providers": frozenset({"anonymous"})}, "ASSESS_AUTH_PROVIDERS"),
    ({"mode": "hybrid"}, "ASSESS_MODE"),
])
def test_unsafe_cloud_configuration_rejected(tmp_path, override, message):
    with pytest.raises(ConfigError, match=message):
        cloud_settings(tmp_path, **override).validate()


def test_cloud_mode_has_no_public_api_docs(tmp_path):
    cloud = make_cloud(tmp_path)
    with cloud.client() as c:
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert c.get(path, follow_redirects=False).status_code in (401, 303, 404)
