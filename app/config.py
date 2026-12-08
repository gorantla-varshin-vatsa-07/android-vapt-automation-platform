"""Application settings, read from environment variables with local defaults.

Two deployment modes share one code base:

* ``local`` (default): FastAPI -> SQLite -> local filesystem. No authentication; bind to localhost.
* ``cloud``: Firebase Hosting -> Firebase Authentication -> Cloud Run (this app)
  -> Firestore (records) + private Cloud Storage (APKs, large evidence, PDF reports).

Cloud mode fails closed: it refuses to start unless every required setting is present.
No credential is ever read from the repository; Cloud Run supplies Application Default
Credentials through its service account, and the one secret (the session/CSRF key) comes
from Secret Manager via an environment variable.
"""
from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DEFAULT_ALLOWED_EXTENSIONS = frozenset(
    {
        # packages and archives
        ".apk", ".zip", ".tar", ".gz", ".tgz", ".tar.gz", ".jar", ".war",
        # source code
        ".py", ".js", ".ts", ".java", ".kt", ".smali", ".properties", ".c", ".cpp", ".h", ".hpp", ".cs",
        ".go", ".rb", ".php", ".rs", ".swift", ".sql", ".sh",
        # config, data and documents
        ".json", ".xml", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".csv",
        ".txt", ".md", ".log", ".html", ".css", ".pdf",
    }
)

MODES = ("local", "cloud")
# Cloud Run rejects HTTP/1 request bodies over 32 MiB, so cloud uploads are capped below that.
CLOUD_MAX_UPLOAD_MB = 30


class ConfigError(RuntimeError):
    """Raised at startup when cloud mode is missing a required setting."""


def _csv(value: str | None) -> frozenset[str]:
    return frozenset(v.strip().lower() for v in (value or "").split(",") if v.strip())


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    max_upload_bytes: int = 100 * 1024 * 1024
    allowed_extensions: frozenset[str] = field(default=DEFAULT_ALLOWED_EXTENSIONS)

    # ---- deployment mode -------------------------------------------------
    mode: str = "local"

    # ---- cloud mode (ignored in local mode) ------------------------------
    gcp_project: str = ""                     # GOOGLE_CLOUD_PROJECT
    storage_bucket: str = ""                  # private bucket for APKs, evidence, reports
    firestore_database: str = "(default)"
    firestore_prefix: str = ""                # optional collection-name prefix (isolates environments)
    firebase_api_key: str = ""                # public Web API key (identifies the project; not a secret)
    firebase_auth_domain: str = ""            # e.g. <project>.firebaseapp.com
    auth_providers: frozenset[str] = frozenset({"password"})   # password and/or google
    allowed_emails: frozenset[str] = frozenset()
    allowed_email_domains: frozenset[str] = frozenset()
    require_email_verified: bool = True
    session_secret: str = ""                  # from Secret Manager; signs CSRF tokens
    session_hours: int = 8
    allowed_origins: frozenset[str] = frozenset()
    signed_url_downloads: bool = False        # redirect downloads to 5-minute V4 signed URLs
    tmp_dir: Path = field(default_factory=lambda: Path(tempfile.gettempdir()))
    cookie_secure: bool = True

    @property
    def is_cloud(self) -> bool:
        return self.mode == "cloud"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "assessments.db"

    @property
    def upload_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def effective_origins(self) -> frozenset[str]:
        if self.allowed_origins:
            return self.allowed_origins
        if self.gcp_project:
            return frozenset({f"https://{self.gcp_project}.web.app", f"https://{self.gcp_project}.firebaseapp.com"})
        return frozenset()

    def validate(self) -> None:
        if self.mode not in MODES:
            raise ConfigError(f"ASSESS_MODE must be one of {', '.join(MODES)}.")
        if not self.is_cloud:
            return
        missing = [name for name, value in (
            ("GOOGLE_CLOUD_PROJECT", self.gcp_project),
            ("ASSESS_STORAGE_BUCKET", self.storage_bucket),
            ("ASSESS_FIREBASE_API_KEY", self.firebase_api_key),
            ("ASSESS_FIREBASE_AUTH_DOMAIN", self.firebase_auth_domain),
            ("ASSESS_SESSION_SECRET", self.session_secret),
        ) if not value]
        if missing:
            raise ConfigError("Cloud mode is missing required settings: " + ", ".join(missing))
        if len(self.session_secret) < 32:
            raise ConfigError("ASSESS_SESSION_SECRET must be at least 32 characters.")
        if not (self.allowed_emails or self.allowed_email_domains):
            raise ConfigError("Cloud mode needs ASSESS_ALLOWED_EMAILS or ASSESS_ALLOWED_EMAIL_DOMAINS: "
                              "the platform is never open to every signed-in user.")
        unknown = self.auth_providers - {"password", "google"}
        if unknown or not self.auth_providers:
            raise ConfigError("ASSESS_AUTH_PROVIDERS may contain only: password, google.")
        if not 1 <= self.session_hours <= 24 * 14:
            raise ConfigError("ASSESS_SESSION_HOURS must be between 1 and 336 (Firebase limit).")


def get_settings() -> Settings:
    mode = os.environ.get("ASSESS_MODE", "local").strip().lower() or "local"
    data_dir = Path(os.environ.get("ASSESS_DATA_DIR", BASE_DIR / "data"))
    default_mb = str(CLOUD_MAX_UPLOAD_MB) if mode == "cloud" else "100"
    max_mb = int(os.environ.get("ASSESS_MAX_UPLOAD_MB", default_mb))
    if mode == "cloud":
        max_mb = min(max_mb, CLOUD_MAX_UPLOAD_MB)
    settings = Settings(
        data_dir=data_dir,
        max_upload_bytes=max_mb * 1024 * 1024,
        mode=mode,
        gcp_project=os.environ.get("GOOGLE_CLOUD_PROJECT", os.environ.get("GCLOUD_PROJECT", "")).strip(),
        storage_bucket=os.environ.get("ASSESS_STORAGE_BUCKET", "").strip(),
        firestore_database=os.environ.get("ASSESS_FIRESTORE_DATABASE", "(default)").strip() or "(default)",
        firestore_prefix=os.environ.get("ASSESS_FIRESTORE_PREFIX", "").strip(),
        firebase_api_key=os.environ.get("ASSESS_FIREBASE_API_KEY", "").strip(),
        firebase_auth_domain=os.environ.get("ASSESS_FIREBASE_AUTH_DOMAIN", "").strip(),
        auth_providers=_csv(os.environ.get("ASSESS_AUTH_PROVIDERS", "password")),
        allowed_emails=_csv(os.environ.get("ASSESS_ALLOWED_EMAILS")),
        allowed_email_domains=_csv(os.environ.get("ASSESS_ALLOWED_EMAIL_DOMAINS")),
        require_email_verified=_bool(os.environ.get("ASSESS_REQUIRE_EMAIL_VERIFIED"), True),
        session_secret=os.environ.get("ASSESS_SESSION_SECRET", ""),
        session_hours=int(os.environ.get("ASSESS_SESSION_HOURS", "8")),
        allowed_origins=frozenset(o.strip().rstrip("/") for o in
                                  os.environ.get("ASSESS_ALLOWED_ORIGINS", "").split(",") if o.strip()),
        signed_url_downloads=_bool(os.environ.get("ASSESS_SIGNED_URL_DOWNLOADS"), False),
        tmp_dir=Path(os.environ.get("ASSESS_TMP_DIR", tempfile.gettempdir())),
        cookie_secure=_bool(os.environ.get("ASSESS_COOKIE_SECURE"), True),
    )
    settings.validate()
    return settings
