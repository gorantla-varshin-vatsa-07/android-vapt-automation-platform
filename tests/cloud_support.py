"""Fixtures for running the real application in cloud mode against the in-memory fakes."""
from __future__ import annotations

import re
from dataclasses import dataclass

import pytest
from fastapi.testclient import TestClient

from app.backends import CloudServices
from app.cloud.auth import SESSION_COOKIE
from app.config import Settings
from app.main import create_app
from tests.cloud_fakes import FakeAuthVerifier, InMemoryDocumentStore, InMemoryObjectStore

BASE = "https://assess-test.web.app"
SECRET = "s" * 48
USER_A = ("uidAlice0000000000000000001", "alice@example.org")
USER_B = ("uidBob000000000000000000002", "bob@example.org")


def cloud_settings(tmp_path, **overrides) -> Settings:
    values = dict(
        data_dir=tmp_path / "unused-local-data", max_upload_bytes=30 * 1024 * 1024, mode="cloud",
        gcp_project="assess-test", storage_bucket="assess-test-private", firebase_api_key="public-web-key",
        firebase_auth_domain="assess-test.firebaseapp.com", auth_providers=frozenset({"password", "google"}),
        allowed_emails=frozenset({USER_A[1], USER_B[1]}), session_secret=SECRET, tmp_dir=tmp_path / "tmp",
    )
    values.update(overrides)
    return Settings(**values)


@dataclass
class Cloud:
    settings: Settings
    docs: InMemoryDocumentStore
    objects: InMemoryObjectStore
    verifier: FakeAuthVerifier
    app: object

    def client(self) -> TestClient:
        return TestClient(self.app, base_url=BASE)

    def scratch_files(self) -> list:
        root = self.settings.tmp_dir
        return [p for p in root.rglob("*") if p.is_file()] if root.exists() else []


def make_cloud(tmp_path, **overrides) -> Cloud:
    settings = cloud_settings(tmp_path, **overrides)
    services = CloudServices(InMemoryDocumentStore(), InMemoryObjectStore(), FakeAuthVerifier())
    app = create_app(settings, services)
    return Cloud(settings, services.docs, services.objects, services.verifier, app)


def sign_in(cloud: Cloud, client: TestClient, user=USER_A, **token_kw) -> TestClient:
    """Sign in through the real /auth/session endpoint and attach the CSRF token like app.js does."""
    token = cloud.verifier.issue_id_token(user[0], user[1], **token_kw)
    r = client.post("/auth/session", json={"idToken": token}, headers={"Origin": BASE})
    assert r.status_code == 200, r.text
    page = client.get("/").text
    csrf = re.search(r'name="csrf-token" content="([0-9a-f]+)"', page).group(1)
    client.headers["x-csrf-token"] = csrf
    client.headers["origin"] = BASE
    return client


@pytest.fixture
def cloud(tmp_path) -> Cloud:
    return make_cloud(tmp_path)


@pytest.fixture
def alice(cloud):
    with cloud.client() as c:
        yield sign_in(cloud, c, USER_A)


@pytest.fixture
def bob(cloud):
    with cloud.client() as c:
        yield sign_in(cloud, c, USER_B)


def session_cookie(client: TestClient) -> str | None:
    return client.cookies.get(SESSION_COOKIE)
