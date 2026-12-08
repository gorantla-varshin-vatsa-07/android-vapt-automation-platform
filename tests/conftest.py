import os
import re
import tempfile
from pathlib import Path

# Keep the module-level app (app.main:app) from writing into the repo's ./data.
os.environ.setdefault("ASSESS_DATA_DIR", tempfile.mkdtemp(prefix="assess-import-"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
REAL_APK = FIXTURES / "binaryeye-1.75.4.apk"


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(data_dir=tmp_path / "data", max_upload_bytes=1024 * 1024)


@pytest.fixture
def big_settings(tmp_path) -> Settings:
    return Settings(data_dir=tmp_path / "data", max_upload_bytes=50 * 1024 * 1024)


@pytest.fixture
def client(settings):
    with TestClient(create_app(settings)) as c:
        yield c


@pytest.fixture
def big_client(big_settings):
    with TestClient(create_app(big_settings)) as c:
        yield c


def make_project(client, name="Demo") -> int:
    r = client.post("/projects", data={"name": name, "client": "Acme", "description": "Test"},
                    follow_redirects=False)
    assert r.status_code == 303
    return int(r.headers["location"].rsplit("/", 1)[1])


@pytest.fixture
def project_id(client) -> int:
    return make_project(client)


def upload(client, project_id, name, content, content_type="application/octet-stream"):
    return client.post(f"/projects/{project_id}/files", files={"file": (name, content, content_type)},
                       follow_redirects=False)


def only_file_id(client, project_id) -> int:
    page = client.get(f"/projects/{project_id}").text
    ids = re.findall(rf"/projects/{project_id}/files/(\d+)/download", page)
    assert len(ids) == 1, ids
    return int(ids[0])
