from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_startup_creates_database_and_upload_dir(tmp_path):
    settings = Settings(data_dir=tmp_path / "fresh")
    create_app(settings)
    assert settings.db_path.is_file()
    assert settings.upload_dir.is_dir()


def test_module_level_app_is_importable():
    from app.main import app
    assert app.title == "Assessment Manager"


def test_dashboard_empty(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "No projects yet" in r.text


def test_static_css(client):
    r = client.get("/static/style.css")
    assert r.status_code == 200 and "text/css" in r.headers["content-type"]


def test_unknown_route_renders_404(client):
    r = client.get("/nope")
    assert r.status_code == 404 and "Error 404" in r.text


def test_invalid_path_param_renders_422(client):
    r = client.get("/projects/not-a-number")
    assert r.status_code == 422 and "invalid input" in r.text


def test_data_persists_across_app_instances(settings):
    with TestClient(create_app(settings)) as c:
        c.post("/projects", data={"name": "Persisted"})
    with TestClient(create_app(settings)) as c:
        assert "Persisted" in c.get("/").text
