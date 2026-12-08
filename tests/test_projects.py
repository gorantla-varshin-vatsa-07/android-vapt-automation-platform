from tests.conftest import make_project, upload


def test_create_project_redirects_and_shows_details(client):
    pid = make_project(client, "Mobile App Review")
    r = client.get(f"/projects/{pid}")
    assert r.status_code == 200
    assert "Mobile App Review" in r.text and "Acme" in r.text
    assert "Mobile App Review" in client.get("/").text


def test_create_project_requires_name(client):
    r = client.post("/projects", data={"name": "   "})
    assert r.status_code == 400 and "Project name is required" in r.text


def test_create_project_rejects_long_name(client):
    r = client.post("/projects", data={"name": "x" * 201})
    assert r.status_code == 400


def test_new_project_form(client):
    assert client.get("/projects/new").status_code == 200


def test_missing_project_404(client):
    assert client.get("/projects/999").status_code == 404


def test_status_update_and_history(client, project_id):
    r = client.post(f"/projects/{project_id}/status", data={"status": "in_progress"}, follow_redirects=False)
    assert r.status_code == 303
    page = client.get(f"/projects/{project_id}").text
    assert "New → In progress" in page


def test_invalid_status_rejected(client, project_id):
    r = client.post(f"/projects/{project_id}/status", data={"status": "bogus"})
    assert r.status_code == 400 and "Unknown status" in r.text


def test_dashboard_filters_and_counts(client):
    a = make_project(client, "Alpha")
    make_project(client, "Beta")
    client.post(f"/projects/{a}/status", data={"status": "completed"})
    r = client.get("/?status=completed")
    assert "Alpha" in r.text and "Beta" not in r.text
    assert "Beta" in client.get("/?status=unknown").text  # bad filter falls back to all


def test_delete_project_removes_files(client, project_id, settings):
    upload(client, project_id, "notes.txt", b"hello")
    assert any(settings.upload_dir.rglob("*.txt"))
    r = client.post(f"/projects/{project_id}/delete", follow_redirects=False)
    assert r.status_code == 303
    assert client.get(f"/projects/{project_id}").status_code == 404
    assert not any(settings.upload_dir.rglob("*.txt"))
