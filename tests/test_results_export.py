import csv
import io

from tests.conftest import make_project, only_file_id, upload


def add(client, pid, **data):
    payload = {"title": "Hardcoded key", "category": "Secrets", "severity": "high", "detail": "In config"}
    payload.update(data)
    return client.post(f"/projects/{pid}/results", data=payload, follow_redirects=False)


def test_add_result_shows_in_table(client, project_id):
    assert add(client, project_id).status_code == 303
    page = client.get(f"/projects/{project_id}").text
    assert "Hardcoded key" in page and "High" in page


def test_result_validation(client, project_id):
    assert add(client, project_id, title=" ").status_code == 400
    assert add(client, project_id, severity="extreme").status_code == 400
    assert add(client, project_id, file_id="999").status_code == 400
    assert add(client, project_id, file_id="abc").status_code == 400


def test_result_can_link_file(client, project_id):
    upload(client, project_id, "config.json", b"{}")
    fid = only_file_id(client, project_id)
    assert add(client, project_id, file_id=str(fid)).status_code == 303
    rows = client.get(f"/projects/{project_id}/export?format=json").json()["results"]
    assert rows[0]["file_name"] == "config.json"


def test_export_csv(client, project_id):
    add(client, project_id)
    r = client.get(f"/projects/{project_id}/export?format=csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert rows[0]["title"] == "Hardcoded key" and rows[0]["severity"] == "high"


def test_export_json(client, project_id):
    add(client, project_id)
    data = client.get(f"/projects/{project_id}/export?format=json").json()
    assert data["project"]["id"] == project_id and len(data["results"]) == 1


def test_export_all_projects(client, project_id):
    other = make_project(client, "Other")
    add(client, project_id)
    add(client, other, title="Weak TLS")
    rows = list(csv.DictReader(io.StringIO(client.get("/export?format=csv").text)))
    assert {r["title"] for r in rows} == {"Hardcoded key", "Weak TLS"}


def test_export_invalid_format(client, project_id):
    assert client.get(f"/projects/{project_id}/export?format=xml").status_code == 400


def test_delete_result(client, project_id):
    add(client, project_id)
    rid = client.get(f"/projects/{project_id}/export?format=json").json()["results"][0]["id"]
    client.post(f"/projects/{project_id}/results/{rid}/delete")
    assert client.get(f"/projects/{project_id}/export?format=json").json()["results"] == []
