def test_add_and_delete_note(client, project_id):
    client.post(f"/projects/{project_id}/notes", data={"body": "Kick-off done <b>bold</b>"})
    page = client.get(f"/projects/{project_id}").text
    assert "Kick-off done &lt;b&gt;bold&lt;/b&gt;" in page  # escaped
    import re
    note_id = re.search(rf"/projects/{project_id}/notes/(\d+)/delete", page).group(1)
    client.post(f"/projects/{project_id}/notes/{note_id}/delete")
    assert "Kick-off done" not in client.get(f"/projects/{project_id}").text


def test_blank_note_rejected(client, project_id):
    r = client.post(f"/projects/{project_id}/notes", data={"body": "  "})
    assert r.status_code == 400 and "Note cannot be empty" in r.text


def test_oversized_note_rejected(client, project_id):
    r = client.post(f"/projects/{project_id}/notes", data={"body": "x" * 10_001})
    assert r.status_code == 400
