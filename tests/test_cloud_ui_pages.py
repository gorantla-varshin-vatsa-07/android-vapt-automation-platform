"""The new UI pages keep cloud-mode authentication, CSRF and per-user ownership."""
import pytest

from tests.cloud_support import BASE, USER_A, alice, bob, cloud  # noqa: F401
from tests.conftest import REAL_APK, make_project, upload
from tests.helpers import findings, run_static

NEW_PAGES = ["/findings", "/reports", "/rules", "/projects/1/reports", "/projects/1/evidence?view=dynamic"]


@pytest.mark.parametrize("path", NEW_PAGES)
def test_new_pages_require_authentication(cloud, path):
    with cloud.client() as c:
        assert c.get(path, follow_redirects=False).status_code == 401


@pytest.fixture
def owned(alice):
    pid = make_project(alice, "Alice private assessment")
    upload(alice, pid, "binaryeye.apk", REAL_APK.read_bytes())
    run_static(alice, pid)
    alice.post(f"/projects/{pid}/reports")
    return pid


def test_owner_sees_own_data_on_new_pages(owned, alice):
    pid = owned
    ids = {f["id"] for f in findings(alice, pid)}
    explorer = alice.get("/findings").text
    assert ids and all(f"/projects/{pid}/findings/{i}" in explorer for i in ids)
    assert "Alice private assessment" in alice.get("/reports").text
    assert alice.get(f"/projects/{pid}/reports").status_code == 200
    assert "Alice private assessment" in alice.get("/").text


def test_other_user_sees_nothing_of_the_owner(owned, bob):
    pid = owned
    for url in ("/", "/findings", "/reports", f"/findings?project={pid}"):
        page = bob.get(url).text
        assert "Alice private assessment" not in page and f"/projects/{pid}/" not in page, url
    assert bob.get(f"/projects/{pid}/reports").status_code == 404
    assert bob.get(f"/projects/{pid}/evidence?view=dynamic").status_code == 404
    r = bob.post(f"/projects/{pid}/reports", data={"return_to": "reports"}, follow_redirects=False)
    assert r.status_code == 404


def test_return_to_forms_still_need_csrf(owned, alice):
    pid = owned
    token = alice.headers.pop("x-csrf-token")
    assert alice.post(f"/projects/{pid}/reports", data={"return_to": "reports"}).status_code == 403
    r = alice.post(f"/projects/{pid}/reports", data={"return_to": "reports", "csrf_token": token},
                   follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith(f"/projects/{pid}/reports?msg=")


def test_sidebar_shows_signed_in_user_and_sign_out(alice):
    page = alice.get("/rules").text
    assert USER_A[1] in page and 'action="/auth/logout"' in page and 'name="csrf-token"' in page
