"""Firebase Authentication enforcement, sessions, CSRF and HTTP hardening in cloud mode."""
import pytest

from app.cloud.auth import SESSION_COOKIE
from tests.cloud_support import BASE, USER_A, alice, bob, cloud, session_cookie, sign_in  # noqa: F401
from tests.conftest import make_project

PROTECTED_GETS = ["/", "/projects/new", "/projects/1", "/projects/1/assessment", "/projects/1/evidence",
                  "/projects/1/findings", "/projects/1/findings.json", "/projects/1/findings/1",
                  "/projects/1/findings/1/json", "/projects/1/files/1", "/projects/1/files/1/download",
                  "/projects/1/files/1/inspection", "/projects/1/files/1/manifest-evidence",
                  "/projects/1/dynamic-evidence", "/projects/1/rule-runs/latest", "/projects/1/reports/1",
                  "/projects/1/export", "/export"]
PROTECTED_POSTS = ["/projects", "/projects/1/files", "/projects/1/static-analysis", "/projects/1/rules/evaluate",
                   "/projects/1/dynamic-evidence", "/projects/1/reports", "/projects/1/findings/1/verify",
                   "/projects/1/delete", "/projects/1/notes", "/projects/1/files/1/delete", "/auth/logout"]


@pytest.mark.parametrize("path", PROTECTED_GETS)
def test_unauthenticated_get_denied(cloud, path):
    with cloud.client() as c:
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 401 and r.json() == {"detail": "Authentication required."}
        page = c.get(path, headers={"accept": "text/html"}, follow_redirects=False)
        assert page.status_code == 303 and page.headers["location"].startswith("/auth/login?next=")


@pytest.mark.parametrize("path", PROTECTED_POSTS)
def test_unauthenticated_post_denied(cloud, path):
    with cloud.client() as c:
        assert c.post(path, data={"name": "x"}, headers={"origin": BASE}).status_code == 401
    assert cloud.docs.paths() == [] and cloud.objects.keys() == []


def test_forged_or_tampered_session_cookie_denied(cloud, alice):
    with cloud.client() as c:
        for value in ("sess.forged", session_cookie(alice) + "x", "", "null"):
            c.cookies.set(SESSION_COOKIE, value)
            assert c.get("/projects/new").status_code == 401


def test_client_supplied_identity_is_ignored(cloud):
    with cloud.client() as c:
        headers = {"x-user-id": USER_A[0], "x-goog-authenticated-user-email": USER_A[1],
                   "authorization": "Bearer anything"}
        assert c.get("/", headers=headers).status_code == 401


def test_public_endpoints(cloud):
    with cloud.client() as c:
        assert c.get("/health").json() == {"status": "ok"}
        assert c.get("/static/style.css").status_code == 200
        login = c.get("/auth/login")
        assert login.status_code == 200 and "public-web-key" in login.text   # public web config only
        assert "s" * 48 not in login.text                                    # never the server secret


def test_session_cookie_flags(cloud):
    with cloud.client() as c:
        token = cloud.verifier.issue_id_token(*USER_A)
        r = c.post("/auth/session", json={"idToken": token}, headers={"Origin": BASE})
        cookie = r.headers["set-cookie"]
        assert cookie.startswith(f"{SESSION_COOKIE}=") and "HttpOnly" in cookie and "Secure" in cookie
        assert "samesite=lax" in cookie.lower() and "Path=/" in cookie


@pytest.mark.parametrize("kwargs, user", [
    ({}, ("uidMallory000000000000000003", "mallory@evil.test")),       # not on the allow-list
    ({"verified": False}, USER_A),                                      # unverified e-mail
    ({"auth_age_seconds": 3600}, USER_A),                               # stale sign-in (token replay)
    ({"provider": "anonymous"}, USER_A),                                # provider not enabled
])
def test_sign_in_refused(cloud, kwargs, user):
    with cloud.client() as c:
        token = cloud.verifier.issue_id_token(user[0], user[1], **kwargs)
        r = c.post("/auth/session", json={"idToken": token}, headers={"Origin": BASE})
        assert r.status_code == 403 and SESSION_COOKIE not in r.headers.get("set-cookie", "")


def test_sign_in_rejects_cross_site_and_garbage(cloud):
    with cloud.client() as c:
        token = cloud.verifier.issue_id_token(*USER_A)
        assert c.post("/auth/session", json={"idToken": token}, headers={"Origin": "https://evil.test"}).status_code == 403
        assert c.post("/auth/session", json={"idToken": "x" * 40}, headers={"Origin": BASE}).status_code == 403
        assert c.post("/auth/session", content=b"not json", headers={"Origin": BASE}).status_code == 400


def test_allowed_domain_sign_in(tmp_path):
    from tests.cloud_support import make_cloud
    cloud = make_cloud(tmp_path, allowed_emails=frozenset(), allowed_email_domains=frozenset({"corp.example"}))
    with cloud.client() as c:
        sign_in(cloud, c, ("uidCarol00000000000000000004", "carol@corp.example"))
        assert c.get("/").status_code == 200


def test_csrf_token_required_for_state_changes(cloud, alice):
    token = alice.headers.pop("x-csrf-token")
    assert alice.post("/projects", data={"name": "No token"}).status_code == 403
    assert alice.post("/projects", data={"name": "Bad", "csrf_token": "0" * 64}).status_code == 403
    assert alice.post("/projects", data={"name": "Form token", "csrf_token": token},
                      follow_redirects=False).status_code == 303
    assert alice.post("/projects", data={"name": "Header"}, headers={"x-csrf-token": token},
                      follow_redirects=False).status_code == 303


def test_cross_origin_post_blocked_even_with_token(cloud, alice):
    r = alice.post("/projects", data={"name": "x"}, headers={"origin": "https://evil.test"})
    assert r.status_code == 403
    assert cloud.docs.paths("users/") == []


def test_csrf_token_is_bound_to_the_session(cloud, alice, bob):
    alice_token = alice.headers["x-csrf-token"]
    assert bob.post("/projects", data={"name": "x"}, headers={"x-csrf-token": alice_token}).status_code == 403


def test_logout_revokes_the_session(cloud, alice):
    old = session_cookie(alice)
    r = alice.post("/auth/logout", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/auth/login"
    with cloud.client() as c:   # a stolen copy of the old cookie no longer works
        c.cookies.set(SESSION_COOKIE, old)
        assert c.get("/").status_code == 401


def test_security_headers_and_no_caching(cloud, alice):
    r = alice.get("/")
    h = r.headers
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert "'unsafe-inline'" not in h["content-security-policy"].split("script-src")[1].split(";")[0]
    assert h["cache-control"] == "private, no-store"          # Firebase Hosting CDN must not cache pages
    assert "max-age" in h["strict-transport-security"]
    assert "access-control-allow-origin" not in h              # no CORS: same-origin only


def test_request_body_size_limit(tmp_path):
    from tests.cloud_support import make_cloud
    cloud = make_cloud(tmp_path, max_upload_bytes=1024)
    with cloud.client() as c:
        sign_in(cloud, c)
        pid = make_project(c)
        r = c.post(f"/projects/{pid}/files", files={"file": ("big.apk", b"x" * (3 * 1024 * 1024))})
        assert r.status_code == 413
    assert [k for k in cloud.objects.keys() if "/uploads/" in k] == []


def test_unexpected_errors_do_not_leak_details(cloud, alice, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("secret-internal-detail at /srv/app/db.py line 42")
    monkeypatch.setattr(type(cloud.app.state.repo), "list_projects", broken)
    from fastapi.testclient import TestClient
    with TestClient(cloud.app, base_url=BASE, raise_server_exceptions=False, cookies=alice.cookies) as c:
        r = c.get("/")
    assert r.status_code == 500
    assert "secret-internal-detail" not in r.text and "Traceback" not in r.text
