"""Firebase Authentication for cloud mode: server-side verification, sessions, CSRF.

Flow
1. ``GET /auth/login`` serves the sign-in page. The browser signs in with the Firebase JS SDK
   (email/password and/or Google, per ``ASSESS_AUTH_PROVIDERS``) and obtains a short-lived ID token.
2. ``POST /auth/session`` sends that ID token once. The server verifies it with the Firebase Admin
   SDK (signature, audience, expiry, revocation), requires a *fresh* sign-in (auth_time < 5 min),
   checks the allow-list and e-mail verification, and exchanges it for a Firebase *session cookie*.
3. The session cookie is set as ``__session`` (HttpOnly, Secure, SameSite=Lax). ``__session`` is
   the only cookie Firebase Hosting forwards to Cloud Run.
4. ``AuthMiddleware`` verifies that cookie on the server for every request except the public
   endpoints below, and sets the request principal. Nothing is trusted from the browser: no user id,
   owner id, or role is ever read from a form, header or query string.
5. State-changing requests additionally need a CSRF token (HMAC of the session, keyed by
   ``ASSESS_SESSION_SECRET``) and, when the browser sends one, an allowed ``Origin``.

Tokens, cookies and secrets are never logged.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
import time
from datetime import timedelta
from typing import Any, Protocol
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse

from app.principal import Principal, reset_principal, set_principal

log = logging.getLogger("assess.auth")

SESSION_COOKIE = "__session"
CSRF_FIELD = "csrf_token"
CSRF_HEADER = "x-csrf-token"
PUBLIC_PATHS = frozenset({"/auth/login", "/auth/session", "/health"})
PUBLIC_PREFIXES = ("/static/",)
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
FRESH_SIGN_IN_SECONDS = 5 * 60
VERIFY_CACHE_SECONDS = 60
PROVIDER_CLAIMS = {"password": "password", "google": "google.com"}


class AuthError(Exception):
    """Authentication failed. The message is safe to show; details stay server-side."""


class AuthVerifier(Protocol):
    def verify_id_token(self, id_token: str) -> dict[str, Any]: ...
    def create_session_cookie(self, id_token: str, expires_in: timedelta) -> str: ...
    def verify_session_cookie(self, cookie: str) -> dict[str, Any]: ...
    def revoke(self, uid: str) -> None: ...


class FirebaseAuthVerifier:
    """Firebase Admin SDK, authenticated with Application Default Credentials (no key files)."""

    def __init__(self, project_id: str) -> None:
        import firebase_admin
        from firebase_admin import auth
        self._auth = auth
        try:
            self._app = firebase_admin.get_app("assessment-manager")
        except ValueError:
            self._app = firebase_admin.initialize_app(options={"projectId": project_id}, name="assessment-manager")

    def verify_id_token(self, id_token: str) -> dict[str, Any]:
        try:
            return self._auth.verify_id_token(id_token, app=self._app, check_revoked=True)
        except Exception as exc:  # invalid, expired, revoked, disabled user ...
            raise AuthError("Sign-in could not be verified.") from exc

    def create_session_cookie(self, id_token: str, expires_in: timedelta) -> str:
        try:
            return self._auth.create_session_cookie(id_token, expires_in=expires_in, app=self._app)
        except Exception as exc:
            raise AuthError("A session could not be created.") from exc

    def verify_session_cookie(self, cookie: str) -> dict[str, Any]:
        try:
            return self._auth.verify_session_cookie(cookie, check_revoked=True, app=self._app)
        except Exception as exc:
            raise AuthError("Session is invalid or expired.") from exc

    def revoke(self, uid: str) -> None:
        try:
            self._auth.revoke_refresh_tokens(uid, app=self._app)
        except Exception:
            log.warning("token revocation failed for a signed-out user")


def authorize(claims: dict[str, Any], settings) -> Principal:
    """Decide whether verified claims may use the platform. Fails closed."""
    uid = claims.get("uid") or claims.get("sub")
    email = (claims.get("email") or "").strip().lower()
    if not uid or not email:
        raise AuthError("This account cannot be used here.")
    provider = (claims.get("firebase") or {}).get("sign_in_provider")
    allowed_providers = {PROVIDER_CLAIMS[p] for p in settings.auth_providers if p in PROVIDER_CLAIMS}
    if provider not in allowed_providers:
        raise AuthError("This sign-in method is not enabled.")
    if settings.require_email_verified and not claims.get("email_verified"):
        raise AuthError("This account's e-mail address is not verified.")
    domain = email.rsplit("@", 1)[-1]
    if email not in settings.allowed_emails and domain not in settings.allowed_email_domains:
        raise AuthError("This account is not authorised for the assessment platform.")
    return Principal(uid=str(uid), email=email)


def csrf_token(secret: str, session_cookie: str) -> str:
    digest = hashlib.sha256(session_cookie.encode()).hexdigest()
    return hmac.new(secret.encode(), f"csrf|{digest}".encode(), hashlib.sha256).hexdigest()


def _cookie_from_scope(scope) -> str | None:
    for name, value in scope.get("headers", []):
        if name == b"cookie":
            for part in value.decode("latin-1").split(";"):
                key, _, val = part.strip().partition("=")
                if key == SESSION_COOKIE and val:
                    return val
    return None


def _header(scope, wanted: bytes) -> str | None:
    for name, value in scope.get("headers", []):
        if name == wanted:
            return value.decode("latin-1")
    return None


class VerifyCache:
    """Short-lived cache of verified sessions, keyed by a hash of the cookie (never the cookie)."""

    def __init__(self, ttl: float) -> None:
        self.ttl = ttl
        self._items: dict[str, tuple[float, dict]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> dict | None:
        with self._lock:
            hit = self._items.get(key)
            if hit and hit[0] > time.monotonic():
                return hit[1]
            self._items.pop(key, None)
            return None

    def put(self, key: str, claims: dict) -> None:
        with self._lock:
            if len(self._items) > 5000:
                self._items.clear()
            self._items[key] = (time.monotonic() + self.ttl, claims)

    def drop(self, key: str) -> None:
        with self._lock:
            self._items.pop(key, None)


class AuthMiddleware:
    """Pure ASGI middleware: every non-public request must carry a valid, authorised session."""

    def __init__(self, app, settings, verifier: AuthVerifier, cache: "VerifyCache | None" = None) -> None:
        self.app = app
        self.settings = settings
        self.verifier = verifier
        self.cache = cache or VerifyCache(VERIFY_CACHE_SECONDS)

    @staticmethod
    def is_public(path: str) -> bool:
        return path in PUBLIC_PATHS or path.startswith(PUBLIC_PREFIXES)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        if self.is_public(path):
            return await self.app(scope, receive, send)
        cookie = _cookie_from_scope(scope)
        principal = None
        if cookie:
            key = hashlib.sha256(cookie.encode()).hexdigest()
            claims = self.cache.get(key)
            try:
                if claims is None:
                    claims = self.verifier.verify_session_cookie(cookie)
                principal = authorize(claims, self.settings)
                self.cache.put(key, claims)
            except AuthError:
                self.cache.drop(key)
                principal = None
        if principal is None:
            return await self._deny(scope, receive, send)
        state = scope.setdefault("state", {})
        state["user"] = principal
        state["csrf_token"] = csrf_token(self.settings.session_secret, cookie)
        state["session_key"] = hashlib.sha256(cookie.encode()).hexdigest()
        token = set_principal(principal)
        try:
            await self.app(scope, receive, send)
        finally:
            reset_principal(token)

    async def _deny(self, scope, receive, send):
        accept = _header(scope, b"accept") or ""
        if scope.get("method") == "GET" and "text/html" in accept:
            target = scope.get("path", "/")
            response = RedirectResponse(f"/auth/login?next={quote(target)}", status_code=303)
        else:
            response = JSONResponse({"detail": "Authentication required."}, status_code=401)
        response.headers["Cache-Control"] = "no-store"
        await response(scope, receive, send)


def _origin_allowed(request: Request, settings) -> bool:
    origin = request.headers.get("origin")
    if origin is None:
        # Browsers send Origin on cross-site POSTs; a missing Origin is a same-origin or
        # non-browser client, which still needs the CSRF token below.
        return request.headers.get("sec-fetch-site", "same-origin") in ("same-origin", "none")
    origin = origin.rstrip("/")
    own = f"{request.url.scheme}://{request.headers.get('host', '')}"
    return origin in settings.effective_origins or origin == own


async def csrf_protect(request: Request) -> None:
    """Router dependency: state-changing requests need an allowed Origin and a valid CSRF token."""
    if request.method not in UNSAFE_METHODS:
        return
    settings = request.app.state.settings
    if not _origin_allowed(request, settings):
        raise HTTPException(status_code=403, detail="Cross-site request blocked.")
    expected = getattr(request.state, "csrf_token", None)
    supplied = request.headers.get(CSRF_HEADER)
    if not supplied:
        try:
            form = await request.form()   # cached by Starlette; the endpoint re-reads the same form
            supplied = form.get(CSRF_FIELD)
        except Exception:
            supplied = None
    if not expected or not isinstance(supplied, str) or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=403, detail="The form expired or is invalid. Reload the page and retry.")


def build_router(settings, verifier: AuthVerifier, cache: VerifyCache) -> APIRouter:
    router = APIRouter(tags=["auth"])

    @router.get("/auth/login")
    def login_page(request: Request, next: str = "/"):
        safe_next = next if next.startswith("/") and not next.startswith("//") and "\\" not in next else "/"
        config = {"apiKey": settings.firebase_api_key, "authDomain": settings.firebase_auth_domain,
                  "projectId": settings.gcp_project}
        return request.app.state.templates.TemplateResponse(
            request, "login.html", {"firebase_config": json.dumps(config), "next_url": safe_next,
                                    "providers": sorted(settings.auth_providers)})

    @router.post("/auth/session")
    async def create_session(request: Request):
        if not _origin_allowed(request, settings):
            raise HTTPException(status_code=403, detail="Cross-site request blocked.")
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid request.") from None
        id_token = body.get("idToken") if isinstance(body, dict) else None
        if not isinstance(id_token, str) or not 20 < len(id_token) < 8192:
            raise HTTPException(status_code=400, detail="Invalid request.")
        try:
            claims = verifier.verify_id_token(id_token)
            # Login CSRF / token replay defence: only a sign-in made in the last few minutes.
            if time.time() - float(claims.get("auth_time", 0)) > FRESH_SIGN_IN_SECONDS:
                raise AuthError("Please sign in again.")
            principal = authorize(claims, settings)
            cookie = verifier.create_session_cookie(id_token, timedelta(hours=settings.session_hours))
        except AuthError as exc:
            log.info("sign-in refused")
            raise HTTPException(status_code=403, detail=str(exc)) from None
        response = JSONResponse({"ok": True, "email": principal.email})
        response.set_cookie(SESSION_COOKIE, cookie, max_age=settings.session_hours * 3600, httponly=True,
                            secure=settings.cookie_secure, samesite="lax", path="/")
        return response

    @router.post("/auth/logout")
    async def logout(request: Request):
        await csrf_protect(request)
        user = getattr(request.state, "user", None)
        if user is not None:
            verifier.revoke(user.uid)
            cache.drop(getattr(request.state, "session_key", ""))
        response = RedirectResponse("/auth/login", status_code=303)
        response.delete_cookie(SESSION_COOKIE, path="/", secure=settings.cookie_secure, httponly=True,
                               samesite="lax")
        return response

    return router
