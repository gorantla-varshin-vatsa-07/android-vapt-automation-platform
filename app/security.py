"""HTTP hardening shared by both modes: security headers, no-store caching, request size limits."""
from __future__ import annotations

from fastapi.responses import JSONResponse


def content_security_policy(settings) -> str:
    script = ["'self'"]
    connect = ["'self'"]
    frame = ["'none'"]
    if settings.is_cloud:
        # Firebase JS SDK (sign-in page only) and the Firebase Auth endpoints it calls.
        script += ["https://www.gstatic.com", "https://apis.google.com"]
        connect += ["https://identitytoolkit.googleapis.com", "https://securetoken.googleapis.com",
                    "https://www.googleapis.com"]
        if settings.firebase_auth_domain:
            frame = [f"https://{settings.firebase_auth_domain}"]   # Google sign-in popup helper
    return "; ".join([
        "default-src 'self'",
        "script-src " + " ".join(script),
        # Templates use a few inline style attributes; no inline scripts are allowed.
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "connect-src " + " ".join(connect),
        "frame-src " + " ".join(frame),
        "frame-ancestors 'none'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
    ])


class SecurityHeadersMiddleware:
    def __init__(self, app, settings) -> None:
        self.app = app
        self.headers = [
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"same-origin"),
            (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
            (b"cross-origin-opener-policy", b"same-origin-allow-popups"),
            (b"content-security-policy", content_security_policy(settings).encode()),
        ]
        if settings.is_cloud:
            self.headers.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        static = scope.get("path", "").startswith("/static/")

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", [])
                           if k.lower() not in {h for h, _ in self.headers}]
                headers += self.headers
                if not static and not any(k.lower() == b"cache-control" for k, _ in headers):
                    # Never let Firebase Hosting's CDN (or a browser) cache authenticated pages.
                    headers.append((b"cache-control", b"private, no-store"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_wrapper)


class BodySizeLimitMiddleware:
    """Reject request bodies larger than ``limit`` before they are parsed or spooled to disk."""

    def __init__(self, app, limit: int) -> None:
        self.app = app
        self.limit = limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    too_big = int(value) > self.limit
                except ValueError:
                    too_big = True
                if too_big:
                    return await self._reject(scope, receive, send)
        seen = 0

        async def limited_receive():
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.limit:
                    raise _TooLarge()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _TooLarge:
            await self._reject(scope, receive, send)

    async def _reject(self, scope, receive, send):
        await JSONResponse({"detail": "Request body is too large."}, status_code=413)(scope, receive, send)


class _TooLarge(Exception):
    pass
