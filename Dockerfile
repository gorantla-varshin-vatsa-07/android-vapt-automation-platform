# Cloud Run image for Assessment Manager (cloud mode).
# Contains only the application package and its runtime dependencies: no tests, fixtures,
# SQLite databases, uploads, reports, .env files or credentials (see .dockerignore).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv

COPY requirements-cloud.txt .
RUN pip install --no-cache-dir -r requirements-cloud.txt \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser

COPY --chown=root:root app ./app

# Cloud mode; every other setting comes from the Cloud Run service configuration / Secret Manager.
# /tmp is Cloud Run's in-memory scratch space: APK copies and PDFs live there only for one request.
ENV ASSESS_MODE=cloud \
    ASSESS_TMP_DIR=/tmp \
    PORT=8080 \
    WEB_CONCURRENCY=2

# Application code is root-owned and read-only for the runtime user.
USER 10001
EXPOSE 8080

# Uvicorn's own process manager runs WEB_CONCURRENCY workers on Cloud Run's $PORT.
# Proxy headers are trusted because the container is only reachable through Google's front end.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT} --workers ${WEB_CONCURRENCY} --proxy-headers --forwarded-allow-ips='*' --timeout-graceful-shutdown 20 --no-server-header"]
