#!/usr/bin/env bash
# Copy the app's static assets into the Firebase Hosting public directory so Hosting serves
# /static/* from its CDN. Every other path is rewritten to Cloud Run (see firebase.json).
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf hosting/public/static
mkdir -p hosting/public/static
cp -R app/static/. hosting/public/static/
echo "Synced app/static -> hosting/public/static"
