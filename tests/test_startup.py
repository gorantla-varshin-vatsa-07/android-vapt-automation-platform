"""Starts the real server exactly as documented and checks it serves requests."""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Talk to the local server directly, never through any configured HTTP proxy.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_uvicorn_starts_and_serves(tmp_path):
    port = _free_port()
    env = {**os.environ, "ASSESS_DATA_DIR": str(tmp_path / "data")}
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.time() + 20
        body = None
        while time.time() < deadline:
            try:
                with OPENER.open(f"http://127.0.0.1:{port}/health", timeout=1) as r:
                    body = r.read().decode()
                    break
            except OSError:  # not listening yet
                if proc.poll() is not None:
                    break
                time.sleep(0.2)
        assert body is not None, proc.stdout.read().decode() if proc.poll() is not None else "timed out"
        assert json.loads(body) == {"status": "ok"}
        with OPENER.open(f"http://127.0.0.1:{port}/", timeout=2) as r:
            assert r.status == 200
    finally:
        proc.terminate()
        proc.wait(timeout=10)
