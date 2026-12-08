"""The cloud layer adds no execution path and no third-party network calls."""
import ast
import socket
import subprocess
from pathlib import Path

import pytest

import app
from tests.cloud_support import alice, cloud  # noqa: F401
from tests.conftest import REAL_APK, make_project, upload
from tests.helpers import findings, run_static

APP_DIR = Path(app.__file__).parent
CLOUD_MODULES = sorted([*APP_DIR.glob("cloud/*.py"), APP_DIR / "backends.py", APP_DIR / "principal.py",
                        APP_DIR / "security.py", APP_DIR / "services/storage.py", APP_DIR / "main.py",
                        APP_DIR / "config.py", APP_DIR / "routers/files.py"])
FORBIDDEN_IMPORTS = {"subprocess", "ctypes", "runpy", "multiprocessing", "pty", "pickle", "marshal", "requests",
                     "httpx", "paramiko", "frida", "ppadb", "adbutils"}
FORBIDDEN_NAMES = {"eval", "exec", "__import__", "compile"}
FORBIDDEN_ATTRS = {"system", "popen", "spawnv", "posix_spawn", "execv", "execve", "startfile", "extractall",
                   "extract", "fork", "chmod"}


@pytest.mark.parametrize("path", CLOUD_MODULES, ids=lambda p: p.name)
def test_no_execution_primitives_in_cloud_layer(path):
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            assert not {a.name.split(".")[0] for a in node.names} & FORBIDDEN_IMPORTS, path
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in FORBIDDEN_IMPORTS, (path, node.module)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_NAMES, (path, node.func.id)
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in FORBIDDEN_ATTRS, (path, node.func.attr)


def test_cloud_modules_only_talk_to_google_services():
    """Network access in the cloud layer goes only through the Google client libraries."""
    for path in CLOUD_MODULES:
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] in ("urllib",):
                assert node.module == "urllib.parse", (path, node.module)   # quoting only, no requests
            if isinstance(node, ast.Import):
                for a in node.names:
                    top = a.name.split(".")[0]
                    assert top not in ("socket", "http", "urllib") or a.name == "urllib.parse", (path, a.name)


def test_cloud_workflow_launches_nothing_and_opens_no_connections(cloud, alice, monkeypatch):
    def boom(*a, **k):
        raise AssertionError(f"forbidden: {a!r}")
    for name in ("Popen", "run", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    pid = make_project(alice)
    assert upload(alice, pid, "binaryeye.apk", REAL_APK.read_bytes()).status_code == 303
    run_static(alice, pid)
    assert findings(alice, pid)
    assert alice.post(f"/projects/{pid}/reports", follow_redirects=False).status_code == 303
