"""Phase 16: no execution, no installation, no network, no exploit automation in the new modules."""
import ast
import hashlib
import json
import socket
import subprocess
from pathlib import Path

import pytest

import app
from tests.conftest import REAL_APK, make_project, upload
from tests.helpers import findings, post, run_static

APP_DIR = Path(app.__file__).parent
NEW_MODULES = sorted([*APP_DIR.glob("rules/*.py"), *APP_DIR.glob("analysis/*.py"),
                      APP_DIR / "services/dex.py", APP_DIR / "services/code_evidence.py",
                      APP_DIR / "services/source_evidence.py", APP_DIR / "services/dynamic_evidence.py",
                      APP_DIR / "services/rule_engine.py", APP_DIR / "services/findings.py",
                      APP_DIR / "services/workflow.py", APP_DIR / "services/reporting.py",
                      APP_DIR / "assessment_repository.py", APP_DIR / "routers/assessment.py",
                      APP_DIR / "routers/findings.py"])
FORBIDDEN_IMPORTS = {"subprocess", "ctypes", "importlib", "runpy", "multiprocessing", "pty", "socket", "requests",
                     "httpx", "urllib", "http", "ftplib", "smtplib", "paramiko", "frida", "ppadb", "adbutils",
                     "pickle", "marshal"}
FORBIDDEN_NAMES = {"eval", "exec", "__import__", "compile"}
FORBIDDEN_ATTRS = {"system", "popen", "spawnv", "posix_spawn", "execv", "execve", "startfile", "extractall",
                   "extract", "fork"}


@pytest.mark.parametrize("path", NEW_MODULES, ids=lambda p: p.name)
def test_no_execution_or_network_primitives(path):
    tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not {a.name.split(".")[0] for a in node.names} & FORBIDDEN_IMPORTS, path
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in FORBIDDEN_IMPORTS, (path, node.module)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_NAMES, (path, node.func.id)
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in FORBIDDEN_ATTRS, (path, node.func.attr)


@pytest.fixture
def sealed(monkeypatch):
    """Fail on any process launch or outbound connection."""
    def boom(*a, **k):
        raise AssertionError(f"forbidden: {a!r}")
    for name in ("Popen", "run", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket.socket, "connect_ex", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)


def test_complete_workflow_launches_nothing_and_sends_nothing(big_client, big_settings, sealed):
    c = big_client
    before = hashlib.sha256(REAL_APK.read_bytes()).hexdigest()
    pid = make_project(c)
    upload(c, pid, REAL_APK.name, REAL_APK.read_bytes())
    run_static(c, pid)
    c.post(f"/projects/{pid}/dynamic-evidence", data={"json_text": json.dumps([{
        "timestamp": "2026-10-08T10:00:00Z", "source_tool": "logcat", "category": "logcat",
        "event_type": "log_line", "data": "password=hunter2"}])})
    c.post(f"/projects/{pid}/rules/evaluate")
    fid = findings(c, pid)[0]["id"]
    post(c, pid, fid, "verify", notes="ok")
    c.post(f"/projects/{pid}/reports")
    (stored,) = list(big_settings.upload_dir.rglob("*.apk"))
    assert hashlib.sha256(stored.read_bytes()).hexdigest() == before  # never modified
    assert stored.stat().st_mode & 0o111 == 0
    # only the APK and generated reports exist: nothing was extracted to disk
    files = [p for p in big_settings.data_dir.rglob("*") if p.is_file()]
    assert {p.suffix for p in files} <= {".apk", ".pdf", ".db", ".db-journal"}


def test_no_install_or_device_commands_in_source():
    for path in NEW_MODULES:
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                low = f" {node.value.lower()} "
                for bad in (" adb install", " pm install", " frida -", " am start ", "burpsuite", " emulator -avd"):
                    assert bad not in low, (path, node.value)
