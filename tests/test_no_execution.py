"""Proves inspection is read-only: no process launch, no extraction, no install, no modification."""
import ast
import hashlib
import os
import subprocess
import zipfile
from pathlib import Path

import pytest

from app.services import apk_inspector, axml, file_processing, manifest_evidence
from app.services.apk_inspector import inspect_apk
from app.services.manifest_evidence import inspect_manifest_security
from tests.apk_builder import build_apk
from tests.conftest import REAL_APK, only_file_id, upload

# Built once at import time, before any guard is installed (the builder itself writes a zip).
DEMO_APK = build_apk()
SERVICE_MODULES = [apk_inspector, axml, manifest_evidence, file_processing]


class Forbidden(AssertionError):
    pass


@pytest.fixture
def no_exec(monkeypatch):
    """Make every way of launching a process, or extracting/writing an archive, fail loudly."""
    def boom(*a, **k):
        raise Forbidden(f"forbidden call: {a!r}")

    for name in ("Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"):
        monkeypatch.setattr(subprocess, name, boom)
    for name in ("system", "popen", "execv", "execve", "execl", "execle", "execlp", "execvp", "execvpe",
                 "spawnv", "spawnve", "spawnl", "spawnle", "posix_spawn", "posix_spawnp", "fork",
                 "startfile", "chmod"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, boom)
    monkeypatch.setattr(zipfile.ZipFile, "extract", boom)
    monkeypatch.setattr(zipfile.ZipFile, "extractall", boom)
    monkeypatch.setattr(zipfile.ZipFile, "write", boom)
    monkeypatch.setattr(zipfile.ZipFile, "writestr", boom)


def _snapshot(path: Path):
    st = path.stat()
    return hashlib.sha256(path.read_bytes()).hexdigest(), st.st_size, st.st_mtime_ns, st.st_mode


def test_inspection_launches_nothing_and_changes_nothing(tmp_path, no_exec):
    apk = tmp_path / "demo.apk"
    apk.write_bytes(DEMO_APK)
    before = _snapshot(apk)
    listing_before = sorted(p.name for p in tmp_path.iterdir())
    inspect_apk(apk)
    inspect_manifest_security(apk)
    assert _snapshot(apk) == before
    assert sorted(p.name for p in tmp_path.iterdir()) == listing_before  # nothing extracted


@pytest.mark.skipif(not REAL_APK.exists(), reason="real APK fixture not present")
def test_real_apk_inspection_is_read_only(no_exec):
    before = _snapshot(REAL_APK)
    listing = sorted(os.listdir(REAL_APK.parent))
    inspect_apk(REAL_APK)
    inspect_manifest_security(REAL_APK)
    assert _snapshot(REAL_APK) == before
    assert sorted(os.listdir(REAL_APK.parent)) == listing


def test_upload_path_launches_nothing(client, project_id, settings, no_exec):
    data = DEMO_APK
    assert upload(client, project_id, "demo.apk", data).status_code == 303
    fid = only_file_id(client, project_id)
    client.post(f"/projects/{project_id}/files/{fid}/inspect")
    client.post(f"/projects/{project_id}/files/{fid}/manifest-evidence")
    files = [p for p in settings.upload_dir.rglob("*") if p.is_file()]
    assert len(files) == 1 and files[0].read_bytes() == data  # only the APK itself, unmodified
    assert files[0].stat().st_mode & 0o111 == 0  # stored without execute permission


def test_apk_download_is_served_as_opaque_attachment(client, project_id):
    upload(client, project_id, "demo.apk", build_apk())
    fid = only_file_id(client, project_id)
    r = client.get(f"/projects/{project_id}/files/{fid}/download")
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["content-disposition"].startswith("attachment")


FORBIDDEN_IMPORTS = {"subprocess", "ctypes", "importlib", "runpy", "multiprocessing", "pty", "shlex"}
FORBIDDEN_CALLS = {"system", "popen", "exec", "eval", "compile", "__import__", "extract", "extractall",
                   "spawnv", "posix_spawn", "execv", "startfile"}
FORBIDDEN_STRINGS = ("adb", "pm install", "aapt", "apksigner", "java -jar", "dalvikvm", "app_process")


@pytest.mark.parametrize("module", SERVICE_MODULES, ids=lambda m: m.__name__)
def test_service_source_has_no_execution_paths(module):
    source = Path(module.__file__).read_text()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not {a.name.split(".")[0] for a in node.names} & FORBIDDEN_IMPORTS
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in FORBIDDEN_IMPORTS
        elif isinstance(node, ast.Call):
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
            assert name not in FORBIDDEN_CALLS, f"{module.__name__} calls {name}"
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            lowered = node.value.lower()
            for s in FORBIDDEN_STRINGS:
                assert f" {s} " not in f" {lowered} ", f"{module.__name__} references {s!r}"


def test_zipfile_is_only_opened_for_reading():
    source = Path(apk_inspector.__file__).read_text()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in ("ZipFile", "open"):
            modes = [a.value for a in node.args[1:] if isinstance(a, ast.Constant)]
            assert all(m in ("r", "rb") for m in modes), modes
