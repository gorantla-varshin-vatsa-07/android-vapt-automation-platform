"""Tests for the read-only manifest security evidence layer."""
import hashlib
import json

import pytest

from app.services.apk_inspector import ApkInspectionError
from app.services.manifest_evidence import inspect_manifest_security, protection_level_names
from tests.apk_builder import El, Ref, build_apk, default_manifest
from tests.conftest import REAL_APK, make_project, only_file_id, upload


def evidence(tmp_path, manifest=None, **kw):
    p = tmp_path / "app.apk"
    p.write_bytes(build_apk(manifest, **kw))
    return inspect_manifest_security(p)


def by_name(items):
    return {i["name"].rsplit(".", 1)[-1]: i for i in items}


# ---- application settings ---------------------------------------------------
def test_defaults_when_not_declared(tmp_path):
    app = evidence(tmp_path)["application"]
    assert app["debuggable"] | {} == app["debuggable"]
    assert (app["debuggable"]["declared"], app["debuggable"]["effective"]) == (False, False)
    assert (app["allow_backup"]["declared"], app["allow_backup"]["effective"]) == (False, True)
    c = app["uses_cleartext_traffic"]
    assert (c["declared"], c["effective"]) == (False, False) and "targetSdk >= 28" in c["basis"]


def test_declared_settings(tmp_path):
    m = default_manifest(app_attrs={"label": "X", "debuggable": True, "allowBackup": False,
                                    "usesCleartextTraffic": True})
    app = evidence(tmp_path, m)["application"]
    assert app["debuggable"] == {
        "evidence_id": "app.debuggable",
        "source": "AndroidManifest.xml:/manifest/application/@android:debuggable",
        "declared": True, "declared_value": True, "effective": True, "basis": "declared in manifest"}
    assert (app["allow_backup"]["declared_value"], app["allow_backup"]["effective"]) == (False, False)
    assert app["uses_cleartext_traffic"]["effective"] is True


def test_cleartext_default_for_old_target(tmp_path):
    c = evidence(tmp_path, default_manifest(sdk={"minSdkVersion": 21, "targetSdkVersion": 27}))
    c = c["application"]["uses_cleartext_traffic"]
    assert c["effective"] is True and "targetSdk < 28" in c["basis"]


def test_cleartext_unknown_without_target(tmp_path):
    c = evidence(tmp_path, default_manifest(sdk={}))["application"]["uses_cleartext_traffic"]
    assert c["effective"] is None


def test_network_security_config_recorded(tmp_path):
    m = default_manifest(app_attrs={"networkSecurityConfig": Ref(0x7F140005)})
    c = evidence(tmp_path, m)["application"]["uses_cleartext_traffic"]
    assert c["network_security_config"] == "@0x7f140005"
    assert c["effective"] is None and "networkSecurityConfig" in c["basis"]


def test_unresolved_reference_is_not_guessed(tmp_path):
    m = default_manifest(app_attrs={"debuggable": Ref(0x7F050001)})
    d = evidence(tmp_path, m)["application"]["debuggable"]
    assert d["declared"] is True and d["declared_value"] == "@0x7f050001"
    assert d["effective"] is None and "unresolved" in d["basis"]


def test_obfuscated_attribute_names(tmp_path):
    m = default_manifest(app_attrs={"debuggable": True, "allowBackup": False})
    app = evidence(tmp_path, m, strip_attr_names=True)["application"]
    assert app["debuggable"]["effective"] is True and app["allow_backup"]["effective"] is False


# ---- exported components ---------------------------------------------------
def test_exported_components_explicit(tmp_path):
    ev = evidence(tmp_path)
    assert ev["exported_components"] == {
        "activities": ["com.example.demo.MainActivity"],
        "services": ["com.example.demo.SyncService"],
        "receivers": ["com.example.demo.BootReceiver"],
        "providers": ["com.example.demo.DataProvider"],
    }
    acts = by_name(ev["components"]["activities"])
    assert acts["MainActivity"]["exported_basis"] == "declared in manifest"
    assert acts["MainActivity"]["intent_filters"] == [{
        "actions": ["android.intent.action.MAIN"],
        "categories": ["android.intent.category.LAUNCHER"], "data": []}]
    assert acts["SettingsActivity"]["exported"] is False
    assert acts["InternalActivity"]["exported"] is False
    assert "no intent-filter" in acts["InternalActivity"]["exported_basis"]
    svc = by_name(ev["components"]["services"])
    assert svc["SyncService"]["permission"] == "com.example.demo.BIND_SYNC"
    prov = by_name(ev["components"]["providers"])
    assert prov["DataProvider"]["authorities"] == "com.example.demo.data"
    assert prov["DataProvider"]["read_permission"] == "com.example.demo.READ"
    assert prov["FileProvider"]["exported"] is False and prov["FileProvider"]["grant_uri_permissions"] is True


def _app_with(children, sdk):
    return El("manifest", {"package": "com.t"}, [El("uses-sdk", sdk), El("application", {}, children)])


def test_implicit_export_via_intent_filter_before_android_12(tmp_path):
    f = El("intent-filter", children=[El("action", {"name": "com.t.ACTION"})])
    m = _app_with([El("activity", {"name": ".A"}, [f]), El("service", {"name": ".S"}, [f]),
                   El("receiver", {"name": ".R"}, [f])], {"minSdkVersion": 21, "targetSdkVersion": 30})
    ev = evidence(tmp_path, m)
    for kind in ("activities", "services", "receivers"):
        (c,) = ev["components"][kind]
        assert c["exported"] is True and c["exported_declared"] is False
        assert "implicitly exported" in c["exported_basis"]


def test_missing_exported_with_filter_on_android_12_target_is_unknown(tmp_path):
    f = El("intent-filter", children=[El("action", {"name": "com.t.ACTION"})])
    m = _app_with([El("activity", {"name": ".A"}, [f])], {"minSdkVersion": 21, "targetSdkVersion": 31})
    (c,) = evidence(tmp_path, m)["components"]["activities"]
    assert c["exported"] is None and "targetSdk >= 31" in c["exported_basis"]


@pytest.mark.parametrize("sdk,expected", [
    ({"minSdkVersion": 14, "targetSdkVersion": 16}, True),
    ({"minSdkVersion": 21, "targetSdkVersion": 30}, False),
    ({}, None),
])
def test_provider_default_export(tmp_path, sdk, expected):
    m = _app_with([El("provider", {"name": ".P", "authorities": "com.t.p"})], sdk)
    (p,) = evidence(tmp_path, m)["components"]["providers"]
    assert p["exported"] is expected


def test_activity_alias_and_disabled_component(tmp_path):
    m = _app_with([El("activity", {"name": ".Main", "exported": False}),
                   El("activity-alias", {"name": ".Alias", "targetActivity": ".Main", "exported": True}),
                   El("receiver", {"name": ".Off", "exported": True, "enabled": False})],
                  {"minSdkVersion": 21, "targetSdkVersion": 34})
    ev = evidence(tmp_path, m)
    alias = by_name(ev["components"]["activities"])["Alias"]
    assert alias["tag"] == "activity-alias" and alias["target_activity"] == "com.t.Main"
    assert ev["exported_components"]["activities"] == ["com.t.Alias"]
    assert ev["components"]["receivers"][0]["enabled"] is False


# ---- permissions -----------------------------------------------------------
def test_permissions(tmp_path):
    perms = evidence(tmp_path)["permissions"]
    req = {p["name"]: p for p in perms["requested"]}
    assert set(req) == {"android.permission.INTERNET", "android.permission.CAMERA",
                        "android.permission.READ_EXTERNAL_STORAGE"}
    assert req["android.permission.READ_EXTERNAL_STORAGE"]["max_sdk"] == 32
    assert req["android.permission.CAMERA"]["evidence_id"] == "permission.requested.android.permission.CAMERA"
    (decl,) = perms["declared"]
    assert decl["name"] == "com.example.demo.READ"
    assert decl["protection_level"] == 2 and decl["protection_level_names"] == ["signature"]


def test_protection_level_names():
    assert protection_level_names(0) == ["normal"]
    assert protection_level_names(0x12) == ["signature", "privileged"]
    assert protection_level_names("x") is None


# ---- evidence contract -----------------------------------------------------
def _walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            yield k, v
            yield from _walk(v)
    elif isinstance(o, list):
        for v in o:
            yield None, v
            yield from _walk(v)


def test_evidence_only_no_findings(tmp_path):
    ev = evidence(tmp_path, default_manifest(app_attrs={"debuggable": True}))
    keys = {k.lower() for k, _ in _walk(ev) if k}
    assert not {k for k in keys if any(w in k for w in ("finding", "severity", "vulnerab", "risk", "owasp"))}
    json.dumps(ev)  # JSON serialisable


def test_evidence_ids_unique_and_sourced(tmp_path):
    ev = evidence(tmp_path)
    items = [v for k, v in _walk(ev) if isinstance(v, dict) and "evidence_id" in v]
    ids = [i["evidence_id"] for i in items]
    assert len(ids) == len(set(ids)) and len(ids) >= 3 + 8 + 4
    assert all(i["source"].startswith("AndroidManifest.xml:/manifest") for i in items)


def test_sha256_and_identity(tmp_path):
    p = tmp_path / "app.apk"
    p.write_bytes(build_apk())
    ev = inspect_manifest_security(p)
    assert ev["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
    assert (ev["package_name"], ev["min_sdk"], ev["target_sdk"]) == ("com.example.demo", 24, 34)


@pytest.mark.parametrize("data", [b"not a zip", build_apk(manifest_bytes=b"\x03\x00\x08\x00garbage!")])
def test_invalid_apk_raises(tmp_path, data):
    p = tmp_path / "bad.apk"
    p.write_bytes(data)
    with pytest.raises(ApkInspectionError):
        inspect_manifest_security(p)


@pytest.mark.skipif(not REAL_APK.exists(), reason="real APK fixture not present")
def test_real_apk_evidence():
    ev = inspect_manifest_security(REAL_APK)
    app = ev["application"]
    assert (app["debuggable"]["declared"], app["debuggable"]["effective"]) == (False, False)
    assert (app["allow_backup"]["declared"], app["allow_backup"]["effective"]) == (True, True)
    assert (app["uses_cleartext_traffic"]["declared"], app["uses_cleartext_traffic"]["effective"]) == (True, True)
    assert ev["exported_components"]["services"] == ["de.markusfisch.android.binaryeye.service.ScanTileService"]
    assert ev["exported_components"]["receivers"] == ["androidx.profileinstaller.ProfileInstallReceiver"]
    assert ev["exported_components"]["providers"] == []
    assert "de.markusfisch.android.binaryeye.activity.CameraActivity" in ev["exported_components"]["activities"]
    assert len(ev["exported_components"]["activities"]) == 7
    assert len(ev["permissions"]["requested"]) == 11
    assert ev["permissions"]["declared"][0]["protection_level_names"] == ["signature"]


# ---- HTTP endpoints --------------------------------------------------------
def test_evidence_stored_on_upload_and_served(client, project_id):
    upload(client, project_id, "demo.apk", build_apk())
    fid = only_file_id(client, project_id)
    rec = client.get(f"/projects/{project_id}/files/{fid}/manifest-evidence").json()
    assert rec["status"] == "ok" and rec["inspector"] == "manifest_security_evidence"
    assert rec["metadata"]["exported_components"]["services"] == ["com.example.demo.SyncService"]
    assert rec["metadata"]["sha256_matches_upload"] is True
    page = client.get(f"/projects/{project_id}/files/{fid}").text
    assert "Manifest security evidence" in page and "app.allow_backup" in page


def test_run_evidence_on_already_uploaded_apk(client, project_id):
    upload(client, project_id, "demo.apk", build_apk())
    fid = only_file_id(client, project_id)
    repo = client.app.state.repo
    with repo.db.connect() as conn:  # simulate an APK uploaded before this layer existed
        conn.execute("DELETE FROM file_inspections WHERE inspector = 'manifest_security_evidence'")
    assert client.get(f"/projects/{project_id}/files/{fid}/manifest-evidence").status_code == 404
    r = client.post(f"/projects/{project_id}/files/{fid}/manifest-evidence")
    assert r.status_code == 200 and r.json()["metadata"]["package_name"] == "com.example.demo"
    assert repo.get_inspection(project_id, fid, "manifest_security_evidence")["status"] == "ok"
    # the base metadata inspection is untouched
    assert repo.get_inspection(project_id, fid, "apk_metadata")["status"] == "ok"


def test_evidence_failure_is_recorded_gracefully(client, project_id, settings):
    upload(client, project_id, "demo.apk", build_apk())
    fid = only_file_id(client, project_id)
    (stored,) = [p for p in settings.upload_dir.rglob("*") if p.is_file()]
    stored.write_bytes(b"corrupted after upload")
    r = client.post(f"/projects/{project_id}/files/{fid}/manifest-evidence")
    assert r.status_code == 422 and r.json()["status"] == "failed" and r.json()["error"]


def test_evidence_endpoints_for_non_apk(client, project_id):
    upload(client, project_id, "a.txt", b"x")
    fid = only_file_id(client, project_id)
    assert client.post(f"/projects/{project_id}/files/{fid}/manifest-evidence").status_code == 400
    assert client.get(f"/projects/{project_id}/files/{fid}/manifest-evidence").status_code == 404


def test_evidence_endpoint_missing_file(client):
    pid = make_project(client)
    assert client.get(f"/projects/{pid}/files/999/manifest-evidence").status_code == 404
