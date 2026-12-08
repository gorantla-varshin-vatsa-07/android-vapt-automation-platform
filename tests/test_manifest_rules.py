"""Phase 1: manifest rules produce candidates from evidence only."""
from tests.apk_builder import El, Ref, build_apk, default_manifest, encode_arsc, encode_axml
from tests.helpers import apk_target, candidates, real_target, run_rule


def target(tmp_path, manifest=None, **kw):
    return apk_target(tmp_path, build_apk(manifest, **kw))


def test_debuggable_true_positive_and_negative(tmp_path):
    (f,) = candidates("DEBUGGABLE", target(tmp_path, default_manifest(app_attrs={"debuggable": True})))
    assert (f.severity, f.confidence, f.status) == ("high", "high", "candidate")
    assert f.evidence[0].source_ref == "app.debuggable"
    found, suppressed = run_rule("DEBUGGABLE", target(tmp_path))
    assert found == [] and suppressed


def test_debuggable_unresolved_reference_is_low_confidence(tmp_path):
    (f,) = candidates("DEBUGGABLE", target(tmp_path, default_manifest(app_attrs={"debuggable": Ref(0x7F050001)})))
    assert f.confidence == "low"


def test_backup_variants(tmp_path):
    (explicit,) = candidates("BACKUP_ENABLED", target(tmp_path, default_manifest(app_attrs={"allowBackup": True})))
    assert (explicit.severity, explicit.confidence) == ("medium", "medium")
    (default,) = candidates("BACKUP_ENABLED", target(tmp_path))
    assert default.confidence == "low"
    (rules,) = candidates("BACKUP_ENABLED", target(tmp_path, default_manifest(
        app_attrs={"allowBackup": True, "fullBackupContent": Ref(0x7F140000)})))
    assert (rules.severity, rules.confidence) == ("low", "low")
    assert candidates("BACKUP_ENABLED", target(tmp_path, default_manifest(app_attrs={"allowBackup": False}))) == []


def test_cleartext_variants(tmp_path):
    (f,) = candidates("CLEARTEXT_TRAFFIC", target(tmp_path, default_manifest(app_attrs={"usesCleartextTraffic": True})))
    assert f.confidence == "high"
    (old,) = candidates("CLEARTEXT_TRAFFIC", target(tmp_path, default_manifest(
        sdk={"minSdkVersion": 21, "targetSdkVersion": 27})))
    assert old.confidence == "medium"
    assert candidates("CLEARTEXT_TRAFFIC", target(tmp_path)) == []  # target 34, not declared


def _nsc_apk(base_permitted, domain=None):
    children = [El("base-config", {"cleartextTrafficPermitted": base_permitted})] if base_permitted is not None else []
    if domain:
        children.append(El("domain-config", {"cleartextTrafficPermitted": True}, [El("domain", {}, [], domain)]))
    nsc = encode_axml(El("network-security-config", {}, children))
    manifest = default_manifest(app_attrs={"networkSecurityConfig": Ref(0x7F010000)})
    return build_apk(manifest, arsc=encode_arsc({0: "res/xml/nsc.xml"}), extra={"res/xml/nsc.xml": nsc})


def test_network_security_config_is_parsed(tmp_path):
    (f,) = candidates("CLEARTEXT_TRAFFIC", apk_target(tmp_path, _nsc_apk(True)))
    assert f.confidence == "high" and any(e.source_ref == "nsc" for e in f.evidence)
    (d,) = candidates("CLEARTEXT_TRAFFIC", apk_target(tmp_path, _nsc_apk(False, "legacy.example.org")))
    assert d.severity == "low" and "specific domains" in d.title
    nsc = next(e for e in d.evidence if e.source_ref == "nsc").data
    assert nsc["cleartext_domains"] == ["legacy.example.org"]
    assert candidates("CLEARTEXT_TRAFFIC", apk_target(tmp_path, _nsc_apk(False))) == []


def test_exported_components_are_candidates_not_vulnerabilities(tmp_path):
    found, suppressed = run_rule("EXPORTED_COMPONENT", target(tmp_path))
    comps = {f.affected_component: f for f in found}
    # MainActivity is the launcher (suppressed); SyncService guarded by an undeclared custom permission.
    assert set(comps) == {"com.example.demo.SyncService", "com.example.demo.BootReceiver",
                          "com.example.demo.DataProvider"}
    assert all(f.status == "candidate" for f in found)
    assert comps["com.example.demo.BootReceiver"].confidence == "low"   # protected system broadcast only
    assert [m.mastg_id for m in comps["com.example.demo.DataProvider"].mappings] == ["MASTG-TEST-0355"]
    assert any("launcher" in s.reason for s in suppressed)


def test_signature_and_system_permissions_suppress(tmp_path):
    app = El("application", {}, [
        El("service", {"name": ".Tile", "exported": True, "permission": "android.permission.BIND_QUICK_SETTINGS_TILE"}),
        El("receiver", {"name": ".Sig", "exported": True, "permission": "com.t.SIG"}),
        El("activity", {"name": ".Deep", "exported": True}, [El("intent-filter", children=[
            El("action", {"name": "android.intent.action.VIEW"}), El("data", {"scheme": "lab"})])]),
        El("provider", {"name": ".Off", "authorities": "x", "exported": True, "enabled": False}),
    ])
    m = El("manifest", {"package": "com.t"}, [El("uses-sdk", {"minSdkVersion": 24, "targetSdkVersion": 34}),
                                               El("permission", {"name": "com.t.SIG", "protectionLevel": 2}), app])
    found, suppressed = run_rule("EXPORTED_COMPONENT", target(tmp_path, m))
    assert [f.affected_component for f in found] == ["com.t.Deep"]
    assert found[0].severity == "medium" and "lab" in found[0].severity_rationale
    assert len(suppressed) == 3


def test_permission_review(tmp_path):
    m = default_manifest(extra_children=[El("uses-permission", {"name": "android.permission.READ_SMS"}),
                                         El("uses-permission", {"name": "android.permission.WRITE_EXTERNAL_STORAGE",
                                                                "maxSdkVersion": 28})])
    found, suppressed = run_rule("PERMISSION_REVIEW", target(tmp_path, m))
    by = {f.affected_component: f for f in found}
    assert "android.permission.INTERNET" not in by           # normal permission
    assert "android.permission.WRITE_EXTERNAL_STORAGE" not in by  # legacy, maxSdk 28
    assert by["android.permission.READ_SMS"].severity == "medium"
    assert by["android.permission.CAMERA"].severity == "low" and by["android.permission.CAMERA"].confidence == "low"
    assert by["android.permission.READ_EXTERNAL_STORAGE"].severity == "low"  # maxSdk 32
    assert all(f.status == "candidate" for f in found)


def test_custom_permission_with_weak_protection(tmp_path):
    app = El("application", {}, [El("service", {"name": ".S", "exported": True, "permission": "com.t.WEAK"})])
    m = El("manifest", {"package": "com.t"}, [El("uses-sdk", {"targetSdkVersion": 34}),
                                               El("permission", {"name": "com.t.WEAK", "protectionLevel": 0}), app])
    found = candidates("PERMISSION_REVIEW", target(tmp_path, m))
    (custom,) = [f for f in found if f.affected_component == "com.t.WEAK"]
    assert [m.mastg_id for m in custom.mappings] == ["MASTG-TEST-0024"]
    (svc,) = candidates("EXPORTED_COMPONENT", target(tmp_path, m))
    assert "not signature-level" in svc.severity_rationale


def test_multiple_components_have_distinct_fingerprints(tmp_path):
    found = candidates("EXPORTED_COMPONENT", target(tmp_path))
    assert len({f.fingerprint for f in found}) == len(found)


def test_real_binary_eye_manifest_rules():
    t = real_target()
    assert candidates("DEBUGGABLE", t) == []
    (cleartext,) = candidates("CLEARTEXT_TRAFFIC", t)
    assert cleartext.confidence == "high"
    exported = {f.affected_component for f in candidates("EXPORTED_COMPONENT", t)}
    assert "de.markusfisch.android.binaryeye.service.ScanTileService" not in exported  # BIND_QUICK_SETTINGS_TILE
    assert "androidx.profileinstaller.ProfileInstallReceiver" not in exported  # android.permission.DUMP
    assert "de.markusfisch.android.binaryeye.activity.CameraActivity" in exported
    perms = {f.affected_component for f in candidates("PERMISSION_REVIEW", t)}
    assert perms == {"android.permission.ACCESS_FINE_LOCATION", "android.permission.BLUETOOTH_CONNECT",
                     "android.permission.CAMERA"}
