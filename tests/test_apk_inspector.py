"""Unit tests for the read-only APK inspection service."""
import hashlib
import struct
import zipfile

import pytest

from app.services.apk_inspector import ApkInspectionError, inspect_apk
from tests.apk_builder import El, Ref, build_apk, default_manifest, encode_arsc
from tests.conftest import REAL_APK


def write(tmp_path, data, name="app.apk"):
    p = tmp_path / name
    p.write_bytes(data)
    return p


# ---- synthetic fixture: every field controlled -----------------------------
def test_extracts_all_core_fields(tmp_path):
    path = write(tmp_path, build_apk())
    m = inspect_apk(path)
    assert m.package_name == "com.example.demo"
    assert m.application_name == "Demo App"
    assert m.application_class == "com.example.demo.DemoApplication"
    assert m.version_name == "1.2.3"
    assert m.version_code == 42
    assert m.min_sdk == 24
    assert m.target_sdk == 34
    assert m.permissions == ["android.permission.CAMERA", "android.permission.INTERNET",
                             "android.permission.READ_EXTERNAL_STORAGE"]
    assert m.activities == ["com.example.demo.MainActivity", "com.example.demo.SettingsActivity",
                            "com.example.demo.InternalActivity"]
    assert m.services == ["com.example.demo.SyncService", "com.example.demo.LocalService"]
    assert m.receivers == ["com.example.demo.BootReceiver"]
    assert m.providers == ["com.example.demo.DataProvider", "androidx.core.content.FileProvider"]
    assert m.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert m.size_bytes == path.stat().st_size


def test_archive_summary(tmp_path):
    m = inspect_apk(write(tmp_path, build_apk()))
    assert m.archive["dex_files"] == ["classes.dex"]
    assert m.archive["native_abis"] == ["arm64-v8a"]
    assert m.archive["v1_signature_files"] == ["META-INF/CERT.RSA"]
    assert m.archive["has_apk_signing_block"] is False


def test_label_resolved_from_resources_arsc(tmp_path):
    manifest = default_manifest(app_attrs={"label": Ref(0x7F010002)})
    path = write(tmp_path, build_apk(manifest, arsc=encode_arsc({0: "Other", 2: "Resolved Name"})))
    assert inspect_apk(path).application_name == "Resolved Name"


def test_unresolvable_label_kept_as_reference(tmp_path):
    manifest = default_manifest(app_attrs={"label": Ref(0x7F0A0001)})
    assert inspect_apk(write(tmp_path, build_apk(manifest))).application_name == "@0x7f0a0001"


def test_missing_optional_fields_are_none(tmp_path):
    root = El("manifest", {"package": "com.min"}, [El("application")])
    m = inspect_apk(write(tmp_path, build_apk(root)))
    assert m.package_name == "com.min"
    assert (m.application_name, m.version_name, m.version_code, m.min_sdk, m.target_sdk) == (None,) * 5
    assert m.permissions == m.activities == m.services == m.receivers == m.providers == []


def test_obfuscated_attribute_names_resolved_via_resource_map(tmp_path):
    m = inspect_apk(write(tmp_path, build_apk(strip_attr_names=True)))
    assert (m.version_code, m.version_name, m.min_sdk, m.target_sdk) == (42, "1.2.3", 24, 34)
    assert "android.permission.CAMERA" in m.permissions


def test_to_dict_is_json_serialisable(tmp_path):
    import json
    json.dumps(inspect_apk(write(tmp_path, build_apk())).to_dict())


# ---- real APK fixture (F-Droid build of Binary Eye 1.75.4) -----------------
@pytest.mark.skipif(not REAL_APK.exists(), reason="real APK fixture not present")
def test_real_apk_fixture():
    m = inspect_apk(REAL_APK)
    assert m.package_name == "de.markusfisch.android.binaryeye"
    assert m.application_name == "Binary Eye"
    assert m.version_name == "1.75.4"
    assert m.version_code == 179
    assert m.min_sdk == 21
    assert m.target_sdk == 37
    assert m.sha256 == "428c26249c706bd79610d03a1a985dcc0efd9dd5469fc9be92c703459a4d5f93"
    assert m.sha256 == hashlib.sha256(REAL_APK.read_bytes()).hexdigest()
    assert m.permissions == [
        "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_WIFI_STATE",
        "android.permission.BLUETOOTH", "android.permission.BLUETOOTH_ADMIN",
        "android.permission.BLUETOOTH_CONNECT", "android.permission.CAMERA",
        "android.permission.CHANGE_WIFI_STATE", "android.permission.INTERNET",
        "android.permission.VIBRATE", "android.permission.WRITE_EXTERNAL_STORAGE",
        "de.markusfisch.android.binaryeye.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
    ]
    assert len(m.activities) == 13
    assert "de.markusfisch.android.binaryeye.activity.CameraActivity" in m.activities
    assert m.services == ["de.markusfisch.android.binaryeye.service.ScanTileService",
                          "androidx.camera.core.impl.MetadataHolderService"]
    assert m.receivers == ["androidx.profileinstaller.ProfileInstallReceiver"]
    assert m.providers == ["androidx.core.content.FileProvider", "androidx.startup.InitializationProvider"]
    assert m.archive["native_abis"] == ["arm64-v8a", "armeabi-v7a", "x86", "x86_64"]
    assert m.archive["has_apk_signing_block"] is True


# ---- invalid and corrupted inputs -------------------------------------------
def test_not_a_zip(tmp_path):
    with pytest.raises(ApkInspectionError, match="not a ZIP"):
        inspect_apk(write(tmp_path, b"this is not an apk" * 10))


def test_zip_without_manifest(tmp_path):
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("classes.dex", b"dex")
    with pytest.raises(ApkInspectionError, match="AndroidManifest.xml is missing"):
        inspect_apk(write(tmp_path, buf.getvalue()))


def test_truncated_apk(tmp_path):
    data = build_apk()
    with pytest.raises(ApkInspectionError):
        inspect_apk(write(tmp_path, data[: len(data) // 2]))


@pytest.mark.parametrize("manifest_bytes", [
    b"",
    b"<manifest package='plain.text.xml'/>",
    b"\x03\x00\x08\x00\xff\xff\xff\x7f",              # header claims a huge size
    struct.pack("<HHI", 0x0003, 8, 8),                  # valid header, no elements
    b"\x03\x00\x08\x00" + b"\x00" * 200,                # garbage body
])
def test_corrupted_manifest(tmp_path, manifest_bytes):
    with pytest.raises(ApkInspectionError, match="manifest"):
        inspect_apk(write(tmp_path, build_apk(manifest_bytes=manifest_bytes)))


def test_truncated_manifest_chunks(tmp_path):
    from tests.apk_builder import encode_axml
    good = encode_axml(default_manifest())
    bad = struct.pack("<HHI", 0x0003, 8, len(good) - 40) + good[8:-40]
    with pytest.raises(ApkInspectionError):
        inspect_apk(write(tmp_path, build_apk(manifest_bytes=bad)))


def test_crc_corruption(tmp_path):
    data = bytearray(build_apk())
    # flip bytes inside the first (manifest) member's compressed data
    data[40] ^= 0xFF
    data[41] ^= 0xFF
    with pytest.raises(ApkInspectionError):
        inspect_apk(write(tmp_path, bytes(data)))


def test_oversized_manifest_is_refused(tmp_path):
    with pytest.raises(ApkInspectionError, match="large"):
        inspect_apk(write(tmp_path, build_apk(manifest_bytes=b"\x00" * (9 * 1024 * 1024))))


def test_root_must_be_manifest(tmp_path):
    with pytest.raises(ApkInspectionError, match="root element"):
        inspect_apk(write(tmp_path, build_apk(El("notmanifest", {"package": "x"}))))


def test_missing_file(tmp_path):
    with pytest.raises(ApkInspectionError, match="not found"):
        inspect_apk(tmp_path / "nope.apk")
