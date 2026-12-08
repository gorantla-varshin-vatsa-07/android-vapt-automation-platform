"""Read-only APK inspection.

An APK is a ZIP archive. This module opens it with ``zipfile`` in read mode, reads
AndroidManifest.xml (and resources.arsc, to resolve the app label) into memory,
and decodes them with a pure-Python parser. It never extracts files to disk,
never executes code, never invokes external tools (adb, aapt, java), and never
installs or modifies the APK.
"""
from __future__ import annotations

import hashlib
import struct
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from app.services.axml import BinaryXmlError, Reference, ResourceTable, XmlElement, parse_axml

INSPECTOR_NAME = "apk_metadata"
INSPECTOR_VERSION = "1.0"

MANIFEST_NAME = "AndroidManifest.xml"
RESOURCES_NAME = "resources.arsc"
MAX_ENTRIES = 100_000
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_RESOURCES_BYTES = 64 * 1024 * 1024
HASH_CHUNK = 1024 * 1024
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
SIGNATURE_SUFFIXES = (".RSA", ".DSA", ".EC")


class ApkInspectionError(ValueError):
    """The file is not a valid or readable APK. The message is safe to show to users."""


@dataclass
class ApkMetadata:
    sha256: str
    size_bytes: int
    package_name: str | None
    application_name: str | None
    application_class: str | None
    version_name: str | None
    version_code: int | None
    min_sdk: int | None
    target_sdk: int | None
    max_sdk: int | None
    compile_sdk: int | None
    permissions: list[str] = field(default_factory=list)
    activities: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    receivers: list[str] = field(default_factory=list)
    providers: list[str] = field(default_factory=list)
    archive: dict[str, Any] = field(default_factory=dict)
    inspector: str = INSPECTOR_NAME
    inspector_version: str = INSPECTOR_VERSION

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while chunk := fh.read(HASH_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def read_member(zf: zipfile.ZipFile, name: str, limit: int) -> bytes:
    """Read one archive member into memory with a hard size cap (zip-bomb safe)."""
    info = zf.getinfo(name)
    if info.file_size > limit:
        raise ApkInspectionError(f"{name} is unexpectedly large ({info.file_size} bytes).")
    with zf.open(info, "r") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ApkInspectionError(f"{name} exceeds the {limit} byte safety limit.")
    return data


def open_apk(path: Path) -> zipfile.ZipFile:
    path = Path(path)
    if not path.is_file():
        raise ApkInspectionError("APK file not found in storage.")
    if not zipfile.is_zipfile(path):
        raise ApkInspectionError("Not a valid APK: the file is not a ZIP archive.")
    try:
        zf = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise ApkInspectionError(f"Not a valid APK: {exc}") from exc
    if len(zf.infolist()) > MAX_ENTRIES:
        zf.close()
        raise ApkInspectionError("APK has too many entries to inspect safely.")
    if MANIFEST_NAME not in zf.namelist():
        zf.close()
        raise ApkInspectionError("Not a valid APK: AndroidManifest.xml is missing.")
    return zf


def load_manifest(path: Path) -> tuple[XmlElement, ResourceTable | None]:
    """Parse the manifest (and resource table when present) of an APK on disk."""
    try:
        with open_apk(path) as zf:
            manifest_bytes = read_member(zf, MANIFEST_NAME, MAX_MANIFEST_BYTES)
            resources = None
            if RESOURCES_NAME in zf.namelist():
                try:
                    resources = ResourceTable(read_member(zf, RESOURCES_NAME, MAX_RESOURCES_BYTES))
                except (BinaryXmlError, ApkInspectionError):
                    resources = None  # labels stay as unresolved references
    except ApkInspectionError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, RuntimeError) as exc:
        raise ApkInspectionError(f"Corrupted APK: {exc}") from exc
    except Exception as exc:  # zlib.error and other decoder failures
        raise ApkInspectionError(f"Corrupted APK: {exc}") from exc
    try:
        root = parse_axml(manifest_bytes)
    except BinaryXmlError as exc:
        raise ApkInspectionError(f"Corrupted APK manifest: {exc}") from exc
    if root.tag != "manifest":
        raise ApkInspectionError("Corrupted APK manifest: root element is not <manifest>.")
    return root, resources


def resolve(value: Any, resources: ResourceTable | None) -> Any:
    if resources is not None:
        value = resources.resolve(value)
    return value


def as_text(value: Any, resources: ResourceTable | None = None) -> str | None:
    value = resolve(value, resources)
    if value is None:
        return None
    return str(value)


def as_int(value: Any, resources: ResourceTable | None = None) -> int | None:
    value = resolve(value, resources)
    if isinstance(value, bool) or value is None or isinstance(value, Reference):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def component_name(raw: str | None, package: str | None) -> str | None:
    """Expand relative class names (".MainActivity") to fully qualified names."""
    if not raw:
        return raw
    if raw.startswith(".") and package:
        return package + raw
    if "." not in raw and package:
        return f"{package}.{raw}"
    return raw


def _archive_summary(path: Path, zf_names: list[str]) -> dict[str, Any]:
    dex = sorted(n for n in zf_names if "/" not in n and n.endswith(".dex"))
    abis = sorted({n.split("/")[1] for n in zf_names if n.startswith("lib/") and n.count("/") >= 2})
    v1 = sorted(n for n in zf_names if n.startswith("META-INF/") and n.upper().endswith(SIGNATURE_SUFFIXES))
    return {
        "entry_count": len(zf_names),
        "dex_files": dex,
        "native_abis": abis,
        "has_resources_arsc": RESOURCES_NAME in zf_names,
        "v1_signature_files": v1,
        "has_apk_signing_block": has_signing_block(path),
    }


def has_signing_block(path: Path) -> bool:
    """Detect an APK Signature Scheme v2+/v3 block by reading bytes before the central directory."""
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            tail_len = min(size, 65_535 + 22)
            fh.seek(size - tail_len)
            tail = fh.read(tail_len)
            eocd = tail.rfind(b"PK\x05\x06")
            if eocd < 0 or eocd + 22 > len(tail):
                return False
            cd_offset = struct.unpack_from("<I", tail, eocd + 16)[0]
            if cd_offset < 16 or cd_offset > size:
                return False
            fh.seek(cd_offset - 16)
            return fh.read(16) == APK_SIG_BLOCK_MAGIC
    except OSError:
        return False


def inspect_apk(path: Path) -> ApkMetadata:
    """Inspect an APK on disk without executing or modifying it. Raises ApkInspectionError."""
    path = Path(path)
    root, resources = load_manifest(path)
    with open_apk(path) as zf:
        names = zf.namelist()
    package = as_text(root.attrs.get("package"))
    app = root.find("application") or XmlElement("application")
    sdk = root.find("uses-sdk") or XmlElement("uses-sdk")

    permissions = sorted({
        p for el in root.children if el.tag in ("uses-permission", "uses-permission-sdk-23")
        if (p := as_text(el.attrs.get("name"), resources))
    })

    def components(tag: str) -> list[str]:
        tags = (tag, "activity-alias") if tag == "activity" else (tag,)
        return [component_name(as_text(c.attrs.get("name"), resources), package) or ""
                for c in app.children if c.tag in tags]

    label = app.attrs.get("label")
    app_name = as_text(label, resources)

    return ApkMetadata(
        sha256=sha256_file(path),
        size_bytes=path.stat().st_size,
        package_name=package,
        application_name=app_name,
        application_class=component_name(as_text(app.attrs.get("name"), resources), package),
        version_name=as_text(root.attrs.get("versionName"), resources),
        version_code=as_int(root.attrs.get("versionCode"), resources),
        min_sdk=as_int(sdk.attrs.get("minSdkVersion"), resources),
        target_sdk=as_int(sdk.attrs.get("targetSdkVersion"), resources),
        max_sdk=as_int(sdk.attrs.get("maxSdkVersion"), resources),
        compile_sdk=as_int(root.attrs.get("compileSdkVersion"), resources),
        permissions=permissions,
        activities=components("activity"),
        services=components("service"),
        receivers=components("receiver"),
        providers=components("provider"),
        archive=_archive_summary(path, names),
    )
