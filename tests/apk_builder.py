"""Builds small synthetic APK fixtures for tests.

Encodes AndroidManifest.xml as Android binary XML (AXML) and, optionally, a
resources.arsc holding string resources, then zips them as an APK would be. This
lets tests control every manifest value precisely. The encoder is written
independently from the app's decoder, following the AOSP ResourceTypes.h layout.
"""
from __future__ import annotations

import io
import struct
import zipfile
from dataclasses import dataclass, field
from typing import Any

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ATTR_IDS = {
    "label": 0x01010001, "icon": 0x01010002, "name": 0x01010003, "permission": 0x01010006,
    "readPermission": 0x01010007, "writePermission": 0x01010008, "protectionLevel": 0x01010009,
    "enabled": 0x0101000E, "debuggable": 0x0101000F, "exported": 0x01010010,
    "authorities": 0x01010018, "grantUriPermissions": 0x0101001B, "minSdkVersion": 0x0101020C,
    "versionCode": 0x0101021B, "versionName": 0x0101021C, "targetSdkVersion": 0x01010270,
    "maxSdkVersion": 0x01010271, "allowBackup": 0x01010280, "usesCleartextTraffic": 0x010104EC,
    "networkSecurityConfig": 0x01010527,
}


@dataclass(frozen=True)
class Ref:
    resource_id: int


@dataclass
class El:
    tag: str
    attrs: dict[str, Any] = field(default_factory=dict)
    children: list["El"] = field(default_factory=list)
    text: str = ""


def _string_pool(strings: list[str]) -> bytes:
    offsets, data = [], b""
    for s in strings:
        offsets.append(len(data))
        enc = s.encode("utf-16-le")
        data += struct.pack("<H", len(s)) + enc + b"\x00\x00"
    while len(data) % 4:
        data += b"\x00"
    header = 28
    strings_start = header + 4 * len(strings)
    size = strings_start + len(data)
    return (struct.pack("<HHIIIIII", 0x0001, header, size, len(strings), 0, 0, strings_start, 0)
            + b"".join(struct.pack("<I", o) for o in offsets) + data)


def encode_axml(root: El, strip_attr_names: bool = False) -> bytes:
    """Encode an element tree. Attributes without a 'package'/'xmlns' style key are android: attrs."""
    attr_names: list[str] = []
    others: list[str] = []

    def collect(el: El) -> None:
        for k, v in el.attrs.items():
            if k in ATTR_IDS and k not in attr_names:
                attr_names.append(k)
            elif k not in ATTR_IDS and k not in others:
                others.append(k)
            if isinstance(v, str) and v not in others:
                others.append(v)
        if el.tag not in others:
            others.append(el.tag)
        if el.text and el.text not in others:
            others.append(el.text)
        for c in el.children:
            collect(c)

    collect(root)
    pool = [("" if strip_attr_names else n) for n in attr_names]
    # Attribute names occupy the first slots so the resource map lines up with them.
    # When stripped, those slots hold empty strings (as obfuscators do).
    rest = [s for s in ["android", ANDROID_NS] + others if s not in pool]
    strings = pool + rest
    idx = {s: i for i, s in reversed(list(enumerate(strings)))}
    name_idx = {n: i for i, n in enumerate(attr_names)}

    def sidx(s: str) -> int:
        return idx[s]

    body = b""
    body += struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, sidx("android"), sidx(ANDROID_NS))

    def emit(el: El) -> bytes:
        out = b""
        attrs = b""
        for k, v in el.attrs.items():
            if k in ATTR_IDS:
                ns, n = sidx(ANDROID_NS), name_idx[k]
            else:
                ns, n = 0xFFFFFFFF, sidx(k)
            if isinstance(v, bool):
                raw, dtype, data = 0xFFFFFFFF, 0x12, 0xFFFFFFFF if v else 0
            elif isinstance(v, int):
                raw, dtype, data = 0xFFFFFFFF, 0x10, v & 0xFFFFFFFF
            elif isinstance(v, Ref):
                raw, dtype, data = 0xFFFFFFFF, 0x01, v.resource_id
            else:
                raw, dtype, data = sidx(v), 0x03, sidx(v)
            attrs += struct.pack("<IIIHBBI", ns, n, raw, 8, 0, dtype, data)
        count = len(el.attrs)
        size = 16 + 20 + len(attrs)
        out += struct.pack("<HHIII", 0x0102, 16, size, 1, 0xFFFFFFFF)
        out += struct.pack("<IIHHHHHH", 0xFFFFFFFF, sidx(el.tag), 20, 20, count, 0, 0, 0)
        out += attrs
        if el.text:  # CDATA node: header(16) + data index + typed value(8)
            out += struct.pack("<HHIIII", 0x0104, 16, 28, 1, 0xFFFFFFFF, sidx(el.text))
            out += struct.pack("<HBBI", 8, 0, 0x03, sidx(el.text))
        for c in el.children:
            out += emit(c)
        out += struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, sidx(el.tag))
        return out

    body += emit(root)
    body += struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, sidx("android"), sidx(ANDROID_NS))
    sp = _string_pool(strings)
    rmap_ids = [ATTR_IDS[n] for n in attr_names]
    rmap = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(rmap_ids)) + b"".join(struct.pack("<I", i) for i in rmap_ids)
    payload = sp + rmap + body
    return struct.pack("<HHI", 0x0003, 8, 8 + len(payload)) + payload


def encode_arsc(strings_by_entry: dict[int, str], package_id: int = 0x7F, type_id: int = 0x01) -> bytes:
    """resources.arsc with one 'string' type whose entries are default-config strings."""
    values = list(strings_by_entry.values())
    gpool = _string_pool(values)
    type_strings = _string_pool(["string"])
    key_strings = _string_pool([f"k{i}" for i in strings_by_entry])
    count = max(strings_by_entry) + 1
    config = struct.pack("<I", 64) + b"\x00" * 60
    header = 20 + len(config)
    offsets, entries = [], b""
    for i in range(count):
        if i in strings_by_entry:
            offsets.append(len(entries))
            keyi = list(strings_by_entry).index(i)
            vi = values.index(strings_by_entry[i])
            entries += struct.pack("<HHI", 8, 0, keyi) + struct.pack("<HBBI", 8, 0, 0x03, vi)
        else:
            offsets.append(0xFFFFFFFF)
    entries_start = header + 4 * count
    type_chunk = (struct.pack("<HHIBBHII", 0x0201, header, entries_start + len(entries), type_id, 0, 0,
                              count, entries_start) + config
                  + b"".join(struct.pack("<I", o) for o in offsets) + entries)
    name = "com.example".encode("utf-16-le").ljust(256, b"\x00")
    pkg_header = 288
    type_strings_off = pkg_header
    key_strings_off = pkg_header + len(type_strings)
    pkg_body = type_strings + key_strings + type_chunk
    pkg = struct.pack("<HHII", 0x0200, pkg_header, pkg_header + len(pkg_body), package_id) + name + struct.pack(
        "<IIIII", type_strings_off, 1, key_strings_off, len(strings_by_entry), 0) + pkg_body
    body = gpool + pkg
    return struct.pack("<HHII", 0x0002, 12, 12 + len(body), 1) + body


def default_manifest(**overrides: Any) -> El:
    """A representative manifest. Pass application attrs via app_attrs=..."""
    app_attrs = overrides.pop("app_attrs", {"label": "Demo App", "name": ".DemoApplication"})
    manifest_attrs = {"versionCode": 42, "versionName": "1.2.3", "package": "com.example.demo"}
    manifest_attrs.update(overrides.pop("manifest_attrs", {}))
    sdk = overrides.pop("sdk", {"minSdkVersion": 24, "targetSdkVersion": 34})
    main_filter = El("intent-filter", children=[
        El("action", {"name": "android.intent.action.MAIN"}),
        El("category", {"name": "android.intent.category.LAUNCHER"}),
    ])
    app = El("application", app_attrs, [
        El("activity", {"name": ".MainActivity", "exported": True}, [main_filter]),
        El("activity", {"name": "com.example.demo.SettingsActivity", "exported": False}),
        El("activity", {"name": ".InternalActivity"}),
        El("service", {"name": ".SyncService", "exported": True, "permission": "com.example.demo.BIND_SYNC"}),
        El("service", {"name": ".LocalService"}),
        El("receiver", {"name": ".BootReceiver", "exported": True}, [
            El("intent-filter", children=[El("action", {"name": "android.intent.action.BOOT_COMPLETED"})])]),
        El("provider", {"name": ".DataProvider", "authorities": "com.example.demo.data", "exported": True,
                        "readPermission": "com.example.demo.READ"}),
        El("provider", {"name": "androidx.core.content.FileProvider", "authorities": "com.example.demo.files",
                        "exported": False, "grantUriPermissions": True}),
    ])
    root = El("manifest", manifest_attrs, [
        El("uses-sdk", sdk),
        El("uses-permission", {"name": "android.permission.INTERNET"}),
        El("uses-permission", {"name": "android.permission.CAMERA"}),
        El("uses-permission", {"name": "android.permission.READ_EXTERNAL_STORAGE", "maxSdkVersion": 32}),
        El("permission", {"name": "com.example.demo.READ", "protectionLevel": 2}),
        app,
    ])
    for c in overrides.pop("extra_children", []):
        root.children.append(c)
    assert not overrides, overrides
    return root


def build_apk(manifest: El | None = None, *, arsc: bytes | None = None, extra: dict[str, bytes] | None = None,
              strip_attr_names: bool = False, manifest_bytes: bytes | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes if manifest_bytes is not None
                    else encode_axml(manifest or default_manifest(), strip_attr_names))
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
        if arsc is not None:
            zf.writestr("resources.arsc", arsc)
        zf.writestr("lib/arm64-v8a/libdemo.so", b"\x7fELF")
        zf.writestr("META-INF/CERT.RSA", b"not-a-real-cert")
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return buf.getvalue()
