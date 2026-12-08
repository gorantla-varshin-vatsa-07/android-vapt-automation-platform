"""Static code evidence extraction (read-only).

Extends the APK inspection service: for an uploaded APK it reuses ``open_apk`` /
``read_member`` / ``load_manifest`` to read ``classes*.dex``, string resources and
text assets into memory; for uploaded source or decompiled files it reads the
text. The output is a single normalised evidence document consumed by the rules:

* ``strings``     string constants with code context (class, method, field, call)
* ``calls``       invocations of security-relevant platform APIs with resolved args
* ``key_values``  key/value pairs from resources and text assets
* ``components``  manifest component names (APK only), to map code to components

No bytecode is executed, nothing is extracted to disk, nothing leaves the machine.
"""
from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any

from app.services.apk_inspector import (
    ApkInspectionError, load_manifest, open_apk, read_member, sha256_file,
)
from app.services.axml import BinaryXmlError, ResourceTable
from app.services.dex import DexError, DexFile
from app.services.source_evidence import extract_text_file

EXTRACTOR_NAME = "code_evidence"
EXTRACTOR_VERSION = "1.0"

# Platform APIs whose call sites are evidence for the crypto, WebView, logging,
# storage and network rules. Collected regardless of rule outcome.
WATCHED_API_PREFIXES = (
    "javax.crypto.", "java.security.", "android.webkit.", "android.util.Log",
    "javax.net.ssl.", "android.content.SharedPreferences", "java.net.", "android.util.Base64",
    "android.security.keystore.",
)
MAX_DEX_FILES = 64
MAX_DEX_BYTES = 64 * 1024 * 1024
MAX_STRINGS = 60_000
MAX_CALLS = 30_000
MAX_STRING_CHARS = 2048
MAX_ASSET_FILES = 300
MAX_ASSET_BYTES = 1024 * 1024
TEXT_ASSET_SUFFIXES = (".json", ".xml", ".properties", ".txt", ".js", ".html", ".htm", ".yml",
                       ".yaml", ".cfg", ".conf", ".ini", ".plist", ".env")
SOURCE_SUFFIXES = (".java", ".kt", ".smali", ".js", ".json", ".xml", ".properties")


class CodeEvidenceError(ValueError):
    """Evidence could not be extracted. Safe to show to users."""


def _cap(s: str) -> str:
    return s if len(s) <= MAX_STRING_CHARS else s[:MAX_STRING_CHARS]


def extract_apk_code_evidence(path: Path) -> dict[str, Any]:
    path = Path(path)
    try:
        root, resources = load_manifest(path)
    except ApkInspectionError as exc:
        raise CodeEvidenceError(str(exc)) from exc
    package = root.attrs.get("package")
    components = []
    app = root.find("application")
    if app is not None:
        for el in app.children:
            if el.tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                name = el.attrs.get("name")
                if isinstance(name, str):
                    if name.startswith(".") and isinstance(package, str):
                        name = package + name
                    components.append({"tag": el.tag, "name": name})
    strings: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    key_values: list[dict[str, Any]] = []
    warnings: list[str] = []
    truncated = False
    dex_names: list[str] = []
    try:
        with open_apk(path) as zf:
            names = zf.namelist()
            dex_names = sorted(n for n in names if "/" not in n and n.startswith("classes") and n.endswith(".dex"))
            for dex_name in dex_names[:MAX_DEX_FILES]:
                try:
                    dex = DexFile(read_member(zf, dex_name, MAX_DEX_BYTES), dex_name)
                    s, c, t = dex.collect_evidence(WATCHED_API_PREFIXES, MAX_STRINGS - len(strings),
                                          MAX_CALLS - len(calls), min_string_len=4)
                except (DexError, ApkInspectionError) as exc:
                    warnings.append(f"{dex_name}: {exc}")
                    continue
                truncated = truncated or t
                strings += [{"value": _cap(x.value), "class_name": x.class_name, "method": x.method,
                             "field": x.field, "previous_string": x.previous_string and _cap(x.previous_string),
                             "next_call": x.next_call, "origin": x.origin, "location": x.location} for x in s]
                calls += [{"api": x.api, "name": x.name, "method_name": x.api.rsplit(".", 1)[-1],
                           "receiver": x.name.split(".")[0], "class_name": x.class_name, "method": x.method,
                           "args": [{**a, "value": _cap(a["value"])} if a.get("kind") == "string" else a
                                    for a in x.args],
                           "location": x.location} for x in c]
            if resources is not None:
                for type_name, key, value in resources.string_entries():
                    if type_name == "string":
                        key_values.append({"key": key, "value": _cap(value), "location": f"resources.arsc:string/{key}",
                                           "origin": "resource"})
            assets = [n for n in names if (n.startswith("assets/") or n.startswith("res/raw/"))
                      and n.lower().endswith(TEXT_ASSET_SUFFIXES)][:MAX_ASSET_FILES]
            for name in assets:
                try:
                    data = read_member(zf, name, MAX_ASSET_BYTES)
                except ApkInspectionError:
                    warnings.append(f"{name}: skipped (too large)")
                    continue
                extracted = extract_text_file(data, name)
                if extracted:
                    key_values += extracted["key_values"]
                    strings += extracted["strings"]
                    calls += extracted["calls"]
    except ApkInspectionError as exc:
        raise CodeEvidenceError(str(exc)) from exc
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, BinaryXmlError) as exc:
        raise CodeEvidenceError(f"Corrupted APK: {exc}") from exc
    except Exception as exc:  # zlib errors and similar
        raise CodeEvidenceError(f"Corrupted APK: {exc}") from exc
    if dex_names and not any(not w.startswith(tuple(dex_names)) for w in warnings) and \
            len([w for w in warnings if w.startswith("classes")]) == len(dex_names):
        warnings.append("No DEX file could be decoded; code-level rules have limited evidence.")
    return {
        "extractor": EXTRACTOR_NAME, "extractor_version": EXTRACTOR_VERSION, "source_type": "apk",
        "sha256": sha256_file(path), "package_name": package if isinstance(package, str) else None,
        "dex_files": dex_names, "components": components,
        "strings": strings, "calls": calls, "key_values": key_values,
        "stats": {"strings": len(strings), "calls": len(calls), "key_values": len(key_values),
                  "dex_files": len(dex_names)},
        "truncated": truncated, "warnings": warnings,
    }


def extract_source_code_evidence(path: Path, display_name: str) -> dict[str, Any]:
    path = Path(path)
    data = path.read_bytes()[:2 * 1024 * 1024]
    extracted = extract_text_file(data, display_name)
    if extracted is None:
        raise CodeEvidenceError(f"'{display_name}' is not a readable text file.")
    return {
        "extractor": EXTRACTOR_NAME, "extractor_version": EXTRACTOR_VERSION, "source_type": "source",
        "sha256": sha256_file(path), "package_name": None, "dex_files": [], "components": [],
        "strings": extracted["strings"], "calls": extracted["calls"], "key_values": extracted["key_values"],
        "stats": {"strings": len(extracted["strings"]), "calls": len(extracted["calls"]),
                  "key_values": len(extracted["key_values"])},
        "truncated": False, "warnings": [],
    }


def extract_code_evidence(path: Path, original_name: str) -> dict[str, Any] | None:
    """Dispatch by file type. Returns None for file types without code evidence."""
    lower = original_name.lower()
    if lower.endswith(".apk"):
        return extract_apk_code_evidence(path)
    if lower.endswith(SOURCE_SUFFIXES):
        return extract_source_code_evidence(path, original_name)
    return None
