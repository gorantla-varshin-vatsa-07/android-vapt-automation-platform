"""Read-only Android manifest security evidence.

Builds on the APK inspection service: it reuses ``load_manifest`` to decode the
already-stored APK's AndroidManifest.xml in memory and records *evidence* only:
what the manifest declares, what Android does when it declares nothing, and where
each value came from. It makes no judgement and creates no findings; a later
Rules stage consumes this evidence.

Every evidence item carries a stable ``evidence_id`` and a ``source`` locator so
rules, findings, and reports can cite it.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.services.apk_inspector import (
    ApkInspectionError,
    as_int,
    as_text,
    component_name,
    load_manifest,
    open_apk,
    read_member,
    resolve,
    sha256_file,
)
from app.services.axml import BinaryXmlError, Reference, ResourceTable, XmlElement, parse_axml

INSPECTOR_NAME = "manifest_security_evidence"
INSPECTOR_VERSION = "1.0"

COMPONENT_TAGS = {
    "activities": ("activity", "activity-alias"),
    "services": ("service",),
    "receivers": ("receiver",),
    "providers": ("provider",),
}


PROTECTION_BASE = {0: "normal", 1: "dangerous", 2: "signature", 3: "signatureOrSystem"}
PROTECTION_FLAGS = {0x10: "privileged", 0x20: "development", 0x40: "appop", 0x80: "pre23",
                    0x100: "installer", 0x200: "verifier", 0x400: "preinstalled", 0x800: "setup"}


def protection_level_names(level: Any) -> list[str] | None:
    """Decode an integer android:protectionLevel into its documented names."""
    if isinstance(level, bool) or not isinstance(level, int):
        return None
    names = [PROTECTION_BASE.get(level & 0xF, f"unknown({level & 0xF})")]
    names += [name for bit, name in PROTECTION_FLAGS.items() if level & bit]
    return names


def _raw(value: Any) -> Any:
    """JSON-safe rendering of a raw manifest value."""
    if isinstance(value, Reference):
        return str(value)
    return value


def _bool_value(value: Any, resources: ResourceTable | None) -> tuple[bool | None, bool]:
    """Return (boolean, was_resolved). Unresolvable references give (None, False)."""
    resolved = resolve(value, resources)
    if isinstance(resolved, bool):
        return resolved, True
    if isinstance(resolved, str) and resolved.lower() in ("true", "false"):
        return resolved.lower() == "true", True
    return None, False


def _setting(evidence_id: str, attr: str, element: XmlElement, resources: ResourceTable | None,
             default: bool | None, default_basis: str) -> dict[str, Any]:
    declared = attr in element.attrs
    item: dict[str, Any] = {
        "evidence_id": evidence_id,
        "source": f"AndroidManifest.xml:/manifest/application/@android:{attr}",
        "declared": declared,
        "declared_value": _raw(element.attrs.get(attr)) if declared else None,
    }
    if declared:
        value, ok = _bool_value(element.attrs[attr], resources)
        item["effective"] = value
        item["basis"] = "declared in manifest" if ok else "declared as an unresolved resource reference"
    else:
        item["effective"] = default
        item["basis"] = default_basis
    return item


def _intent_filters(component: XmlElement, resources: ResourceTable | None) -> list[dict[str, Any]]:
    filters = []
    for f in component.find_all("intent-filter"):
        filters.append({
            "actions": [a for el in f.find_all("action") if (a := as_text(el.attrs.get("name"), resources))],
            "categories": [c for el in f.find_all("category") if (c := as_text(el.attrs.get("name"), resources))],
            "data": [
                {k: as_text(v, resources) for k, v in el.attrs.items()}
                for el in f.find_all("data")
            ],
        })
    return filters


def _exported(kind: str, component: XmlElement, has_filters: bool, resources: ResourceTable | None,
              min_sdk: int | None, target_sdk: int | None) -> tuple[bool | None, str]:
    if "exported" in component.attrs:
        value, ok = _bool_value(component.attrs["exported"], resources)
        return value, ("declared in manifest" if ok else "declared as an unresolved resource reference")
    if kind == "providers":
        legacy = any(v is not None and v <= 16 for v in (min_sdk, target_sdk))
        if legacy:
            return True, "not declared; providers default to exported when minSdk or targetSdk <= 16"
        if min_sdk is None and target_sdk is None:
            return None, "not declared; SDK levels unknown so the provider default cannot be determined"
        return False, "not declared; providers default to not exported when minSdk and targetSdk > 16"
    if has_filters:
        if target_sdk is not None and target_sdk >= 31:
            return None, ("not declared but has intent-filter; Android 12+ requires an explicit value "
                          "for targetSdk >= 31")
        return True, "not declared; implicitly exported because it has an intent-filter"
    return False, "not declared and has no intent-filter; defaults to not exported"


def _components(app: XmlElement, package: str | None, resources: ResourceTable | None,
                min_sdk: int | None, target_sdk: int | None) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for kind, tags in COMPONENT_TAGS.items():
        items = []
        for el in app.children:
            if el.tag not in tags:
                continue
            name = component_name(as_text(el.attrs.get("name"), resources), package) or ""
            filters = _intent_filters(el, resources)
            exported, basis = _exported(kind, el, bool(filters), resources, min_sdk, target_sdk)
            enabled, _ = _bool_value(el.attrs.get("enabled", True), resources)
            item: dict[str, Any] = {
                "evidence_id": f"component.{kind}.{name}",
                "source": f"AndroidManifest.xml:/manifest/application/{el.tag}[@android:name='{name}']",
                "name": name,
                "tag": el.tag,
                "exported_declared": "exported" in el.attrs,
                "exported_declared_value": _raw(el.attrs.get("exported")),
                "exported": exported,
                "exported_basis": basis,
                "enabled": enabled,
                "permission": as_text(el.attrs.get("permission"), resources),
                "intent_filters": filters,
            }
            if el.tag == "activity-alias":
                item["target_activity"] = component_name(
                    as_text(el.attrs.get("targetActivity"), resources), package)
            if kind == "providers":
                item.update({
                    "authorities": as_text(el.attrs.get("authorities"), resources),
                    "read_permission": as_text(el.attrs.get("readPermission"), resources),
                    "write_permission": as_text(el.attrs.get("writePermission"), resources),
                    "grant_uri_permissions": _bool_value(el.attrs.get("grantUriPermissions", False), resources)[0],
                })
            items.append(item)
        out[kind] = items
    return out


def _permissions(root: XmlElement, resources: ResourceTable | None) -> dict[str, list[dict[str, Any]]]:
    requested, declared = [], []
    for el in root.children:
        name = as_text(el.attrs.get("name"), resources)
        if not name:
            continue
        if el.tag in ("uses-permission", "uses-permission-sdk-23"):
            requested.append({
                "evidence_id": f"permission.requested.{name}",
                "source": f"AndroidManifest.xml:/manifest/{el.tag}[@android:name='{name}']",
                "name": name,
                "tag": el.tag,
                "max_sdk": as_int(el.attrs.get("maxSdkVersion"), resources),
            })
        elif el.tag == "permission":
            level = resolve(el.attrs.get("protectionLevel"), resources)
            declared.append({
                "evidence_id": f"permission.declared.{name}",
                "source": f"AndroidManifest.xml:/manifest/permission[@android:name='{name}']",
                "name": name,
                "protection_level": _raw(level) if level is not None else None,
                "protection_level_names": protection_level_names(level) if level is not None else ["normal"],
                "protection_level_basis": "declared in manifest" if level is not None
                else "not declared; defaults to normal (0)",
            })
    requested.sort(key=lambda p: p["name"])
    declared.sort(key=lambda p: p["name"])
    return {"requested": requested, "declared": declared}


def _bool_attr(el: XmlElement, name: str) -> bool | None:
    v = el.attrs.get(name)
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.lower() in ("true", "false"):
        return v.lower() == "true"
    return None


def parse_network_security_config(path: Path, nsc_ref: Any, resources: ResourceTable | None) -> dict[str, Any] | None:
    """Resolve and parse the referenced network security configuration XML (read-only).

    Returns None when the reference cannot be resolved or the file cannot be decoded.
    """
    resolved = resolve(nsc_ref, resources)
    if not isinstance(resolved, str) or not resolved.endswith(".xml"):
        return None
    try:
        with open_apk(path) as zf:
            if resolved not in zf.namelist():
                return None
            root = parse_axml(read_member(zf, resolved, 1024 * 1024))
    except (ApkInspectionError, BinaryXmlError):
        return None
    if root.tag != "network-security-config":
        return None
    base = root.find("base-config")
    domains = []
    for dc in root.iter("domain-config"):
        permitted = _bool_attr(dc, "cleartextTrafficPermitted")
        names = [d.text.strip() for d in dc.find_all("domain") if d.text.strip()]
        domains.append({"domains": names, "cleartext_permitted": permitted})
    user_certs = any(c.attrs.get("src") == "user" for c in root.iter("certificates"))
    debug_overrides = root.find("debug-overrides") is not None
    return {
        "evidence_id": "app.network_security_config",
        "source": f"{resolved}:/network-security-config",
        "resolved_path": resolved,
        "base_cleartext_permitted": _bool_attr(base, "cleartextTrafficPermitted") if base is not None else None,
        "cleartext_domains": [d for dc in domains if dc["cleartext_permitted"] for d in dc["domains"]],
        "domain_configs": domains,
        "trusts_user_certificates": user_certs,
        "has_debug_overrides": debug_overrides,
    }


def inspect_manifest_security(path: Path) -> dict[str, Any]:
    """Extract structured security evidence from a stored APK. Read-only.

    Raises ApkInspectionError for invalid or corrupted APKs.
    """
    path = Path(path)
    root, resources = load_manifest(path)
    package = as_text(root.attrs.get("package"))
    app = root.find("application") or XmlElement("application")
    sdk = root.find("uses-sdk") or XmlElement("uses-sdk")
    min_sdk = as_int(sdk.attrs.get("minSdkVersion"), resources)
    target_sdk = as_int(sdk.attrs.get("targetSdkVersion"), resources)

    if target_sdk is None:
        cleartext_default, cleartext_basis = None, "not declared; target SDK unknown so the default cannot be determined"
    elif target_sdk >= 28:
        cleartext_default, cleartext_basis = False, "not declared; defaults to false for targetSdk >= 28"
    else:
        cleartext_default, cleartext_basis = True, "not declared; defaults to true for targetSdk < 28"

    nsc = app.attrs.get("networkSecurityConfig")
    cleartext = _setting("app.uses_cleartext_traffic", "usesCleartextTraffic", app, resources,
                         cleartext_default, cleartext_basis)
    cleartext["network_security_config"] = _raw(nsc)
    if nsc is not None:
        details = parse_network_security_config(path, nsc, resources)
        if details is None:
            cleartext["basis"] += "; a networkSecurityConfig is present and takes precedence on API 24+ (not parsed)"
            if not cleartext["declared"]:
                cleartext["effective"] = None
        else:
            cleartext["network_security_config_details"] = details
            base_permitted = details["base_cleartext_permitted"]
            if base_permitted is not None:
                cleartext["effective"] = base_permitted
                cleartext["basis"] += ("; networkSecurityConfig base-config declares cleartextTrafficPermitted="
                                       f"{str(base_permitted).lower()} (takes precedence on API 24+)")
            else:
                cleartext["basis"] += "; networkSecurityConfig parsed (no base-config cleartext setting)"

    backup = _setting("app.allow_backup", "allowBackup", app, resources,
                      True, "not declared; defaults to true")
    backup["full_backup_content"] = _raw(app.attrs.get("fullBackupContent"))
    backup["data_extraction_rules"] = _raw(app.attrs.get("dataExtractionRules"))

    components = _components(app, package, resources, min_sdk, target_sdk)

    return {
        "inspector": INSPECTOR_NAME,
        "inspector_version": INSPECTOR_VERSION,
        "sha256": sha256_file(path),
        "package_name": package,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "application": {
            "debuggable": _setting("app.debuggable", "debuggable", app, resources,
                                   False, "not declared; defaults to false"),
            "allow_backup": backup,
            "uses_cleartext_traffic": cleartext,
        },
        "components": components,
        "exported_components": {
            kind: [c["name"] for c in items if c["exported"] is True]
            for kind, items in components.items()
        },
        "permissions": _permissions(root, resources),
    }
