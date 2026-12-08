"""Rules over manifest security evidence (DEBUGGABLE, BACKUP_ENABLED, CLEARTEXT_TRAFFIC,
EXPORTED_COMPONENT, PERMISSION_REVIEW)."""
from __future__ import annotations

import re
from typing import Iterator

from app.analysis.context import is_library_class
from app.rules.base import EvaluationContext, EvidenceItem, RuleDefinition, Suppression
from app.rules.permissions_catalog import (
    DANGEROUS, HIGH_RISK, PROTECTED_BROADCASTS, SPECIAL, is_system_only,
)
from app.rules.registry import evaluator

KIND_SINGULAR = {"activities": "activity", "services": "service", "receivers": "receiver", "providers": "provider"}
IGNORED_URL_HOSTS = ("schemas.android.com", "www.w3.org", "ns.adobe.com", "xmlpull.org", "localhost",
                     "127.0.0.1", "10.0.2.2", "xml.org", "apache.org/xml", "purl.org", "www.apple.com/DTDs")


def _manifest_targets(ctx: EvaluationContext):
    return [t for t in ctx.targets if t.manifest]


def _app_name(t) -> str:
    md = t.apk_metadata or {}
    return md.get("application_name") or md.get("package_name") or t.manifest.get("package_name") or t.file_name


def _ev(item: dict, summary: str) -> EvidenceItem:
    data = {k: v for k, v in item.items() if k not in ("intent_filters",)}
    if "intent_filters" in item:
        data["intent_filters"] = item["intent_filters"][:5]
    return EvidenceItem("manifest", item.get("evidence_id", ""), summary, data)


@evaluator("DEBUGGABLE")
def debuggable(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in _manifest_targets(ctx):
        d = t.manifest["application"]["debuggable"]
        if d["effective"] is True:
            yield rule.candidate(
                target_key=t.sha256, affected_component=t.manifest.get("package_name") or t.file_name,
                discriminator="debuggable", file_id=t.file_id,
                evidence=[_ev(d, "android:debuggable is declared true in AndroidManifest.xml")],
                confidence="high", confidence_rationale="The attribute is explicitly declared true.",
                severity="high",
                severity_rationale="A debuggable release build lets anyone with ADB access attach a debugger "
                                   "and run code as the app (run-as), exposing all private data.")
        elif d["declared"] and d["effective"] is None:
            yield rule.candidate(
                target_key=t.sha256, affected_component=t.manifest.get("package_name") or t.file_name,
                discriminator="debuggable", file_id=t.file_id,
                evidence=[_ev(d, "android:debuggable is set through an unresolved resource reference")],
                confidence="low", confidence_rationale="The value is a resource reference that could not be resolved.",
                severity="medium", severity_rationale="Value unknown; confirm the release build value.")
        else:
            yield Suppression(rule.id, t.file_name, d["basis"])


@evaluator("BACKUP_ENABLED")
def backup_enabled(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in _manifest_targets(ctx):
        b = t.manifest["application"]["allow_backup"]
        if b["effective"] is not True:
            yield Suppression(rule.id, t.file_name, f"allowBackup effective={b['effective']}")
            continue
        has_rules = bool(b.get("full_backup_content") or b.get("data_extraction_rules"))
        if has_rules:
            sev, conf = "low", "low"
            rationale = ("Backup is enabled but backup/data-extraction rules are defined; review whether they "
                         "exclude sensitive files.")
        elif b["declared"]:
            sev, conf = "medium", "medium"
            rationale = "Backup is explicitly enabled and no exclusion rules are defined."
        else:
            sev, conf = "medium", "low"
            rationale = "Backup is enabled by platform default and no exclusion rules are defined."
        yield rule.candidate(
            target_key=t.sha256, affected_component=t.manifest.get("package_name") or t.file_name,
            discriminator="allow_backup", file_id=t.file_id,
            evidence=[_ev(b, f"allowBackup effective=true ({b['basis']})")],
            confidence=conf, confidence_rationale=rationale, severity=sev,
            severity_rationale=rationale + " Impact depends on what sensitive data the app stores; verify on device.")


def _http_urls(t, limit: int = 10) -> list[dict]:
    if not t.code:
        return []
    package = t.manifest.get("package_name") if t.manifest else None
    found: dict[str, dict] = {}
    for s in t.code.get("strings", []):
        v = s["value"]
        m = re.match(r"http://([^/\s\"'<>]+)", v)
        if not m or any(h in v for h in IGNORED_URL_HOSTS) or is_library_class(s.get("class_name"), package):
            continue
        found.setdefault(v[:200], {"url": v[:200], "location": s.get("location")})
        if len(found) >= limit:
            break
    return list(found.values())


@evaluator("CLEARTEXT_TRAFFIC")
def cleartext(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in _manifest_targets(ctx):
        c = t.manifest["application"]["uses_cleartext_traffic"]
        nsc = c.get("network_security_config_details")
        urls = _http_urls(t)
        evidence = [_ev({k: v for k, v in c.items() if k != "network_security_config_details"},
                        f"usesCleartextTraffic effective={c['effective']} ({c['basis']})")]
        if urls:
            evidence.append(EvidenceItem("code", "code.http_urls",
                                         f"{len(urls)} http:// URL(s) referenced in app code", {"urls": urls}))
        component = t.manifest.get("package_name") or t.file_name
        if nsc:
            evidence.append(EvidenceItem("manifest", "nsc", "Network security configuration", nsc))
            if nsc.get("base_cleartext_permitted") is True:
                yield rule.candidate(
                    target_key=t.sha256, affected_component=component, discriminator="nsc_base", file_id=t.file_id,
                    evidence=evidence, confidence="high",
                    confidence_rationale="The network security configuration base-config permits cleartext.",
                    severity="medium", severity_rationale="Cleartext allowed for all domains.")
            elif nsc.get("cleartext_domains"):
                yield rule.candidate(
                    target_key=t.sha256, affected_component=component, discriminator="nsc_domains", file_id=t.file_id,
                    evidence=evidence, confidence="medium",
                    title="Cleartext network traffic is permitted for specific domains",
                    confidence_rationale="Domain-specific cleartext exceptions are configured.",
                    severity="low", severity_rationale="Cleartext limited to listed domains; review what they carry.")
            else:
                yield Suppression(rule.id, t.file_name, "network security configuration does not permit cleartext")
            continue
        if c["effective"] is True:
            declared = c["declared"]
            conf = "high" if declared or urls else "medium"
            yield rule.candidate(
                target_key=t.sha256, affected_component=component, discriminator="manifest", file_id=t.file_id,
                evidence=evidence, confidence=conf,
                confidence_rationale=("Explicitly declared in the manifest." if declared else
                                      "Platform default for the target SDK.") +
                                     (" http:// endpoints are referenced in app code." if urls else ""),
                severity="medium",
                severity_rationale="Cleartext is permitted app-wide; severity depends on whether sensitive data "
                                   "is actually sent over HTTP (verify with traffic capture).")
        else:
            yield Suppression(rule.id, t.file_name, f"cleartext effective={c['effective']}")


def _custom_permission_levels(manifest: dict) -> dict[str, list[str]]:
    return {p["name"]: (p.get("protection_level_names") or ["normal"])
            for p in manifest["permissions"]["declared"]}


def _is_launcher(component: dict) -> bool:
    for f in component.get("intent_filters", []):
        if "android.intent.action.MAIN" in f["actions"] and "android.intent.category.LAUNCHER" in f["categories"]:
            return True
    return False


@evaluator("EXPORTED_COMPONENT")
def exported_component(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in _manifest_targets(ctx):
        levels = _custom_permission_levels(t.manifest)
        for kind, items in t.manifest["components"].items():
            singular = KIND_SINGULAR[kind]
            for c in items:
                if c["exported"] is not True:
                    continue
                name = c["name"]
                perms = [p for p in (c.get("permission"), c.get("read_permission"), c.get("write_permission")) if p]
                if kind == "providers":
                    guarded = c.get("read_permission") and c.get("write_permission") or c.get("permission")
                else:
                    guarded = c.get("permission")
                if c.get("enabled") is False:
                    yield Suppression(rule.id, name, "component is disabled")
                    continue
                if guarded and all(is_system_only(p) or "signature" in levels.get(p, []) or
                                   "signatureOrSystem" in levels.get(p, []) for p in perms):
                    yield Suppression(rule.id, name, f"protected by system/signature permission {perms}")
                    continue
                if kind == "activities" and _is_launcher(c) and not any(
                        f["data"] for f in c.get("intent_filters", [])):
                    yield Suppression(rule.id, name, "launcher entry point (exported by necessity)")
                    continue
                actions = {a for f in c.get("intent_filters", []) for a in f["actions"]}
                schemes = sorted({d.get("scheme") for f in c.get("intent_filters", []) for d in f["data"]
                                  if d.get("scheme")})
                weak_perm = guarded and not all(is_system_only(p) for p in perms)
                if kind == "receivers" and actions and actions <= PROTECTED_BROADCASTS:
                    sev, conf = "low", "low"
                    why = "Only protected system broadcasts are declared, but explicit intents can still target it."
                elif kind == "providers":
                    sev, conf = ("medium", "medium") if not guarded else ("low", "low")
                    why = ("Content provider readable/writable by other apps without a permission."
                           if not guarded else "Provider guarded by a non-signature permission.")
                    if c.get("grant_uri_permissions"):
                        why += " URI permission grants are enabled."
                elif kind == "services":
                    sev, conf = ("medium", "medium") if not guarded else ("low", "low")
                    why = "Service can be started or bound by other apps." + (
                        " It is guarded by a non-signature permission." if guarded else "")
                elif kind == "activities" and schemes:
                    sev, conf = "medium", "medium"
                    why = f"Activity handles deep links/URIs (schemes: {', '.join(schemes)}) from other apps."
                else:
                    sev, conf = "low", "medium" if c["exported_declared"] else "low"
                    why = f"Exported {singular} reachable by other apps."
                if weak_perm:
                    why += " The guarding permission is not signature-level."
                short = name.rsplit(".", 1)[-1]
                yield rule.candidate(
                    target_key=t.sha256, affected_component=name, discriminator=singular, file_id=t.file_id,
                    title=f"Exported {singular} requires access-control review: {short}",
                    evidence=[_ev(c, f"{c['tag']} exported={c['exported']} ({c['exported_basis']}); "
                                     f"permission={c.get('permission') or 'none'}")],
                    confidence=conf, confidence_rationale=why + " Reachability only; verify what it exposes.",
                    severity=sev, severity_rationale=why, mapping_key=singular)


@evaluator("PERMISSION_REVIEW")
def permission_review(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in _manifest_targets(ctx):
        app = _app_name(t)
        target_sdk = t.manifest.get("target_sdk")
        for p in t.manifest["permissions"]["requested"]:
            name = p["name"]
            if name not in DANGEROUS and name not in SPECIAL:
                yield Suppression(rule.id, name, "normal or install-time permission")
                continue
            max_sdk = p.get("max_sdk")
            if name == "android.permission.WRITE_EXTERNAL_STORAGE" and (max_sdk and max_sdk <= 28):
                yield Suppression(rule.id, name, f"limited to API {max_sdk} and below (legacy storage)")
                continue
            high = name in HIGH_RISK
            sev = "medium" if high else "low"
            conf = "medium" if name in SPECIAL or name in ("android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
                                                            "android.permission.ACCESS_BACKGROUND_LOCATION") else "low"
            notes = [HIGH_RISK.get(name) or f"Runtime ({DANGEROUS.get(name, 'special')}) permission."]
            if max_sdk:
                notes.append(f"Requested only up to API {max_sdk}.")
                sev, conf = "low", "low"
            if name == "android.permission.WRITE_EXTERNAL_STORAGE" and target_sdk and target_sdk >= 30:
                notes.append("Has no effect for scoped storage on Android 11+ (target SDK >= 30).")
            yield rule.candidate(
                target_key=t.sha256, affected_component=name, discriminator=name, file_id=t.file_id,
                title=f"Permission requires review: {name.rsplit('.', 1)[-1]}",
                description=(f"{app} requests {name}. " + " ".join(notes) +
                             " Confirm the permission is necessary for the app's functionality and is requested "
                             "only when the feature is used."),
                evidence=[EvidenceItem("manifest", p["evidence_id"], f"<{p['tag']}> {name}", p)],
                confidence=conf, confidence_rationale="A requested permission is a review signal, not proof of misuse.",
                severity=sev, severity_rationale=" ".join(notes))
        for d in t.manifest["permissions"]["declared"]:
            names = d.get("protection_level_names") or ["normal"]
            if "signature" in names or "signatureOrSystem" in names:
                continue
            used_by = [c["name"] for items in t.manifest["components"].values() for c in items
                       if d["name"] in (c.get("permission"), c.get("read_permission"), c.get("write_permission"))]
            if not used_by:
                yield Suppression(rule.id, d["name"], "custom permission not used to protect a component")
                continue
            yield rule.candidate(
                target_key=t.sha256, affected_component=d["name"], discriminator="custom:" + d["name"],
                file_id=t.file_id, mapping_key="custom_permission",
                title=f"Custom permission with weak protection level: {d['name'].rsplit('.', 1)[-1]}",
                description=(f"The custom permission {d['name']} has protection level {'|'.join(names)} and guards "
                             f"{len(used_by)} component(s). Any app can request a normal permission, so it does not "
                             "restrict access to those components."),
                evidence=[EvidenceItem("manifest", d["evidence_id"], f"<permission> {d['name']} ({'|'.join(names)})",
                                       {**d, "guards": used_by})],
                confidence="medium", confidence_rationale="Protection level is declared in the manifest.",
                severity="medium" if "dangerous" not in names else "low",
                severity_rationale="Components guarded by this permission are reachable by any app that requests it.",
            )
