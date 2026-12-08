"""WebView rules over code evidence."""
from __future__ import annotations

from typing import Iterator

from app.analysis.webview import webview_evidence
from app.rules.base import EvaluationContext, EvidenceItem, RuleDefinition
from app.rules.registry import evaluator


def _ev(item: dict, summary: str) -> EvidenceItem:
    return EvidenceItem("code", item.get("location") or "", summary, dict(item))


def _targets(ctx):
    for t in ctx.targets:
        if t.code:
            yield t, webview_evidence(t.code, t.code.get("package_name"))


def _cleartext_or_file(urls: list) -> list[str]:
    return [u for u in urls if isinstance(u, str) and u.lower().startswith(("http://", "file://"))]


@evaluator("WEBVIEW_JAVASCRIPT_INTERFACE")
def js_interface(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t, wv in _targets(ctx):
        min_sdk = (t.apk_metadata or {}).get("min_sdk")
        for cls, info in wv["by_class"].items():
            for item in [c for c in info["calls"] if c["setting"] == "javascript_interface"]:
                js = info["settings"].get("javascript_enabled") is True
                risky_urls = _cleartext_or_file(info.get("loaded_urls", []))
                if js and (risky_urls or (min_sdk is not None and min_sdk < 17)):
                    sev, conf = "high", "high"
                    why = ("JavaScript is enabled in the same class and it loads " +
                           (f"cleartext/file URLs ({', '.join(risky_urls[:3])})" if risky_urls else
                            f"content on devices down to API {min_sdk} (reflection attack)"))
                elif js:
                    sev, conf = "medium", "medium"
                    why = "JavaScript is enabled in the same class; verify what content is loaded."
                else:
                    sev, conf = "medium", "low"
                    why = "Interface registered; JavaScript enablement was not observed in the same class."
                name = item.get("interface_name")
                yield rule.candidate(
                    target_key=t.sha256, affected_component=item.get("component") or cls, file_id=t.file_id,
                    discriminator=f"{cls}|{name}|{item.get('location')}",
                    title=f"Java object exposed to WebView JavaScript{': ' + name if name else ''}",
                    evidence=[_ev(item, f"addJavascriptInterface in {cls}.{item.get('method')}")] +
                             [_ev(c, f"{c['setting']}={c['value']}") for c in info["calls"]
                              if c["setting"] in ("javascript_enabled", "load_url")][:5],
                    confidence=conf, confidence_rationale=why, severity=sev, severity_rationale=why)


@evaluator("WEBVIEW_FILE_ACCESS")
def file_access(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t, wv in _targets(ctx):
        for item in wv["calls"]:
            s, v = item["setting"], item["value"]
            if v is not True:
                continue
            if s in ("file_access_from_file_urls", "universal_access_from_file_urls"):
                sev, conf = ("high" if s == "universal_access_from_file_urls" else "medium"), "high"
            elif s == "file_access":
                sev, conf = "low", "low"
            else:
                continue
            api = item["api"].rsplit(".", 1)[-1]
            yield rule.candidate(
                target_key=t.sha256, affected_component=item.get("component") or item["class"], file_id=t.file_id,
                discriminator=f"{item['class']}|{s}|{item.get('location')}",
                title=f"WebView allows access to local files: {api}(true)",
                evidence=[_ev(item, f"{api}(true) in {item['class']}.{item['method']}")],
                confidence=conf, confidence_rationale=f"{api} is called with a literal true.",
                severity=sev, severity_rationale=("File URLs can read other files and reach remote origins."
                                                  if sev != "low" else
                                                  "File access alone is risky only if untrusted content is loaded."))


@evaluator("WEBVIEW_INSECURE_SETTINGS")
def insecure_settings(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t, wv in _targets(ctx):
        for item in wv["calls"]:
            s, v = item["setting"], item["value"]
            where = f"{item['class']}.{item['method']}"
            if s == "ssl_error_proceed":
                key, title, sev, conf = "ssl_error", "WebView ignores SSL errors (SslErrorHandler.proceed)", "high", "medium"
                why = "proceed() is called on the SSL error handler; verify it is not reached for untrusted certificates."
            elif s == "mixed_content_mode" and v == 0:
                key, title, sev, conf = "mixed_content", "WebView always allows mixed content", "medium", "high"
                why = "setMixedContentMode(MIXED_CONTENT_ALWAYS_ALLOW) lets HTTP content load into HTTPS pages."
            elif s == "web_contents_debugging" and v is True:
                key, title, sev, conf = "debugging", "WebView remote debugging enabled", "low", "medium"
                why = "setWebContentsDebuggingEnabled(true) is called; verify it is limited to debug builds."
            else:
                continue
            yield rule.candidate(
                target_key=t.sha256, affected_component=item.get("component") or item["class"], file_id=t.file_id,
                discriminator=f"{key}|{item.get('location')}", title=title, mapping_key=key,
                evidence=[_ev(item, f"{item['api']} in {where}")], confidence=conf, confidence_rationale=why,
                severity=sev, severity_rationale=why)
        for cls, info in wv["by_class"].items():
            if info["settings"].get("javascript_enabled") is not True:
                continue
            risky = [u for u in info.get("loaded_urls", []) if isinstance(u, str) and u.lower().startswith("http://")]
            if not risky:
                continue
            js_item = next(c for c in info["calls"] if c["setting"] == "javascript_enabled")
            yield rule.candidate(
                target_key=t.sha256, affected_component=js_item.get("component") or cls, file_id=t.file_id,
                discriminator=f"js_cleartext|{cls}", title="WebView runs JavaScript on cleartext content",
                evidence=[_ev(js_item, "setJavaScriptEnabled(true)")] +
                         [_ev(c, f"loadUrl(\"{c['value']}\")") for c in info["calls"] if c["setting"] == "load_url"][:5],
                confidence="high", confidence_rationale="JavaScript is enabled and http:// URLs are loaded in the same class.",
                severity="medium", severity_rationale="A network attacker can inject script into the WebView.")
