"""Derive structured WebView evidence from normalised code evidence (read-only)."""
from __future__ import annotations

import re
from typing import Any

from app.analysis.context import component_for_class, is_library_class

WEBVIEW_SETTERS = {
    "setJavaScriptEnabled": "javascript_enabled",
    "setAllowFileAccess": "file_access",
    "setAllowFileAccessFromFileURLs": "file_access_from_file_urls",
    "setAllowUniversalAccessFromFileURLs": "universal_access_from_file_urls",
    "setAllowContentAccess": "content_access",
    "setMixedContentMode": "mixed_content_mode",
    "setWebContentsDebuggingEnabled": "web_contents_debugging",
    "setSavePassword": "save_password",
    "setDomStorageEnabled": "dom_storage",
    "setGeolocationEnabled": "geolocation",
}
WEBVIEW_CALLS = {"addJavascriptInterface": "javascript_interface", "loadUrl": "load_url",
                 "loadDataWithBaseURL": "load_data", "postUrl": "post_url", "evaluateJavascript": "evaluate_js",
                 "proceed": "ssl_error_proceed"}
WEBVIEW_RECEIVERS = {"WebSettings", "WebView", "SslErrorHandler", "?", "settings", "webView", "webview"}
URL_RE = re.compile(r"^(https?|file|content|javascript)://?[^\s\"'<>]*$", re.I)


def _receiver_ok(call: dict[str, Any], method: str) -> bool:
    recv = call.get("receiver") or call.get("name", "").split(".")[0]
    api = call.get("api", "")
    if api.startswith("android.webkit."):
        if method == "proceed":
            return api == "android.webkit.SslErrorHandler.proceed"
        return True
    if method == "proceed":
        return False  # too generic without a resolved type
    return recv in WEBVIEW_RECEIVERS or not recv[:1].isupper()


def webview_evidence(code: dict[str, Any] | None, app_package: str | None = None) -> dict[str, Any]:
    """Return {'calls': [...], 'urls': [...], 'by_class': {...}}. Library code is excluded."""
    if not code:
        return {"calls": [], "urls": [], "by_class": {}}
    components = code.get("components", [])
    items: list[dict[str, Any]] = []
    for call in code.get("calls", []):
        m = call.get("method_name") or call.get("name", "").rsplit(".", 1)[-1]
        if m not in WEBVIEW_SETTERS and m not in WEBVIEW_CALLS:
            continue
        if not _receiver_ok(call, m) or is_library_class(call.get("class_name"), app_package):
            continue
        arg = call["args"][0] if call.get("args") else {"kind": "unknown"}
        value: Any = arg.get("value") if arg.get("kind") in ("int", "string") else None
        if m in WEBVIEW_SETTERS and arg.get("kind") == "int" and m != "setMixedContentMode":
            value = bool(value)
        items.append({
            "class": call.get("class_name"), "method": call.get("method"),
            "component": component_for_class(call.get("class_name"), components),
            "api": call.get("api"), "setting": WEBVIEW_SETTERS.get(m) or WEBVIEW_CALLS[m],
            "value": value, "value_resolved": value is not None,
            "interface_name": (call["args"][1].get("value") if m == "addJavascriptInterface" and len(call["args"]) > 1
                               and call["args"][1].get("kind") == "string" else None),
            "location": call.get("location"),
        })
    urls: dict[str, dict[str, Any]] = {}
    for s in code.get("strings", []):
        v = s["value"].strip()
        if URL_RE.match(v) and not is_library_class(s.get("class_name"), app_package) and len(urls) < 500:
            urls.setdefault(v, {"url": v, "class": s.get("class_name"), "method": s.get("method"),
                                "location": s.get("location")})
    by_class: dict[str, dict[str, Any]] = {}
    for it in items:
        entry = by_class.setdefault(it["class"] or "?", {"settings": {}, "calls": []})
        entry["calls"].append(it)
        if it["value_resolved"]:
            entry["settings"][it["setting"]] = it["value"]
    for it in items:
        if it["setting"] in ("load_url", "post_url") and it["value"]:
            by_class[it["class"] or "?"].setdefault("loaded_urls", []).append(it["value"])
    return {"calls": items, "urls": list(urls.values()), "by_class": by_class}
