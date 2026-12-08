"""Phase 4: WebView evidence and rules."""
from app.analysis.webview import webview_evidence
from tests.helpers import candidates, real_target, run_rule, source_target

ACTIVITY = '''package com.lab.app;
public class BrowserActivity extends Activity {
    void onCreate(Bundle b) {
        WebView webView = new WebView(this);
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowUniversalAccessFromFileURLs(true);
        settings.setAllowFileAccess(true);
        settings.setMixedContentMode(0);
        WebView.setWebContentsDebuggingEnabled(true);
        webView.addJavascriptInterface(new Bridge(), "Android");
        webView.loadUrl("http://lab.example.net/app.html");
    }
}'''


def test_webview_evidence_structure(tmp_path):
    t = source_target(tmp_path, ACTIVITY, "BrowserActivity.java")
    wv = webview_evidence(t.code)
    settings = {c["setting"]: c for c in wv["calls"]}
    js = settings["javascript_enabled"]
    assert js["class"] == "com.lab.app.BrowserActivity" and js["method"] == "onCreate"
    assert js["value"] is True and js["location"] == "BrowserActivity.java:6"
    assert settings["javascript_interface"]["interface_name"] == "Android"
    assert settings["load_url"]["value"] == "http://lab.example.net/app.html"
    assert any(u["url"] == "http://lab.example.net/app.html" for u in wv["urls"])


def test_javascript_interface_high_when_js_and_cleartext(tmp_path):
    (f,) = candidates("WEBVIEW_JAVASCRIPT_INTERFACE", source_target(tmp_path, ACTIVITY, "BrowserActivity.java"))
    assert f.severity == "high" and f.confidence == "high" and f.title.endswith("Android")
    assert f.status == "candidate"


def test_file_access_rules(tmp_path):
    found = candidates("WEBVIEW_FILE_ACCESS", source_target(tmp_path, ACTIVITY, "BrowserActivity.java"))
    sev = {f.title.split(": ")[1]: f.severity for f in found}
    assert sev == {"setAllowUniversalAccessFromFileURLs(true)": "high", "setAllowFileAccess(true)": "low"}


def test_insecure_settings(tmp_path):
    found = candidates("WEBVIEW_INSECURE_SETTINGS", source_target(tmp_path, ACTIVITY, "BrowserActivity.java"))
    titles = {f.title for f in found}
    assert titles == {"WebView always allows mixed content", "WebView remote debugging enabled",
                      "WebView runs JavaScript on cleartext content"}
    dbg = next(f for f in found if "debugging" in f.title)
    assert [m.mastg_id for m in dbg.mappings] == ["MASTG-TEST-0227"]


def test_secure_webview_produces_no_findings(tmp_path):
    src = '''package com.lab.app;
class Safe { void f(WebView w) {
    WebSettings s = w.getSettings();
    s.setJavaScriptEnabled(true);
    s.setAllowFileAccess(false);
    s.setAllowUniversalAccessFromFileURLs(false);
    w.loadUrl("https://lab.example.net/");
} }'''
    t = source_target(tmp_path, src, "Safe.java")
    for rule in ("WEBVIEW_JAVASCRIPT_INTERFACE", "WEBVIEW_FILE_ACCESS", "WEBVIEW_INSECURE_SETTINGS"):
        assert candidates(rule, t) == [], rule
    # JavaScript enabled is recorded as evidence, but is not a finding by itself.
    assert any(c["setting"] == "javascript_enabled" for c in webview_evidence(t.code)["calls"])


def test_ssl_error_proceed_from_smali(tmp_path):
    smali = '''.class public Lcom/lab/app/Client;
.method public onReceivedSslError(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V
    invoke-virtual {p2}, Landroid/webkit/SslErrorHandler;->proceed()V
    return-void
.end method'''
    (f,) = candidates("WEBVIEW_INSECURE_SETTINGS", source_target(tmp_path, smali, "Client.smali"))
    assert "SSL" in f.title and [m.mastg_id for m in f.mappings] == ["MASTG-TEST-0284"]


def test_generic_proceed_without_type_is_ignored(tmp_path):
    t = source_target(tmp_path, 'package a; class B { void x(Task t) { t.proceed(); } }', "B.java")
    assert candidates("WEBVIEW_INSECURE_SETTINGS", t) == []


def test_kotlin_property_syntax(tmp_path):
    src = 'package com.lab\nclass K { fun f(w: WebView) { w.settings.allowFileAccessFromFileURLs = true } }'
    (f,) = candidates("WEBVIEW_FILE_ACCESS", source_target(tmp_path, src, "K.kt"))
    assert "setAllowFileAccessFromFileURLs" in f.title


def test_component_mapping_for_apk(tmp_path):
    t = source_target(tmp_path, ACTIVITY, "BrowserActivity.java")
    t.code["components"] = [{"tag": "activity", "name": "com.lab.app.BrowserActivity"}]
    (f,) = candidates("WEBVIEW_JAVASCRIPT_INTERFACE", t)
    assert f.affected_component == "com.lab.app.BrowserActivity"


def test_real_binary_eye_has_no_webview_findings():
    t = real_target()
    for rule in ("WEBVIEW_JAVASCRIPT_INTERFACE", "WEBVIEW_FILE_ACCESS", "WEBVIEW_INSECURE_SETTINGS"):
        assert run_rule(rule, t)[0] == []
