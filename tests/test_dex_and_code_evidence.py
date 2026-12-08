"""Read-only DEX reader and code evidence extraction."""
import io
import zipfile

import pytest

from app.services.code_evidence import CodeEvidenceError, extract_code_evidence
from app.services.dex import DexError, DexFile
from app.services.source_evidence import extract_java_like, extract_smali, tokenize
from tests.apk_builder import build_apk
from tests.conftest import REAL_APK


def test_real_dex_strings_and_calls():
    with zipfile.ZipFile(REAL_APK) as zf:
        dex = DexFile(zf.read("classes.dex"))
    strings, calls, truncated = dex.collect_evidence(("java.security.",), 100_000, 10_000, 4)
    assert not truncated and len(strings) > 1000
    md = [c for c in calls if c.name == "MessageDigest.getInstance" and c.args and c.args[0].get("value") == "MD5"]
    assert md and md[0].class_name == "de.markusfisch.android.binaryeye.activity.DecodeActivity"
    assert md[0].location.startswith("classes.dex:de.markusfisch.android.binaryeye.activity.DecodeActivity.")


@pytest.mark.parametrize("data", [b"", b"not a dex at all", b"dex\n035\x00" + b"\x00" * 50,
                                  b"dex\n035\x00" + b"\xff" * 200])
def test_malformed_dex_rejected(data):
    with pytest.raises(DexError):
        DexFile(data).collect_evidence(("java.",), 10, 10)


def test_real_apk_code_evidence():
    ev = extract_code_evidence(REAL_APK, REAL_APK.name)
    assert ev["source_type"] == "apk" and ev["dex_files"] == ["classes.dex"]
    assert ev["stats"]["strings"] > 1000 and ev["stats"]["calls"] > 100 and ev["warnings"] == []
    assert any(c["name"] == "MessageDigest.getInstance" for c in ev["calls"])
    assert any(kv["origin"] == "resource" for kv in ev["key_values"])
    assert {"tag": "service", "name": "de.markusfisch.android.binaryeye.service.ScanTileService"} in ev["components"]


def test_undecodable_dex_is_a_warning_not_a_crash(tmp_path):
    p = tmp_path / "a.apk"
    p.write_bytes(build_apk())  # the builder's classes.dex is a stub
    ev = extract_code_evidence(p, "a.apk")
    assert ev["warnings"] and ev["strings"] == [] or ev["warnings"]


@pytest.mark.parametrize("data", [b"not a zip", b"PK\x03\x04garbage"])
def test_corrupted_apk_raises_clean_error(tmp_path, data):
    p = tmp_path / "bad.apk"
    p.write_bytes(data)
    with pytest.raises(CodeEvidenceError):
        extract_code_evidence(p, "bad.apk")


def test_text_assets_are_read(tmp_path):
    p = tmp_path / "a.apk"
    p.write_bytes(build_apk(extra={"assets/config.properties": b"api_key=Zx8Qp2Lm9Vr4Tt6Yb1Nc\nname=demo\n"}))
    ev = extract_code_evidence(p, "a.apk")
    assert {"key": "api_key", "value": "Zx8Qp2Lm9Vr4Tt6Yb1Nc"} in [{k: kv[k] for k in ("key", "value")}
                                                               for kv in ev["key_values"]]


def test_unsupported_file_type_returns_none(tmp_path):
    p = tmp_path / "x.pdf"
    p.write_bytes(b"%PDF")
    assert extract_code_evidence(p, "x.pdf") is None


def test_tokenizer_drops_comments_keeps_strings():
    toks = tokenize('a = "x // not a comment"; // DES comment\n/* RC4 */ b = 1;')
    assert ("str", "x // not a comment", 1) in toks
    assert not any(t[1] in ("DES", "RC4") for t in toks)


def test_java_extraction_context():
    src = '''package p;
class C {
  static final String T = "AES/ECB/PKCS5Padding";
  void m() { Cipher c = Cipher.getInstance(T); map.put("password", "s3cr3t-V4lue"); }
}'''
    r = extract_java_like(src, "C.java")
    call = next(c for c in r["calls"] if c["name"] == "Cipher.getInstance")
    assert call["args"][0] == {"kind": "string", "value": "AES/ECB/PKCS5Padding", "field": "T"}
    assert call["class_name"] == "p.C" and call["method"] == "m" and call["location"] == "C.java:4"
    s = next(x for x in r["strings"] if x["value"] == "s3cr3t-V4lue")
    assert s["previous_string"] == "password" and s["next_call"] == "put"


def test_kotlin_property_setter_becomes_call():
    r = extract_java_like('fun f() { webView.settings.javaScriptEnabled = true }', "W.kt")
    assert any(c["method_name"] == "setJavaScriptEnabled" and c["args"] == [{"kind": "int", "value": 1}]
               for c in r["calls"])


def test_smali_extraction():
    smali = '''.class public Lcom/x/Crypto;
.field private static final KEY:Ljava/lang/String; = "k3y-Value-998877"
.method public enc()V
    const-string v0, "DES/CBC/PKCS5Padding"
    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    return-void
.end method'''
    r = extract_smali(smali, "Crypto.smali")
    call = r["calls"][0]
    assert call["api"] == "javax.crypto.Cipher.getInstance" and call["args"][0]["value"] == "DES/CBC/PKCS5Padding"
    assert call["class_name"] == "com.x.Crypto" and call["method"] == "enc"
    assert any(s["field"] == "KEY" for s in r["strings"])
