"""Phase 2: multi-signal secret detection with placeholder / false-positive suppression."""
import pytest

from app.analysis.sensitive import assess_secret, is_placeholder, mask, shannon_entropy
from tests.helpers import apk_target, candidates, run_rule, source_target
from tests.apk_builder import build_apk


# ---- signal-level tests -----------------------------------------------------------
@pytest.mark.parametrize("value,name,call", [
    ("AKIAZ7QW3RT5YU8IOP2L", None, None),                     # AWS key id format alone
    ("sk_" + "live_51HbQwErTyUiOp1234567890ab", None, None),       # Stripe live key
    ("-----BEGIN RSA PRIVATE KEY-----MIIEow", None, None),    # private key block
    ("9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c", "API_KEY", None),    # sensitive name + entropy + shape
    ("hunter2Secret!", "DB_PASSWORD", None),                  # sensitive name + shape
    ("Tr0ub4dor&3xyz", None, "setPassword"),                  # sensitive call context
    ("s3cr3t-V4lue", None, None),                             # see below: needs context
])
def test_true_positive_signals(value, name, call):
    result = assess_secret(value, name, call)
    if value == "s3cr3t-V4lue":
        assert result is None  # shape alone is never enough
    else:
        assert result is not None and result.score >= 3


@pytest.mark.parametrize("value,name", [
    ("test", "PASSWORD"), ("example_api_key_123", "API_KEY"), ("sample-token-value", "TOKEN"),
    ("changeme", "PASSWORD"), ("changeme123", "DB_PASSWORD"), ("your_api_key_here", "API_KEY"),
    ("AKIAIOSFODNN7EXAMPLE", None),                       # AWS documentation example key
    ("xxxxxxxxxxxxxxxx", "SECRET"), ("********", "PASSWORD"), ("${API_KEY}", "API_KEY"),
    ("Zx8Qp2Lm9Vr4Tt6Yb1Nc", "TEST_API_KEY"),            # name says it is a test value
    ("Password", "PASSWORD"), ("Enter your password", "password_hint"),  # UI text
    ("password_field", "KEY"), ("DESCRIPTION", "TITLE"), ("authority", "x"),
    ("com.example.app.MainActivity", "token_class"), ("res/layout/main.xml", "api_key_layout"),
    ("9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c", None),          # entropy alone
    ("correct horse battery staple", "PASSWORD"),        # natural language
    ("markusfisch.de", None),
])
def test_false_positive_suppression(value, name):
    assert assess_secret(value, name) is None


def test_placeholder_and_entropy_helpers():
    assert is_placeholder("CHANGEME") and is_placeholder("my-test-key") and not is_placeholder("Zx8Qp2Lm9Vr4")
    assert shannon_entropy("aaaa") == 0 and shannon_entropy("abcd") == 2


def test_mask_never_reveals_value():
    secret = "Zx8Qp2Lm9Vr4Tt6Yb1Nc"
    m = mask(secret)
    assert secret not in m and "len=20" in m and "sha256:" in m
    assert "hunter2" not in mask("hunter2")


# ---- rule-level tests -----------------------------------------------------------
JAVA = '''package com.lab.app;
public class Config {
    // password = "commentedOutSecret99"   <- comments are ignored
    public static final String API_KEY = "Zx8Qp2Lm9Vr4Tt6Yb1Nc";
    private static final String DB_PASSWORD = "hunter2Secret!";
    private static final String TEST_PASSWORD = "changeme";
    private static final String SAMPLE_TOKEN = "sampleTokenValue123";
    public static final String WELCOME = "Welcome back";
    public static final String AWS = "AKIAZ7QW3RT5YU8IOP2L";
    public static final String AWS_COPY = "AKIAZ7QW3RT5YU8IOP2L";
}'''


def test_rule_finds_real_secrets_and_suppresses_placeholders(tmp_path):
    found = candidates("HARDCODED_SECRET", source_target(tmp_path, JAVA, "Config.java"))
    names = {f.evidence[0].data["name"] for f in found}
    assert names == {"API_KEY", "DB_PASSWORD", "AWS"}  # AWS_COPY is the same value: de-duplicated
    for f in found:
        ev = f.evidence[0].data
        assert f.status == "candidate"
        assert "Zx8Qp2Lm9Vr4Tt6Yb1Nc" not in str(ev) and "hunter2Secret!" not in str(ev)  # masked
        assert ev["location"].startswith("Config.java:")
    aws = next(f for f in found if f.evidence[0].data["name"] == "AWS")
    assert aws.confidence == "high" and "known_format:aws_access_key_id" in aws.evidence[0].data["signals"]


def test_resource_and_asset_secrets(tmp_path):
    t = apk_target(tmp_path, build_apk(extra={
        "assets/app.properties": b"client_secret=Q9wE2rT5yU8iO1pA3sD6\nwelcome_text=Hello there\nexample_key=abc\n"}))
    found = candidates("HARDCODED_SECRET", t)
    assert [f.evidence[0].data["name"] for f in found] == ["client_secret"]
    assert found[0].evidence[0].data["origin"] == "text"


def test_library_code_signal_is_suppressed(tmp_path):
    src = 'package okhttp3.internal;\nclass X { static final String API_KEY = "Zx8Qp2Lm9Vr4Tt6Yb1Nc"; }'
    found, suppressed = run_rule("HARDCODED_SECRET", source_target(tmp_path, src, "X.java"))
    assert found == [] and any("library" in s.reason for s in suppressed)


def test_no_secrets_in_real_binary_eye():
    from tests.helpers import real_target
    assert candidates("HARDCODED_SECRET", real_target()) == []
