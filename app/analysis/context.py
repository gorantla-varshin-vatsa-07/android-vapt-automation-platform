"""Context helpers shared by rules: library detection and code-to-component mapping."""
from __future__ import annotations

import re

LIBRARY_PREFIXES = (
    "android.", "androidx.", "com.google.", "com.android.", "kotlin.", "kotlinx.", "java.", "javax.",
    "okhttp3.", "okio.", "retrofit2.", "com.squareup.", "org.jetbrains.", "org.intellij.",
    "com.facebook.", "io.reactivex.", "org.apache.", "org.bouncycastle.", "org.spongycastle.",
    "com.fasterxml.", "org.json.", "dagger.", "com.bumptech.", "io.flutter.", "org.chromium.",
)
SECURITY_CONTEXT = re.compile(
    r"(pass(word|wd)?|pwd|auth|login|logon|token|credential|secret|sign(ature)?|verif|hmac|crypt|"
    r"cipher|(?:api|secret|private|crypt|sign(?:ing)?|master|session)_?key|keystore|secure|session|otp|"
    r"integrity|tamper|licen[cs]e|nonce|salt)", re.I)
NON_SECURITY_CONTEXT = re.compile(
    r"(cache|etag|checksum|crc|digest(ofcontent)?|filename|file_?name|thumbnail|image|bitmap|"
    r"fingerprint_?file|dedup|hash_?code|bucket|shard|display|format|content_?hash|uuid|analytics)", re.I)


def is_library_class(class_name: str | None, app_package: str | None = None) -> bool:
    if not class_name:
        return False
    if app_package and class_name.startswith(app_package + "."):
        return False
    return class_name.startswith(LIBRARY_PREFIXES)


def is_obfuscated(name: str | None) -> bool:
    if not name:
        return True
    last = name.rsplit(".", 1)[-1]
    return len(last) <= 3 and last.islower() if last.isalpha() or last.isalnum() else False


def component_for_class(class_name: str | None, components: list[dict]) -> str | None:
    """Map a code class (or one of its inner classes) to a manifest component name."""
    if not class_name:
        return None
    outer = class_name.split("$")[0]
    for comp in components:
        if comp.get("name") in (class_name, outer):
            return comp["name"]
    return None


def purpose_from_context(class_name: str | None, method: str | None = None, field: str | None = None) -> str:
    """'security', 'non_security' or 'unknown'.

    The method/field names are the most specific context and are checked first; a
    non-security purpose there (e.g. ``cacheKey``) wins over a security word in the
    enclosing class name.
    """
    specific = " ".join(p for p in (method, field) if p)
    for text in (specific, class_name or ""):
        if not text:
            continue
        if NON_SECURITY_CONTEXT.search(text):
            return "non_security"
        if SECURITY_CONTEXT.search(text):
            return "security"
    return "unknown"
