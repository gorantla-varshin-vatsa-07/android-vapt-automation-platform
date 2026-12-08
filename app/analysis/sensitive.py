"""Shared, pure helpers for recognising and masking sensitive values.

Used by the secrets rule, the log/storage rules and the dynamic-evidence
sanitiser. Recognition combines several independent signals (known token
formats, sensitive names, entropy, value shape, call context) and suppresses
placeholders, natural-language text and code identifiers. Nothing here performs
I/O or network access.
"""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field

# ---- known token formats (high-precision patterns) ------------------------------
KNOWN_FORMATS: list[tuple[str, str, re.Pattern]] = [
    ("aws_access_key_id", "API key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", "API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("github_token", "Access token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("slack_token", "Access token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe_secret_key", "API key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b")),
    ("private_key_block", "Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("jwt", "Access token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_token", "Access token", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    ("url_credentials", "Credential", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]{1,64}:[^\s/@]{3,64}@[\w.-]+")),
]

SENSITIVE_NAME = re.compile(
    r"(pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"client[_-]?secret|auth(?:orization|entication|[_-]?token|[_-]?key)?(?!or)(?!enticat)|credential|session[_-]?id|cookie|signing[_-]?key|"
    r"encryption[_-]?key|aes[_-]?key|master[_-]?key|bearer)", re.I)
# Names that carry a sensitive word but are not secrets (labels, hints, keys of preferences).
NON_SECRET_NAME = re.compile(
    r"(hint|label|title|message|msg|error|prompt|description|desc|text|caption|tag|"
    r"pref(?:erence)?s?_?key|_key_name|field|column|url|uri|endpoint|path|action|intent|"
    r"type|length|min|max|policy|pattern|regex|format|placeholder)", re.I)

PLACEHOLDER_WORDS = ("test", "example", "sample", "changeme", "change_me", "placeholder", "dummy", "fake",
                     "mock", "your_", "your-", "yourkey", "insert", "replace", "todo", "fixme", "xxxx",
                     "lorem", "foobar", "default", "demo", "redacted", "<", "${", "{{", "%s", "****")
PLACEHOLDER_EXACT = {"password", "secret", "token", "apikey", "api_key", "null", "none", "undefined",
                     "true", "false", "admin", "user", "username", "pass", "1234", "12345", "123456",
                     "abc123", "qwerty", "letmein", "empty", "n/a", "na", "unknown", "key", "value"}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def char_classes(value: str) -> int:
    return sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))


def is_placeholder(value: str, name: str | None = None) -> bool:
    v = value.strip().lower()
    if not v or v in PLACEHOLDER_EXACT:
        return True
    if any(w in v for w in PLACEHOLDER_WORDS):
        return True
    if len(set(v)) <= 2:  # "aaaaaaa", "********", "0000"
        return True
    if name and re.search(r"(test|example|sample|dummy|mock|fake|placeholder|demo)", name, re.I):
        return True
    return False


def looks_like_natural_language(value: str) -> bool:
    """English-like text: words separated by spaces, or a single plain word."""
    v = value.strip()
    if " " in v and re.fullmatch(r"[A-Za-z][A-Za-z ,.'!?:;()-]*", v):
        return True
    if len(v.split()) >= 3:
        return True
    if re.fullmatch(r"[A-Za-z]+", v) and len(v) <= 20:
        letters = v.lower()
        vowels = sum(ch in "aeiouy" for ch in letters)
        # Plain dictionary-shaped word: letters only and a natural vowel ratio, or CamelCase words.
        if 0.2 <= vowels / len(letters) <= 0.7 or re.fullmatch(r"(?:[A-Z][a-z]+)+", v):
            return True
    return False


def looks_like_code_identifier(value: str) -> bool:
    v = value.strip()
    return bool(
        re.fullmatch(r"[a-z]+(?:[A-Z][a-z0-9]*)+", v)                        # camelCase
        or re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", v)                 # CONSTANT_CASE
        or re.fullmatch(r"[a-z0-9]+(?:_[a-z0-9]+)+", v)                      # snake_case
        or re.fullmatch(r"[a-zA-Z_][\w$]*(?:\.[a-zA-Z_][\w$]*){2,}", v)      # dotted names
        or re.fullmatch(r"L[\w/$]+;", v)                                       # type descriptors
        or re.fullmatch(r"[A-Z][\w$]*\.[a-z][\w$]*", v)                       # Class.member
        or re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,24}", v)                    # host names
        or re.fullmatch(r"(?:res|assets|lib|META-INF)/[\w./-]+", v)          # package paths
        or re.fullmatch(r"[\w-]+\.(?:xml|json|png|jpg|webp|ttf|otf|so|dex|txt|html|js|css|properties)", v)
        or re.fullmatch(r"%[\w.$-]*[sdf]", v)
        or v.startswith(("http://", "https://", "android.", "androidx.", "com.", "org.", "java", "kotlin"))
    )


@dataclass
class SecretAssessment:
    secret_type: str
    score: int
    confidence: str
    signals: list[str] = field(default_factory=list)
    suppressed_by: str | None = None


def assess_secret(value: str, name: str | None = None, call: str | None = None,
                  previous_string: str | None = None) -> SecretAssessment | None:
    """Score a candidate value using several independent signals.

    Returns None when the value should not be reported. Signals:
      known_format (+3), sensitive_name (+2), sensitive_call (+1), high_entropy (+1),
      secret_shape (+1). A candidate needs a score of at least 3 *and* at least
      two distinct signals, or a known format.
    """
    v = value.strip()
    if len(v) < 6 or len(v) > 4096:
        return None
    # A neighbouring string only counts as a key name when it is shaped like one.
    if previous_string and not re.fullmatch(r"[\w.\-]{2,40}", previous_string):
        previous_string = None
    context_name = " ".join(x for x in (name, previous_string) if x)
    signals: list[str] = []
    score = 0
    secret_type = "Embedded secret"
    known = None
    for fmt_id, fmt_type, pat in KNOWN_FORMATS:
        if pat.search(v):
            known = fmt_id
            secret_type = fmt_type
            signals.append(f"known_format:{fmt_id}")
            score += 3
            break
    if is_placeholder(v, context_name):
        return None
    sensitive_name = bool(context_name and SENSITIVE_NAME.search(context_name)
                          and not NON_SECRET_NAME.search(name or ""))
    if sensitive_name:
        signals.append("sensitive_name")
        # The variable/field/key itself is stronger evidence than a nearby string.
        score += 3 if (name and SENSITIVE_NAME.search(name)) else 2
        m = SENSITIVE_NAME.search(context_name).group(1).lower()
        if known is None:
            secret_type = ("Hardcoded password" if m.startswith(("pass", "pwd")) else
                           "Access token" if "token" in m or "bearer" in m or "session" in m or "cookie" in m else
                           "API key" if "key" in m and "private" not in m else
                           "Private key" if "private" in m else
                           "Credential" if "cred" in m or "auth" in m else "Embedded secret")
    if call and SENSITIVE_NAME.search(call):
        signals.append("sensitive_call")
        score += 2
        if secret_type == "Embedded secret" and re.search(r"pass|pwd", call, re.I):
            secret_type = "Hardcoded password"
    entropy = shannon_entropy(v)
    if len(v) >= 16 and entropy >= 3.5 and char_classes(v) >= 2:
        signals.append(f"high_entropy:{entropy:.2f}")
        score += 1
    if " " not in v and 8 <= len(v) <= 256 and char_classes(v) >= 2:
        signals.append("secret_shape")
        score += 1
    if known is None:
        if re.search(r"\s", v):
            return None  # free text / format strings
        if looks_like_natural_language(v):
            return None
        if looks_like_code_identifier(v):
            return None
        if not sensitive_name and not (call and SENSITIVE_NAME.search(call)):
            return None  # entropy or shape alone is never enough
    distinct = {s.split(":")[0] for s in signals}
    if known is None and (score < 3 or len(distinct) < 2):
        return None
    confidence = "high" if score >= 5 or known in ("private_key_block", "aws_access_key_id",
                                                    "stripe_secret_key", "github_token") else \
        "medium" if score >= 4 else "low"
    if known == "google_api_key" and confidence == "high":
        confidence = "medium"  # Google API keys are often intentionally embedded and restricted server-side
    return SecretAssessment(secret_type, score, confidence, signals)


def mask(value: str) -> str:
    """Non-reversible display form of a sensitive value."""
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]
    if len(value) >= 12:
        return f"{value[:3]}…{value[-2:]} (len={len(value)}, sha256:{digest})"
    return f"*** (len={len(value)}, sha256:{digest})"


# ---- free-text sanitiser (dynamic evidence) -------------------------------------
_KV_IN_TEXT = re.compile(
    r"(?<![/\w])(?P<key>[\"']?(?:[\w.-]*?(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"authorization|auth|session(?:[_-]?id)?|cookie|bearer|pin|otp|ssn|card(?:[_-]?number)?|cvv)[\w.-]*)[\"']?)"
    r"(?P<sep>\s*[:=]\s*)(?P<val>\[[^\]]*\]|<[^>]*>|\"[^\"]*\"|'[^']*'|[^\s,;&}\]]+)", re.I)
SENSITIVE_KEY_IN_TEXT = re.compile(
    r"(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|authorization|auth|session|cookie|"
    r"bearer|pin|otp|ssn|card|cvv|credential)", re.I)
_XML_PREF = re.compile(r'<(?:string|int|long|float)\s+name="(?P<key>[^"]{1,100})"\s*>(?P<val>[^<]{1,2000})</')
_XML_PREF_ATTR = re.compile(r'<(?:int|long|float|boolean)\s+name="(?P<key>[^"]{1,100})"\s+value="(?P<val>[^"]{1,200})"')
_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
ALREADY_REDACTED = re.compile(r"(\[REDACTED[^\]]*\]|<redacted[^>]*>|«redacted[^»]*»|\*{3,})", re.I)
REDACTION_MARKER = "«redacted:{kind}:{digest}»"


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def classify_key(key: str) -> str:
    k = key.lower()
    if re.search(r"pass|pwd", k):
        return "password"
    if re.search(r"token|bearer|authorization|auth", k):
        return "token"
    if re.search(r"session|cookie", k):
        return "session"
    if re.search(r"api[_-]?key|apikey|access[_-]?key|secret", k):
        return "secret"
    if re.search(r"card|cvv", k):
        return "payment_card"
    if re.search(r"pin|otp", k):
        return "pin"
    if "ssn" in k:
        return "national_id"
    return "credential"


def sanitize_text(text: str) -> tuple[str, list[dict[str, str]]]:
    """Mask sensitive values in free text. Returns (sanitised_text, redactions).

    Each redaction records its kind and a short hash so identical values can be
    correlated without storing them. Values the tester already redacted are kept
    as-is and reported with ``pre_redacted``.
    """
    redactions: list[dict[str, str]] = []

    def marker(kind: str, value: str) -> str:
        digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:8]
        redactions.append({"kind": kind, "hash": digest, "length": str(len(value))})
        return REDACTION_MARKER.format(kind=kind, digest=digest)

    def kv(m: re.Match) -> str:
        raw = m.group("val")
        val = raw.strip("\"'")
        if val.startswith("«redacted") or m.string[max(0, m.start() - 10):m.start()].endswith("«redacted:"):
            return m.group(0)  # already masked by an earlier pass
        if not val or val.lower() in ("null", "none", "nil", "undefined", "empty", "false", "true", "0") :
            return m.group(0)
        if ALREADY_REDACTED.fullmatch(val):
            redactions.append({"kind": classify_key(m.group("key")), "hash": "", "length": "",
                               "pre_redacted": "true"})
            return m.group(0)
        kind = classify_key(m.group("key"))
        if kind not in ("password", "pin") and re.fullmatch(r"[A-Za-z]+", val) and looks_like_natural_language(val):
            return m.group(0)  # "auth: started", "token=refresh" - words, not values
        return f"{m.group('key')}{m.group('sep')}{marker(classify_key(m.group('key')), val)}"

    def xml_pref(m: re.Match) -> str:
        key, val = m.group("key"), m.group("val")
        if not SENSITIVE_KEY_IN_TEXT.search(key) or not val.strip() or ALREADY_REDACTED.fullmatch(val.strip()):
            if val.strip() and ALREADY_REDACTED.fullmatch(val.strip()) and SENSITIVE_KEY_IN_TEXT.search(key):
                redactions.append({"kind": classify_key(key), "hash": "", "length": "", "pre_redacted": "true"})
            return m.group(0)
        return m.group(0).replace(val, marker(classify_key(key), val), 1)

    # SharedPreferences XML: <string name="auth_token">value</string> / <x name="pin" value="1234" />
    text = _XML_PREF.sub(xml_pref, text)
    text = _XML_PREF_ATTR.sub(xml_pref, text)
    out = _KV_IN_TEXT.sub(kv, text)
    for fmt_id, _t, pat in KNOWN_FORMATS:
        out = pat.sub(lambda m, f=fmt_id: marker(f, m.group(0)) if "«redacted" not in m.group(0) else m.group(0), out)
    out = _EMAIL.sub(lambda m: marker("email", m.group(0)), out)
    out = _CARD.sub(lambda m: marker("payment_card", m.group(0)) if _luhn(re.sub(r"\D", "", m.group(0))) else m.group(0), out)
    return out, redactions
