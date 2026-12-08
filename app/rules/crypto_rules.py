"""Cryptography rules over code evidence. Algorithm names are matched as exact
tokens of API arguments, never as substrings of arbitrary text."""
from __future__ import annotations

from typing import Iterator

from app.analysis.context import is_library_class, purpose_from_context
from app.analysis.crypto import (
    BLOCK_CIPHERS_DEFAULT_ECB, is_transformation_string, parse_transformation, signature_weak_hash,
    weak_cipher, weak_hash,
)
from app.analysis.sensitive import mask
from app.rules.base import EvaluationContext, EvidenceItem, RuleDefinition, Suppression
from app.rules.registry import evaluator

ALG_APIS = {("Cipher", "getInstance"), ("KeyGenerator", "getInstance"), ("SecretKeyFactory", "getInstance")}


def _cls(call: dict) -> str:
    return (call.get("name") or "").split(".")[0]


def _m(call: dict) -> str:
    return call.get("method_name") or (call.get("name") or "").rsplit(".", 1)[-1]


def _app_calls(t):
    package = t.code.get("package_name")
    for c in t.code.get("calls", []):
        yield c, is_library_class(c.get("class_name"), package)


def _arg(call: dict, i: int) -> dict:
    args = call.get("args") or []
    return args[i] if i < len(args) else {"kind": "unknown"}


def _call_ev(call: dict, summary: str, extra: dict | None = None) -> EvidenceItem:
    args = []
    for a in call.get("args", []):
        if a.get("kind") == "bytes_literal":
            args.append({"kind": "bytes_literal", "source": a.get("source"), "length": a.get("length")})
        elif a.get("kind") == "string" and len(a.get("value", "")) > 64:
            args.append({"kind": "string", "value": a["value"][:64] + "…"})
        else:
            args.append(a)
    return EvidenceItem("code", call.get("location") or "", summary, {
        "api": call.get("api"), "class": call.get("class_name"), "method": call.get("method"),
        "args": args, "location": call.get("location"), **(extra or {})})


def _component(call: dict, t) -> str:
    return f"{call.get('class_name') or t.file_name}.{call.get('method') or '?'}"


def _algorithm_calls(t):
    """(call, algorithm string, library?) for APIs taking an algorithm/transformation."""
    for call, lib in _app_calls(t):
        cls, m = _cls(call), _m(call)
        if (cls, m) in ALG_APIS or (cls == "?" and m == "getInstance" and _arg(call, 0).get("kind") == "string"
                                    and parse_transformation(_arg(call, 0)["value"]) and "Cipher" in (call.get("api") or "?")):
            a = _arg(call, 0)
            if a.get("kind") == "string":
                yield call, a["value"], lib, cls
        elif cls == "SecretKeySpec" and m == "<init>":
            a = _arg(call, 1)
            if a.get("kind") == "string":
                yield call, a["value"], lib, cls


@evaluator("WEAK_CIPHER_ALGORITHM")
def weak_cipher_rule(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in ctx.targets:
        if not t.code:
            continue
        traced: set[str] = set()
        for call, alg, lib, cls in _algorithm_calls(t):
            parsed = parse_transformation(alg)
            if not parsed:
                continue
            name = weak_cipher(parsed[0])
            if not name:
                continue
            traced.add(alg)
            if lib:
                yield Suppression(rule.id, call.get("location", ""), f"{name} in library code")
                continue
            yield rule.candidate(
                target_key=t.sha256, affected_component=_component(call, t), file_id=t.file_id,
                discriminator=f"{call.get('location')}|{alg}",
                title=f"Broken symmetric encryption algorithm: {name}",
                evidence=[_call_ev(call, f"{cls}.{_m(call)}(\"{alg}\") requests {name}", {"algorithm": parsed[0]})],
                confidence="high", confidence_rationale="Algorithm is a resolved literal argument of a crypto API.",
                severity="medium" if name != "RC4" and name != "DES" else "high",
                severity_rationale=f"{name} is broken or deprecated; impact depends on the data it protects.")
        package = t.code.get("package_name")
        for s in t.code.get("strings", []):
            v = s["value"]
            if v in traced or not is_transformation_string(v) or is_library_class(s.get("class_name"), package):
                continue
            parsed = parse_transformation(v)
            name = weak_cipher(parsed[0])
            if not name:
                continue
            traced.add(v)
            yield rule.candidate(
                target_key=t.sha256, affected_component=s.get("class_name") or t.file_name, file_id=t.file_id,
                discriminator=f"string|{v}", title=f"Broken symmetric encryption algorithm: {name}",
                evidence=[EvidenceItem("code", s.get("location") or "", f"Transformation string \"{v}\"",
                                       {"value": v, "class": s.get("class_name"), "method": s.get("method"),
                                        "field": s.get("field"), "location": s.get("location")})],
                confidence="low",
                confidence_rationale="A full cipher transformation string is present but no call site was traced.",
                severity="medium", severity_rationale=f"{name} would be broken if this transformation is used.")


@evaluator("ECB_MODE")
def ecb_mode(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in ctx.targets:
        if not t.code:
            continue
        for call, alg, lib, cls in _algorithm_calls(t):
            if cls not in ("Cipher", "?"):
                continue
            parsed = parse_transformation(alg)
            if not parsed:
                continue
            base, mode, _pad = parsed
            if base.upper() == "RSA":
                continue  # "RSA/ECB/..." is a naming artefact, not block chaining
            explicit = mode is not None and mode.upper() == "ECB"
            implicit = mode is None and base.upper() in BLOCK_CIPHERS_DEFAULT_ECB
            if not (explicit or implicit):
                continue
            if lib:
                yield Suppression(rule.id, call.get("location", ""), "ECB in library code")
                continue
            yield rule.candidate(
                target_key=t.sha256, affected_component=_component(call, t), file_id=t.file_id,
                discriminator=f"{call.get('location')}|{alg}",
                evidence=[_call_ev(call, f"Cipher.getInstance(\"{alg}\")" +
                                   (" uses ECB explicitly" if explicit else " omits the mode (provider default ECB)"))],
                confidence="high" if explicit else "medium",
                confidence_rationale="Explicit ECB transformation." if explicit else
                "No mode given; Android providers default to ECB for this algorithm.",
                severity="medium", severity_rationale="ECB leaks plaintext structure.")


@evaluator("WEAK_HASH")
def weak_hash_rule(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in ctx.targets:
        if not t.code:
            continue
        for call, lib in _app_calls(t):
            cls, m = _cls(call), _m(call)
            a = _arg(call, 0)
            if m != "getInstance" or a.get("kind") != "string" or cls not in ("MessageDigest", "Signature"):
                continue
            alg = a["value"]
            if cls == "Signature":
                name = signature_weak_hash(alg)
                purpose = "security"
            else:
                name = weak_hash(alg)
                purpose = purpose_from_context(call.get("class_name"), call.get("method"), a.get("field"))
            if not name:
                continue
            if lib:
                yield Suppression(rule.id, call.get("location", ""), f"{name} in library code")
                continue
            if purpose == "non_security":
                yield Suppression(rule.id, call.get("location", ""), f"{name} used in a non-security context")
                continue
            conf = "high" if cls == "Signature" else ("medium" if purpose == "security" else "low")
            sev = "medium" if purpose == "security" else "low"
            yield rule.candidate(
                target_key=t.sha256, affected_component=_component(call, t), file_id=t.file_id,
                discriminator=f"{call.get('location')}|{alg}", title=f"Weak hash algorithm: {name}",
                evidence=[_call_ev(call, f"{cls}.getInstance(\"{alg}\")", {"purpose_assessment": purpose})],
                confidence=conf,
                confidence_rationale={"high": "Signature algorithms are security-sensitive by definition.",
                                      "medium": "Names around the call indicate a security purpose.",
                                      "low": "The purpose of the hash could not be determined from context "
                                             "(possibly obfuscated); verify how the digest is used."}[conf],
                severity=sev, severity_rationale=f"{name} is collision-prone; only a problem if used for security.")


@evaluator("STATIC_IV")
def static_iv(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in ctx.targets:
        if not t.code:
            continue
        for call, lib in _app_calls(t):
            cls, m = _cls(call), _m(call)
            if m != "<init>" or cls not in ("IvParameterSpec", "GCMParameterSpec"):
                continue
            idx = 1 if cls == "GCMParameterSpec" else 0
            a = _arg(call, idx)
            if a.get("kind") != "bytes_literal":
                continue
            if lib:
                yield Suppression(rule.id, call.get("location", ""), "static IV in library code")
                continue
            what = {"zero_array": "an all-zero byte array", "string": "the bytes of a string literal",
                    "array_literal": "a literal byte array", "base64_string": "a Base64 literal"}.get(a.get("source"),
                                                                                               "constant bytes")
            yield rule.candidate(
                target_key=t.sha256, affected_component=_component(call, t), file_id=t.file_id,
                discriminator=f"{call.get('location')}|{cls}",
                evidence=[_call_ev(call, f"new {cls}(...) built from {what}")],
                confidence="high" if a.get("source") in ("zero_array", "string", "array_literal", "base64_string") else "medium",
                confidence_rationale=f"The IV argument resolves to {what} at the call site.",
                severity="medium", severity_rationale="A constant IV with a fixed key allows ciphertext analysis.")


@evaluator("HARDCODED_CRYPTO_KEY")
def hardcoded_key(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in ctx.targets:
        if not t.code:
            continue
        for call, lib in _app_calls(t):
            cls, m = _cls(call), _m(call)
            a = _arg(call, 0)
            if m != "<init>":
                continue
            if cls == "SecretKeySpec" and a.get("kind") == "bytes_literal":
                what = f"constant bytes ({a.get('source')})"
            elif cls == "PBEKeySpec" and a.get("kind") == "string":
                what = "a hardcoded password string"
            else:
                continue
            if lib:
                yield Suppression(rule.id, call.get("location", ""), "hardcoded key in library code")
                continue
            extra = {"masked_value": mask(a["value"])} if a.get("kind") == "string" else {}
            yield rule.candidate(
                target_key=t.sha256, affected_component=_component(call, t), file_id=t.file_id,
                discriminator=f"{call.get('location')}|{cls}",
                evidence=[_call_ev(call, f"new {cls}(...) from {what}", extra)],
                confidence="high", confidence_rationale=f"The key material resolves to {what} at the call site.",
                severity="high", severity_rationale="The key can be extracted from the APK by anyone.")


@evaluator("INSECURE_CRYPTO_CONFIG")
def insecure_config(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in ctx.targets:
        if not t.code:
            continue
        for call, lib in _app_calls(t):
            cls, m = _cls(call), _m(call)
            issue = key = None
            a0, a1 = _arg(call, 0), _arg(call, 1)
            if cls == "SecureRandom" and m == "setSeed" and a0.get("kind") in ("int", "bytes_literal"):
                issue, key = "SecureRandom seeded with a constant value", "fixed_seed"
            elif cls == "SecureRandom" and m == "<init>" and a0.get("kind") == "bytes_literal":
                issue, key = "SecureRandom constructed with a constant seed", "fixed_seed"
            elif cls in ("Cipher", "?") and m == "getInstance" and a0.get("kind") == "string":
                p = parse_transformation(a0["value"])
                if p and p[0].upper() == "RSA" and p[2] and p[2].upper() == "NOPADDING":
                    issue, key = f"RSA without padding (\"{a0['value']}\")", "rsa_no_padding"
            elif cls == "KeyGenerator" and m == "init" and a0.get("kind") == "int" and 0 < a0["value"] < 128:
                issue, key = f"Symmetric key size of {a0['value']} bits", "key_size"
            elif cls == "KeyPairGenerator" and m == "initialize" and a0.get("kind") == "int" and 0 < a0["value"] < 2048:
                issue, key = f"Asymmetric key size of {a0['value']} bits", "key_size"
            elif cls == "PBEKeySpec" and m == "<init>":
                it = _arg(call, 2)
                if it.get("kind") == "int" and 0 < it["value"] < 10000:
                    issue, key = f"PBKDF iteration count of {it['value']}", "pbe_iterations"
            if not issue:
                continue
            if lib:
                yield Suppression(rule.id, call.get("location", ""), f"{issue} in library code")
                continue
            yield rule.candidate(
                target_key=t.sha256, affected_component=_component(call, t), file_id=t.file_id,
                discriminator=f"{call.get('location')}|{key}", title=f"Insecure cryptographic configuration: {issue}",
                evidence=[_call_ev(call, issue)], mapping_key=key if key in ("key_size", "rsa_no_padding") else None,
                confidence="high", confidence_rationale="The insecure parameter is a literal at the call site.",
                severity="medium", severity_rationale=issue + " weakens the primitive.")
