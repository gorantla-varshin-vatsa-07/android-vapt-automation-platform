"""HARDCODED_SECRET: multi-signal detection of embedded secrets in code evidence."""
from __future__ import annotations

import hashlib
from typing import Iterator

from app.analysis.context import is_library_class
from app.analysis.sensitive import assess_secret, mask
from app.rules.base import EvaluationContext, EvidenceItem, RuleDefinition, Suppression
from app.rules.registry import evaluator

TYPE_SEVERITY = {"Private key": "high", "API key": "medium", "Access token": "medium",
                 "Hardcoded password": "medium", "Credential": "medium", "Embedded secret": "low"}


def _candidates(code: dict):
    for s in code.get("strings", []):
        yield s["value"], s.get("field"), s.get("next_call"), s.get("previous_string"), s.get("class_name"), \
            s.get("method"), s.get("location"), s.get("origin")
    for kv in code.get("key_values", []):
        yield kv["value"], kv["key"], None, None, None, None, kv.get("location"), kv.get("origin")


@evaluator("HARDCODED_SECRET")
def hardcoded_secret(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    for t in ctx.targets:
        if not t.code:
            continue
        package = t.code.get("package_name")
        seen: set[str] = set()
        for value, name, call, prev, cls, method, location, origin in _candidates(t.code):
            result = assess_secret(value, name, call, prev)
            if result is None:
                continue
            digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            library = is_library_class(cls, package)
            known = any(s.startswith("known_format") for s in result.signals)
            if library and not known:
                yield Suppression(rule.id, location or "", "signal inside third-party library code")
                continue
            confidence = result.confidence
            if library and confidence == "high":
                confidence = "medium"
            sev = TYPE_SEVERITY.get(result.secret_type, "medium")
            if confidence == "low" and sev == "medium":
                sev = "low"
            component = cls or (location.split(":")[0] if location else t.file_name)
            yield rule.candidate(
                target_key=t.sha256, affected_component=component, discriminator=digest, file_id=t.file_id,
                title=f"Potential hardcoded secret: {result.secret_type}",
                description=(f"A value that looks like a {result.secret_type.lower()} is embedded in the app "
                             f"({origin or 'code'}). Signals: {', '.join(result.signals)}. The value is masked; "
                             "verify whether it is a real, active secret."),
                evidence=[EvidenceItem("code", location or "", f"{result.secret_type} candidate "
                                       f"{'in ' + name if name else ''} at {location}".strip(), {
                    "masked_value": mask(value), "name": name, "call_context": call, "class": cls,
                    "method": method, "location": location, "signals": result.signals, "score": result.score,
                    "origin": origin, "in_library_code": library})],
                confidence=confidence,
                confidence_rationale=f"Signal score {result.score} from {', '.join(result.signals)}.",
                severity=sev,
                severity_rationale=f"{result.secret_type} embedded in the package; impact depends on what the "
                                   "secret grants access to and whether it is still valid.")
