"""Core rule types. No I/O, no web framework, no database."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

SEVERITIES = ("high", "medium", "low")
CONFIDENCES = ("high", "medium", "low")


@dataclass
class EvidenceItem:
    """One piece of evidence supporting a finding. ``data`` must already be sanitised."""
    kind: str                       # manifest | code | resource | dynamic
    source_ref: str                 # evidence_id, code location or dynamic evidence reference
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    dynamic_evidence_id: int | None = None


@dataclass
class OwaspMapping:
    masvs_id: str
    masvs_name: str
    mastg_id: str | None
    mastg_name: str | None


@dataclass
class RuleDefinition:
    id: str
    version: str
    title: str
    description: str
    impact: str
    category: str
    evidence_requirements: list[str]
    default_severity: str
    confidence_logic: str
    remediation: str
    owasp: dict[str, list[OwaspMapping]]
    evaluate: Callable[["RuleDefinition", "EvaluationContext"], Iterable[Any]] | None = None

    def mappings(self, key: str | None = None) -> list[OwaspMapping]:
        return self.owasp.get(key or "default") or self.owasp.get("default", [])

    def candidate(self, *, target_key: str, affected_component: str, discriminator: str,
                  evidence: list[EvidenceItem], confidence: str, confidence_rationale: str,
                  severity: str | None = None, severity_rationale: str = "", title: str | None = None,
                  description: str | None = None, impact: str | None = None, mapping_key: str | None = None,
                  file_id: int | None = None) -> "CandidateFinding":
        sev = severity or self.default_severity
        if sev not in SEVERITIES or confidence not in CONFIDENCES:
            raise ValueError(f"{self.id}: invalid severity/confidence {sev}/{confidence}")
        return CandidateFinding(
            rule_id=self.id, rule_version=self.version, title=title or self.title,
            description=description or self.description, impact=impact or self.impact,
            affected_component=affected_component, severity=sev,
            severity_rationale=severity_rationale or f"Rule default severity for {self.id}.",
            confidence=confidence, confidence_rationale=confidence_rationale,
            remediation=self.remediation, evidence=evidence, mapping_key=mapping_key,
            target_key=target_key, discriminator=discriminator, file_id=file_id,
            mappings=self.mappings(mapping_key))


@dataclass
class CandidateFinding:
    rule_id: str
    rule_version: str
    title: str
    description: str
    impact: str
    affected_component: str
    severity: str
    severity_rationale: str
    confidence: str
    confidence_rationale: str
    remediation: str
    evidence: list[EvidenceItem]
    mapping_key: str | None
    target_key: str          # e.g. APK sha256, or "dynamic"
    discriminator: str
    file_id: int | None
    mappings: list[OwaspMapping]
    status: str = "candidate"   # rules can only ever produce candidates

    @property
    def fingerprint(self) -> str:
        """Stable identity used for de-duplication (independent of rule version)."""
        raw = "|".join((self.rule_id, self.target_key, self.affected_component, self.discriminator))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class Suppression:
    """A signal the rule looked at and deliberately did not report (for transparency)."""
    rule_id: str
    subject: str
    reason: str


@dataclass
class AnalysisTarget:
    file_id: int | None
    file_name: str
    sha256: str
    apk_metadata: dict[str, Any] | None = None
    manifest: dict[str, Any] | None = None
    code: dict[str, Any] | None = None


@dataclass
class EvaluationContext:
    project_id: int | None
    targets: list[AnalysisTarget] = field(default_factory=list)
    dynamic: list[dict[str, Any]] = field(default_factory=list)

    def available(self) -> set[str]:
        out: set[str] = set()
        for t in self.targets:
            if t.apk_metadata:
                out.add("apk_metadata")
            if t.manifest:
                out.add("manifest_security_evidence")
            if t.code:
                out.add("code_evidence")
        for d in self.dynamic:
            out.add(f"dynamic:{d.get('category')}")
        return out

    def satisfies(self, requirements: list[str]) -> tuple[bool, str | None]:
        have = self.available()
        for req in requirements:
            if req.startswith("dynamic:"):
                options = {f"dynamic:{c}" for c in req.split(":", 1)[1].split("|")}
                if not options & have:
                    return False, f"no imported dynamic evidence of type {req.split(':', 1)[1]}"
            elif req not in have:
                return False, f"missing evidence: {req}"
        return True, None
