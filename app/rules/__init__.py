"""Versioned, data-driven vulnerability rule engine.

Rule metadata (id, version, title, description, evidence requirements, default
severity, confidence logic, remediation and OWASP MASVS/MASTG mappings) lives in
``catalog.json``; OWASP names live in ``owasp_registry.json``. Each rule's
evaluation logic is a pure function registered with ``@evaluator(RULE_ID)``.

Rules only read structured evidence produced by the inspection services. They
never open or parse the APK and they only ever produce *candidate* findings.
"""
from app.rules.base import (  # noqa: F401
    CandidateFinding, EvaluationContext, EvidenceItem, RuleDefinition, Suppression, AnalysisTarget,
)
from app.rules.registry import RuleRegistry, default_registry  # noqa: F401
