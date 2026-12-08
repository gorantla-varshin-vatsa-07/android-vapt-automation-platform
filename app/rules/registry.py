"""Loads the rule catalog and OWASP registry and binds evaluator functions."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Callable

from app.rules.base import SEVERITIES, OwaspMapping, RuleDefinition

RULES_DIR = Path(__file__).resolve().parent
_EVALUATORS: dict[str, Callable] = {}
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")


class RuleRegistryError(ValueError):
    pass


def evaluator(rule_id: str):
    """Register the evaluation function for a rule id."""
    def wrap(fn):
        _EVALUATORS[rule_id] = fn
        return fn
    return wrap


def load_owasp_registry(path: Path | None = None) -> dict:
    return json.loads((path or RULES_DIR / "owasp_registry.json").read_text())


class RuleRegistry:
    def __init__(self, rules: list[RuleDefinition], catalog_version: str, owasp_source: dict) -> None:
        self.rules = {r.id: r for r in rules}
        self.catalog_version = catalog_version
        self.owasp_source = owasp_source

    def get(self, rule_id: str) -> RuleDefinition | None:
        return self.rules.get(rule_id)

    def all(self) -> list[RuleDefinition]:
        return list(self.rules.values())

    @classmethod
    def from_files(cls, catalog_path: Path | None = None, owasp_path: Path | None = None,
                   evaluators: dict[str, Callable] | None = None) -> "RuleRegistry":
        _load_builtin_evaluators()
        evaluators = evaluators if evaluators is not None else _EVALUATORS
        catalog = json.loads((catalog_path or RULES_DIR / "catalog.json").read_text())
        owasp = load_owasp_registry(owasp_path)
        rules: list[RuleDefinition] = []
        seen: set[str] = set()
        for raw in catalog["rules"]:
            rid = raw["id"]
            if rid in seen:
                raise RuleRegistryError(f"Duplicate rule id {rid}.")
            seen.add(rid)
            if not _VERSION.match(raw["version"]):
                raise RuleRegistryError(f"{rid}: version must be MAJOR.MINOR.PATCH.")
            if raw["default_severity"] not in SEVERITIES:
                raise RuleRegistryError(f"{rid}: default severity must be one of {SEVERITIES}.")
            for key in ("title", "description", "impact", "remediation", "confidence_logic"):
                if not raw.get(key):
                    raise RuleRegistryError(f"{rid}: '{key}' is required.")
            if not raw.get("evidence_requirements"):
                raise RuleRegistryError(f"{rid}: evidence requirements are required.")
            mappings: dict[str, list[OwaspMapping]] = {}
            for key, entries in raw.get("owasp", {}).items():
                mappings[key] = []
                for e in entries:
                    masvs = e["masvs"]
                    if masvs not in owasp["masvs"]:
                        raise RuleRegistryError(f"{rid}: unknown MASVS control {masvs}.")
                    mastg = e.get("mastg")
                    if mastg is not None:
                        test = owasp["mastg"].get(mastg)
                        if test is None:
                            raise RuleRegistryError(f"{rid}: unknown MASTG test {mastg}.")
                        if test["masvs"] != masvs:
                            raise RuleRegistryError(f"{rid}: {mastg} belongs to {test['masvs']}, not {masvs}.")
                    mappings[key].append(OwaspMapping(masvs, owasp["masvs"][masvs], mastg,
                                                      owasp["mastg"][mastg]["name"] if mastg else None))
            fn = evaluators.get(rid)
            if fn is None:
                raise RuleRegistryError(f"{rid}: no evaluator registered.")
            rules.append(RuleDefinition(
                id=rid, version=raw["version"], title=raw["title"], description=raw["description"],
                impact=raw["impact"], category=raw["category"],
                evidence_requirements=list(raw["evidence_requirements"]),
                default_severity=raw["default_severity"], confidence_logic=raw["confidence_logic"],
                remediation=raw["remediation"], owasp=mappings, evaluate=fn))
        return cls(rules, catalog["catalog_version"], {"source": owasp["source"], "retrieved": owasp["retrieved"]})


def _load_builtin_evaluators() -> None:
    # Importing registers the @evaluator functions.
    from app.rules import crypto_rules, dynamic_rules, manifest_rules, secrets_rules, webview_rules  # noqa: F401


@lru_cache(maxsize=1)
def default_registry() -> RuleRegistry:
    return RuleRegistry.from_files()
