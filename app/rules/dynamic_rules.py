"""Rules over imported, sanitised dynamic evidence (no device control)."""
from __future__ import annotations

from typing import Iterator

from app.rules.base import EvaluationContext, EvidenceItem, RuleDefinition, Suppression
from app.rules.registry import evaluator

CREDENTIAL_KINDS = {"password", "token", "session", "secret", "credential", "pin", "payment_card", "national_id",
                    "aws_access_key_id", "google_api_key", "github_token", "slack_token", "stripe_secret_key",
                    "private_key_block", "jwt", "bearer_token", "url_credentials"}
ACCOUNT_KINDS = {"email"}


def _kinds(ev: dict) -> tuple[set[str], bool]:
    kinds = {r["kind"] for r in ev.get("redactions", [])}
    pre = any(r.get("pre_redacted") for r in ev.get("redactions", []))
    return kinds, pre


def _group_key(ev: dict) -> str:
    return ev.get("component") or ev.get("class_name") or ev.get("event_type") or ev.get("category")


def _evaluate(rule: RuleDefinition, ctx: EvaluationContext, categories: set[str], where: str) -> Iterator:
    groups: dict[str, list[dict]] = {}
    for ev in ctx.dynamic:
        if ev.get("category") not in categories:
            continue
        kinds, _pre = _kinds(ev)
        if not kinds & (CREDENTIAL_KINDS | ACCOUNT_KINDS):
            yield Suppression(rule.id, f"dynamic#{ev.get('id')}", "no sensitive value present (keywords only)")
            continue
        groups.setdefault(f"{ev.get('category')}|{_group_key(ev)}", []).append(ev)
    for key, evs in groups.items():
        kinds = set().union(*(_kinds(e)[0] for e in evs))
        cred = sorted(kinds & CREDENTIAL_KINDS)
        acct = sorted(kinds & ACCOUNT_KINDS)
        category = evs[0]["category"]
        component = _group_key(evs[0])
        conf = "high" if cred else "medium"
        sev = "medium" if cred else "low"
        what = ", ".join(cred + acct)
        yield rule.candidate(
            target_key="dynamic", affected_component=component, discriminator=key,
            title=f"{rule.title}: {what}",
            mapping_key="shared_preferences" if category == "shared_preferences" else None,
            description=(f"{len(evs)} imported {category.replace('_', ' ')} observation(s) {where} contain "
                         f"{what}. Values were masked on import."),
            evidence=[EvidenceItem("dynamic", f"dynamic#{e['id']}",
                                   f"{e.get('source_tool')} {e.get('event_type')} at {e.get('observed_at')}",
                                   {"data": e.get("data", "")[:500], "class": e.get("class_name"),
                                    "method": e.get("method_name"), "redactions": e.get("redactions", [])},
                                   dynamic_evidence_id=e["id"]) for e in evs[:20]],
            confidence=conf,
            confidence_rationale=("Credential/token values were present in the observation." if cred else
                                  "Account data (e.g. e-mail) present; no credentials."),
            severity=sev, severity_rationale=f"Exposed data types: {what}.")


@evaluator("SENSITIVE_DATA_IN_LOGS")
def logs(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    yield from _evaluate(rule, ctx, {"logcat"}, "from Logcat")


@evaluator("SENSITIVE_DATA_IN_LOCAL_STORAGE")
def local_storage(rule: RuleDefinition, ctx: EvaluationContext) -> Iterator:
    yield from _evaluate(rule, ctx, {"shared_preferences", "sqlite", "file_storage"}, "of local storage")
