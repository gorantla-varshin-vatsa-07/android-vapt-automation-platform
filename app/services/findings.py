"""Finding lifecycle: manual verification, risk assessment, remediation and re-testing.

Statuses: candidate -> verified | false_positive; verified -> remediated;
remediated -> retested (via a re-test record); retested (not fixed) -> remediated;
false_positive -> candidate (re-open). Nothing is ever verified automatically and
no evidence or history is deleted.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.analysis.sensitive import sanitize_text
from app.assessment_repository import AssessmentRepository

STATUS_LABELS = {"candidate": "Candidate", "verified": "Verified", "false_positive": "False Positive",
                 "remediated": "Remediated", "retested": "Re-tested"}
SEVERITY_LABELS = {"high": "High", "medium": "Medium", "low": "Low"}
CONFIRMED = ("verified", "remediated", "retested")
MAX_NOTES = 10_000


class FindingError(ValueError):
    """Invalid lifecycle operation. Safe to show to users."""


class FindingService:
    def __init__(self, arepo: AssessmentRepository) -> None:
        self.arepo = arepo

    # ---- helpers ------------------------------------------------------------
    def _get(self, project_id: int, finding_id: int) -> dict[str, Any]:
        f = self.arepo.get_finding(project_id, finding_id)
        if f is None:
            raise LookupError("Finding not found.")
        return f

    @staticmethod
    def _notes(notes: str, required: bool, what: str) -> str:
        notes = (notes or "").strip()
        if required and not notes:
            raise FindingError(f"{what} notes are required.")
        if len(notes) > MAX_NOTES:
            raise FindingError(f"{what} notes must be {MAX_NOTES} characters or fewer.")
        return notes

    def _supporting(self, project_id: int, kind: str, text: str, dynamic_ids: list[int]) -> list[dict[str, Any]]:
        out = []
        text = (text or "").strip()
        if text:
            clean, redactions = sanitize_text(text[:MAX_NOTES])
            out.append({"kind": kind, "source_ref": f"{kind}:tester", "summary": "Tester-supplied evidence",
                        "data": {"text": clean, "redactions": redactions}})
        if dynamic_ids:
            found = {d["id"]: d for d in self.arepo.dynamic_evidence(project_id, dynamic_ids)}
            for did in dynamic_ids:
                d = found.get(did)
                if d is None:
                    raise FindingError(f"Dynamic evidence #{did} does not belong to this assessment.")
                out.append({"kind": "dynamic", "source_ref": f"dynamic#{did}",
                            "summary": f"{d['source_tool']} {d['event_type']} at {d['observed_at']}",
                            "data": {"data": d["data"][:500], "redactions": d["redactions"], "role": kind},
                            "dynamic_evidence_id": did})
        return out

    def _transition(self, project_id: int, finding_id: int, allowed_from: tuple[str, ...], to: str,
                    action: str, notes: str, evidence: list[dict[str, Any]], extra: dict[str, Any] | None = None,
                    retest: dict[str, Any] | None = None) -> dict[str, Any]:
        f = self._get(project_id, finding_id)
        if f["status"] not in allowed_from:
            raise FindingError(f"Cannot {action.replace('_', ' ')} a finding that is "
                               f"{STATUS_LABELS[f['status']]}.")
        fields = {"status": to, **(extra or {})}
        self.arepo.update_finding(finding_id, fields, {"action": action, "from_status": f["status"],
                                                       "to_status": to, "notes": notes,
                                                       "details": {k: v for k, v in (extra or {}).items()}},
                                  evidence=evidence, retest=retest)
        for ev in evidence:
            if ev.get("dynamic_evidence_id"):
                self.arepo.link_dynamic_to_finding(ev["dynamic_evidence_id"], finding_id)
        return self._get(project_id, finding_id)

    # ---- verification ----------------------------------------------------------
    def verify(self, project_id: int, finding_id: int, notes: str, supporting_text: str = "",
               dynamic_ids: list[int] | None = None) -> dict[str, Any]:
        notes = self._notes(notes, True, "Verification")
        ev = self._supporting(project_id, "verification", supporting_text, dynamic_ids or [])
        return self._transition(project_id, finding_id, ("candidate",), "verified", "verified", notes, ev)

    def mark_false_positive(self, project_id: int, finding_id: int, notes: str, supporting_text: str = "",
                            dynamic_ids: list[int] | None = None) -> dict[str, Any]:
        notes = self._notes(notes, True, "False-positive")
        ev = self._supporting(project_id, "verification", supporting_text, dynamic_ids or [])
        return self._transition(project_id, finding_id, ("candidate",), "false_positive", "marked_false_positive",
                                notes, ev)

    def reopen(self, project_id: int, finding_id: int, notes: str) -> dict[str, Any]:
        notes = self._notes(notes, True, "Re-open")
        return self._transition(project_id, finding_id, ("false_positive",), "candidate", "reopened", notes, [])

    def add_evidence(self, project_id: int, finding_id: int, text: str, dynamic_ids: list[int] | None = None) -> dict:
        f = self._get(project_id, finding_id)
        ev = self._supporting(project_id, "verification", text, dynamic_ids or [])
        if not ev:
            raise FindingError("Provide evidence text or select dynamic evidence.")
        self.arepo.update_finding(finding_id, {}, {"action": "evidence_added", "from_status": f["status"],
                                                   "to_status": f["status"], "notes": ""}, evidence=ev)
        for e in ev:
            if e.get("dynamic_evidence_id"):
                self.arepo.link_dynamic_to_finding(e["dynamic_evidence_id"], finding_id)
        return self._get(project_id, finding_id)

    # ---- risk assessment -------------------------------------------------------
    def assess_risk(self, project_id: int, finding_id: int, severity: str, rationale: str,
                    impact: str | None = None) -> dict[str, Any]:
        if severity not in SEVERITY_LABELS:
            raise FindingError("Severity must be High, Medium or Low.")
        rationale = self._notes(rationale, True, "Severity rationale")
        f = self._get(project_id, finding_id)
        if f["status"] in ("false_positive",):
            raise FindingError("False positives are not risk-assessed.")
        fields: dict[str, Any] = {"severity": severity, "severity_rationale": rationale, "severity_reviewed": 1}
        if impact is not None and impact.strip():
            fields["impact"] = self._notes(impact, False, "Impact")
        self.arepo.update_finding(finding_id, fields, {
            "action": "severity_assessed", "from_status": f["status"], "to_status": f["status"], "notes": rationale,
            "details": {"from_severity": f["severity"], "to_severity": severity,
                        "suggested_severity": f["suggested_severity"]}})
        return self._get(project_id, finding_id)

    # ---- remediation -------------------------------------------------------------
    def add_remediation_note(self, project_id: int, finding_id: int, notes: str) -> dict[str, Any]:
        notes = self._notes(notes, True, "Remediation")
        f = self._get(project_id, finding_id)
        if f["status"] == "false_positive":
            raise FindingError("False positives do not need remediation.")
        self.arepo.update_finding(finding_id, {}, {"action": "remediation_note", "from_status": f["status"],
                                                   "to_status": f["status"], "notes": notes})
        return self._get(project_id, finding_id)

    def mark_remediated(self, project_id: int, finding_id: int, notes: str) -> dict[str, Any]:
        notes = self._notes(notes, True, "Remediation")
        f = self._get(project_id, finding_id)
        if f["status"] == "retested" and f["retest_result"] != "not_fixed":
            raise FindingError("This finding was re-tested as fixed; it does not need further remediation.")
        return self._transition(project_id, finding_id, ("verified", "retested"), "remediated", "marked_remediated",
                                notes, [], extra={"retest_result": None} if f["status"] == "retested" else None)

    # ---- re-testing ----------------------------------------------------------------
    def add_retest(self, project_id: int, finding_id: int, result: str, notes: str, evidence_text: str = "",
                   dynamic_ids: list[int] | None = None, retested_at: str | None = None) -> dict[str, Any]:
        if result not in ("fixed", "not_fixed"):
            raise FindingError("Re-test result must be Fixed or Not Fixed.")
        notes = self._notes(notes, True, "Re-test")
        ev = self._supporting(project_id, "retest", evidence_text, dynamic_ids or [])
        when = retested_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
        retest = {"retested_at": when, "result": result, "notes": notes,
                  "evidence": [{k: v for k, v in e.items() if k != "kind"} for e in ev]}
        return self._transition(project_id, finding_id, ("remediated",), "retested", "retested", notes, ev,
                                extra={"retest_result": result}, retest=retest)
