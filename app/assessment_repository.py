"""Data access for the assessment pipeline: static evidence, dynamic evidence,
rule runs, findings (with evidence, OWASP mappings, history, re-tests) and reports.
All SQL for these tables lives here."""
from __future__ import annotations

import json
from typing import Any

from app.database import Database
from app.models import utcnow


def _rows(rows) -> list[dict[str, Any]]:
    return [dict(r) for r in rows]


def _load(raw: str | None, default: Any = None) -> Any:
    return json.loads(raw) if raw else default


class AssessmentRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    # ---- static evidence ------------------------------------------------
    def save_static_evidence(self, project_id: int, file_id: int, extractor: str, version: str, status: str,
                             sha256: str | None, data: dict | None, error: str | None) -> None:
        with self.db.connect() as conn:
            conn.execute(
                "INSERT INTO static_evidence (project_id, file_id, extractor, extractor_version, status, sha256,"
                " data_json, error, extracted_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(file_id, extractor) DO UPDATE SET extractor_version = excluded.extractor_version,"
                " status = excluded.status, sha256 = excluded.sha256, data_json = excluded.data_json,"
                " error = excluded.error, extracted_at = excluded.extracted_at",
                (project_id, file_id, extractor, version, status, sha256,
                 json.dumps(data) if data is not None else None, error, utcnow()))

    def static_evidence(self, project_id: int, with_data: bool = True) -> list[dict[str, Any]]:
        cols = "s.*" if with_data else ("s.id, s.project_id, s.file_id, s.extractor, s.extractor_version, s.status,"
                                        " s.sha256, s.error, s.extracted_at")
        with self.db.connect() as conn:
            rows = _rows(conn.execute(
                f"SELECT {cols}, f.original_name FROM static_evidence s JOIN files f ON f.id = s.file_id"
                " WHERE s.project_id = ? ORDER BY s.id", (project_id,)).fetchall())
        for r in rows:
            if with_data:
                r["data"] = _load(r.pop("data_json"))
        return rows

    # ---- dynamic evidence -----------------------------------------------
    def add_dynamic_evidence(self, project_id: int, batch: str, items: list[dict[str, Any]]) -> list[int]:
        ids = []
        ts = utcnow()
        with self.db.connect() as conn:
            for it in items:
                cur = conn.execute(
                    "INSERT INTO dynamic_evidence (project_id, finding_id, import_batch, category, source_tool,"
                    " event_type, observed_at, class_name, method_name, component, data, redactions_json,"
                    " screenshot_ref, rule_ref, imported_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (project_id, it.get("finding_id"), batch, it["category"], it["source_tool"], it["event_type"],
                     it["observed_at"], it.get("class_name"), it.get("method_name"), it.get("component"),
                     it["data"], json.dumps(it["redactions"]), it.get("screenshot_ref"), it.get("rule_ref"), ts))
                ids.append(int(cur.lastrowid))
        return ids

    def dynamic_evidence(self, project_id: int, ids: list[int] | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM dynamic_evidence WHERE project_id = ?"
        params: list[Any] = [project_id]
        if ids is not None:
            if not ids:
                return []
            sql += f" AND id IN ({','.join('?' * len(ids))})"
            params += ids
        with self.db.connect() as conn:
            rows = _rows(conn.execute(sql + " ORDER BY observed_at, id", params).fetchall())
        for r in rows:
            r["redactions"] = _load(r.pop("redactions_json"), [])
        return rows

    def link_dynamic_to_finding(self, dynamic_id: int, finding_id: int) -> None:
        with self.db.connect() as conn:
            conn.execute("UPDATE dynamic_evidence SET finding_id = ? WHERE id = ? AND finding_id IS NULL",
                         (finding_id, dynamic_id))

    # ---- rule runs ---------------------------------------------------------
    def add_rule_run(self, project_id: int, started: str, catalog_version: str, summary: dict) -> int:
        with self.db.connect() as conn:
            cur = conn.execute("INSERT INTO rule_runs (project_id, started_at, finished_at, catalog_version,"
                               " summary_json) VALUES (?, ?, ?, ?, ?)",
                               (project_id, started, utcnow(), catalog_version, json.dumps(summary)))
            return int(cur.lastrowid)

    def last_rule_run(self, project_id: int) -> dict[str, Any] | None:
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM rule_runs WHERE project_id = ? ORDER BY id DESC LIMIT 1",
                               (project_id,)).fetchone()
        if not row:
            return None
        r = dict(row)
        r["summary"] = _load(r.pop("summary_json"), {})
        return r

    # ---- findings ----------------------------------------------------------
    def finding_exists(self, project_id: int, fingerprint: str) -> int | None:
        with self.db.connect() as conn:
            row = conn.execute("SELECT id FROM findings WHERE project_id = ? AND fingerprint = ?",
                               (project_id, fingerprint)).fetchone()
        return row["id"] if row else None

    def create_finding(self, project_id: int, cf, history_note: str) -> int | None:
        """Insert a candidate finding with its evidence and mappings. Returns None if it already exists."""
        ts = utcnow()
        with self.db.connect() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO findings (project_id, file_id, rule_id, rule_version, fingerprint, title,"
                " description, impact, affected_component, severity, suggested_severity, severity_rationale,"
                " confidence, confidence_rationale, remediation, status, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate', ?, ?)",
                (project_id, cf.file_id, cf.rule_id, cf.rule_version, cf.fingerprint, cf.title, cf.description,
                 cf.impact, cf.affected_component, cf.severity, cf.severity, cf.severity_rationale, cf.confidence,
                 cf.confidence_rationale, cf.remediation, ts, ts))
            if cur.rowcount == 0:
                return None
            fid = int(cur.lastrowid)
            for ev in cf.evidence:
                conn.execute(
                    "INSERT INTO finding_evidence (finding_id, kind, source_ref, summary, data_json,"
                    " dynamic_evidence_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (fid, ev.kind, ev.source_ref, ev.summary, json.dumps(ev.data, default=str),
                     ev.dynamic_evidence_id, ts))
            for m in cf.mappings:
                conn.execute("INSERT INTO finding_mappings (finding_id, masvs_id, masvs_name, mastg_id, mastg_name)"
                             " VALUES (?, ?, ?, ?, ?)", (fid, m.masvs_id, m.masvs_name, m.mastg_id, m.mastg_name))
            conn.execute("INSERT INTO finding_history (finding_id, action, from_status, to_status, notes,"
                         " details_json, created_at) VALUES (?, 'created', NULL, 'candidate', ?, ?, ?)",
                         (fid, history_note, json.dumps({"rule_version": cf.rule_version,
                                                         "confidence": cf.confidence}), ts))
            return fid

    def list_findings(self, project_id: int, status: str | None = None) -> list[dict[str, Any]]:
        sql = ("SELECT f.*, (SELECT GROUP_CONCAT(m.masvs_id, ', ') FROM finding_mappings m"
               " WHERE m.finding_id = f.id) AS masvs_ids,"
               " (SELECT GROUP_CONCAT(m.mastg_id, ', ') FROM finding_mappings m"
               " WHERE m.finding_id = f.id AND m.mastg_id IS NOT NULL) AS mastg_ids"
               " FROM findings f WHERE f.project_id = ?")
        params: list[Any] = [project_id]
        if status:
            sql += " AND f.status = ?"
            params.append(status)
        sql += (" ORDER BY CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,"
                " CASE f.confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, f.id")
        with self.db.connect() as conn:
            return _rows(conn.execute(sql, params).fetchall())

    def get_finding(self, project_id: int, finding_id: int) -> dict[str, Any] | None:
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ? AND project_id = ?",
                               (finding_id, project_id)).fetchone()
            if row is None:
                return None
            f = dict(row)
            f["evidence"] = _rows(conn.execute("SELECT * FROM finding_evidence WHERE finding_id = ? ORDER BY id",
                                               (finding_id,)).fetchall())
            for e in f["evidence"]:
                e["data"] = _load(e.pop("data_json"), {})
            f["mappings"] = _rows(conn.execute("SELECT * FROM finding_mappings WHERE finding_id = ? ORDER BY id",
                                               (finding_id,)).fetchall())
            f["history"] = _rows(conn.execute("SELECT * FROM finding_history WHERE finding_id = ? ORDER BY id",
                                              (finding_id,)).fetchall())
            for h in f["history"]:
                h["details"] = _load(h.pop("details_json"), {})
            f["retests"] = _rows(conn.execute("SELECT * FROM retests WHERE finding_id = ? ORDER BY id",
                                              (finding_id,)).fetchall())
            for r in f["retests"]:
                r["evidence"] = _load(r.pop("evidence_json"), {})
        return f

    def finding_counts(self, project_id: int) -> dict[str, int]:
        counts = {s: 0 for s in ("candidate", "verified", "false_positive", "remediated", "retested")}
        with self.db.connect() as conn:
            for row in conn.execute("SELECT status, COUNT(*) AS n FROM findings WHERE project_id = ? GROUP BY status",
                                    (project_id,)):
                counts[row["status"]] = row["n"]
        return counts

    def update_finding(self, finding_id: int, fields: dict[str, Any], history: dict[str, Any],
                       evidence: list[dict[str, Any]] | None = None, retest: dict[str, Any] | None = None) -> None:
        """Apply field changes and append history/evidence atomically. Never deletes evidence."""
        ts = utcnow()
        with self.db.connect() as conn:
            if fields:
                sets = ", ".join(f"{k} = ?" for k in fields)
                conn.execute(f"UPDATE findings SET {sets}, updated_at = ? WHERE id = ?",
                             [*fields.values(), ts, finding_id])
            conn.execute("INSERT INTO finding_history (finding_id, action, from_status, to_status, notes,"
                         " details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                         (finding_id, history["action"], history.get("from_status"), history.get("to_status"),
                          history.get("notes", ""), json.dumps(history.get("details", {})), ts))
            for ev in evidence or []:
                conn.execute("INSERT INTO finding_evidence (finding_id, kind, source_ref, summary, data_json,"
                             " dynamic_evidence_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                             (finding_id, ev["kind"], ev["source_ref"], ev["summary"],
                              json.dumps(ev.get("data", {})), ev.get("dynamic_evidence_id"), ts))
            if retest:
                conn.execute("INSERT INTO retests (finding_id, retested_at, result, notes, evidence_json, created_at)"
                             " VALUES (?, ?, ?, ?, ?, ?)",
                             (finding_id, retest["retested_at"], retest["result"], retest["notes"],
                              json.dumps(retest["evidence"]), ts))

    # ---- workflow & reports ---------------------------------------------
    def workflow(self, project_id: int) -> dict[str, Any]:
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM project_workflow WHERE project_id = ?", (project_id,)).fetchone()
        return dict(row) if row else {"project_id": project_id, "dynamic_status": "pending",
                                      "dynamic_completed_at": None, "authorization_statement": ""}

    def set_workflow(self, project_id: int, **fields: Any) -> None:
        current = self.workflow(project_id)
        current.update(fields)
        with self.db.connect() as conn:
            conn.execute("INSERT INTO project_workflow (project_id, dynamic_status, dynamic_completed_at,"
                         " authorization_statement) VALUES (?, ?, ?, ?) ON CONFLICT(project_id) DO UPDATE SET"
                         " dynamic_status = excluded.dynamic_status, dynamic_completed_at = excluded.dynamic_completed_at,"
                         " authorization_statement = excluded.authorization_statement",
                         (project_id, current["dynamic_status"], current["dynamic_completed_at"],
                          current["authorization_statement"]))

    def add_report(self, project_id: int, filename: str, sha256: str, size: int, findings: int) -> int:
        with self.db.connect() as conn:
            cur = conn.execute("INSERT INTO reports (project_id, filename, sha256, size_bytes, findings_included,"
                               " created_at) VALUES (?, ?, ?, ?, ?, ?)",
                               (project_id, filename, sha256, size, findings, utcnow()))
            return int(cur.lastrowid)

    def list_reports(self, project_id: int) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            return _rows(conn.execute("SELECT * FROM reports WHERE project_id = ? ORDER BY id DESC",
                                      (project_id,)).fetchall())

    def get_report(self, project_id: int, report_id: int) -> dict[str, Any] | None:
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM reports WHERE id = ? AND project_id = ?",
                               (report_id, project_id)).fetchone()
        return dict(row) if row else None
