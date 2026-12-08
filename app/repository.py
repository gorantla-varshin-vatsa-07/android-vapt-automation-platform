"""Data access layer. All SQL lives here."""
from __future__ import annotations

import json
from typing import Any

from app.database import Database
from app.models import DEFAULT_STATUS, STATUSES, utcnow
from app.principal import LOCAL_OWNER


def _rows(rows) -> list[dict[str, Any]]:
    return [dict(r) for r in rows]


class Repository:
    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _touch(conn, project_id: int) -> None:
        conn.execute("UPDATE projects SET updated_at = ? WHERE id = ?", (utcnow(), project_id))

    # ---- projects -------------------------------------------------------
    def create_project(self, name: str, client: str = "", description: str = "",
                       owner_id: str = LOCAL_OWNER) -> int:
        ts = utcnow()
        with self.db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO projects (name, client, description, status, created_at, updated_at, owner_id)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (name, client, description, DEFAULT_STATUS, ts, ts, owner_id),
            )
            project_id = int(cur.lastrowid)
            conn.execute(
                "INSERT INTO status_history (project_id, old_status, new_status, changed_at)"
                " VALUES (?, NULL, ?, ?)",
                (project_id, DEFAULT_STATUS, ts),
            )
        return project_id

    def get_project(self, project_id: int) -> dict[str, Any] | None:
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return dict(row) if row else None

    def list_projects(self, status: str | None = None, owner_id: str | None = None) -> list[dict[str, Any]]:
        sql = (
            "SELECT p.*,"
            " (SELECT COUNT(*) FROM files f WHERE f.project_id = p.id) AS file_count,"
            " (SELECT COUNT(*) FROM notes n WHERE n.project_id = p.id) AS note_count,"
            " (SELECT COUNT(*) FROM results r WHERE r.project_id = p.id) AS result_count,"
            " (SELECT COUNT(*) FROM findings x WHERE x.project_id = p.id AND x.status = 'candidate') AS candidate_count,"
            " (SELECT COUNT(*) FROM findings x WHERE x.project_id = p.id"
            "   AND x.status IN ('verified', 'remediated', 'retested')) AS confirmed_count"
            " FROM projects p"
        )
        where, params = [], []
        if status:
            where.append("p.status = ?")
            params.append(status)
        if owner_id is not None:
            where.append("p.owner_id = ?")
            params.append(owner_id)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY p.updated_at DESC, p.id DESC"
        with self.db.connect() as conn:
            return _rows(conn.execute(sql, params).fetchall())

    def status_counts(self, owner_id: str | None = None) -> dict[str, int]:
        counts = {key: 0 for key in STATUSES}
        sql, params = "SELECT status, COUNT(*) AS n FROM projects", []
        if owner_id is not None:
            sql, params = sql + " WHERE owner_id = ?", [owner_id]
        with self.db.connect() as conn:
            for row in conn.execute(sql + " GROUP BY status", params):
                counts[row["status"]] = row["n"]
        return counts

    def update_status(self, project_id: int, new_status: str) -> bool:
        with self.db.connect() as conn:
            row = conn.execute("SELECT status FROM projects WHERE id = ?", (project_id,)).fetchone()
            if row is None or row["status"] == new_status:
                return False
            ts = utcnow()
            conn.execute(
                "UPDATE projects SET status = ?, updated_at = ? WHERE id = ?",
                (new_status, ts, project_id),
            )
            conn.execute(
                "INSERT INTO status_history (project_id, old_status, new_status, changed_at)"
                " VALUES (?, ?, ?, ?)",
                (project_id, row["status"], new_status, ts),
            )
        return True

    def status_history(self, project_id: int) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            return _rows(conn.execute(
                "SELECT * FROM status_history WHERE project_id = ? ORDER BY id DESC", (project_id,)
            ).fetchall())

    def delete_project(self, project_id: int) -> None:
        with self.db.connect() as conn:
            conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))

    # ---- files ----------------------------------------------------------
    def add_file(self, project_id: int, meta: dict[str, Any]) -> int:
        with self.db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO files (project_id, original_name, stored_name, content_type,"
                " size_bytes, sha256, uploaded_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (project_id, meta["original_name"], meta["stored_name"], meta["content_type"],
                 meta["size_bytes"], meta["sha256"], utcnow()),
            )
            self._touch(conn, project_id)
            return int(cur.lastrowid)

    def list_files(self, project_id: int) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            return _rows(conn.execute(
                "SELECT f.*, (SELECT CASE WHEN COUNT(*) = 0 THEN NULL"
                "   WHEN SUM(i.status != 'ok') > 0 THEN 'failed' ELSE 'ok' END"
                "   FROM file_inspections i WHERE i.file_id = f.id) AS inspection_status"
                " FROM files f WHERE f.project_id = ? ORDER BY f.id DESC", (project_id,)
            ).fetchall())

    def get_file(self, project_id: int, file_id: int) -> dict[str, Any] | None:
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM files WHERE id = ? AND project_id = ?", (file_id, project_id)
            ).fetchone()
        return dict(row) if row else None

    def delete_file(self, project_id: int, file_id: int) -> None:
        with self.db.connect() as conn:
            conn.execute("DELETE FROM files WHERE id = ? AND project_id = ?", (file_id, project_id))
            self._touch(conn, project_id)

    # ---- file inspections -----------------------------------------------
    def save_inspection(self, project_id: int, file_id: int, inspector: str, status: str,
                        sha256: str | None, metadata: dict[str, Any] | None,
                        error: str | None) -> None:
        payload = json.dumps(metadata, sort_keys=True) if metadata is not None else None
        with self.db.connect() as conn:
            conn.execute(
                "INSERT INTO file_inspections (file_id, project_id, inspector, status, sha256,"
                " metadata_json, error, inspected_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(file_id, inspector) DO UPDATE SET inspector = excluded.inspector,"
                " status = excluded.status, sha256 = excluded.sha256,"
                " metadata_json = excluded.metadata_json, error = excluded.error,"
                " inspected_at = excluded.inspected_at",
                (file_id, project_id, inspector, status, sha256, payload, error, utcnow()),
            )

    def get_inspections(self, project_id: int, file_id: int) -> dict[str, dict[str, Any]]:
        """All inspection records for a file, keyed by inspector name."""
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM file_inspections WHERE file_id = ? AND project_id = ?"
                " ORDER BY inspector", (file_id, project_id),
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            data = dict(row)
            raw = data.pop("metadata_json")
            data["metadata"] = json.loads(raw) if raw else None
            out[data["inspector"]] = data
        return out

    def get_inspection(self, project_id: int, file_id: int, inspector: str) -> dict[str, Any] | None:
        return self.get_inspections(project_id, file_id).get(inspector)

    # ---- notes ----------------------------------------------------------
    def add_note(self, project_id: int, body: str) -> int:
        with self.db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO notes (project_id, body, created_at) VALUES (?, ?, ?)",
                (project_id, body, utcnow()),
            )
            self._touch(conn, project_id)
            return int(cur.lastrowid)

    def list_notes(self, project_id: int) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            return _rows(conn.execute(
                "SELECT * FROM notes WHERE project_id = ? ORDER BY id DESC", (project_id,)
            ).fetchall())

    def delete_note(self, project_id: int, note_id: int) -> None:
        with self.db.connect() as conn:
            conn.execute("DELETE FROM notes WHERE id = ? AND project_id = ?", (note_id, project_id))

    # ---- results --------------------------------------------------------
    def add_result(self, project_id: int, title: str, category: str, severity: str,
                   detail: str, file_id: int | None) -> int:
        with self.db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO results (project_id, file_id, title, category, severity, detail,"
                " created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (project_id, file_id, title, category, severity, detail, utcnow()),
            )
            self._touch(conn, project_id)
            return int(cur.lastrowid)

    def list_results(self, project_id: int | None = None, owner_id: str | None = None) -> list[dict[str, Any]]:
        sql = (
            "SELECT r.*, p.name AS project_name, f.original_name AS file_name"
            " FROM results r JOIN projects p ON p.id = r.project_id"
            " LEFT JOIN files f ON f.id = r.file_id"
        )
        where, params = [], []
        if project_id is not None:
            where.append("r.project_id = ?")
            params.append(project_id)
        if owner_id is not None:
            where.append("p.owner_id = ?")
            params.append(owner_id)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY r.project_id, r.id"
        with self.db.connect() as conn:
            return _rows(conn.execute(sql, params).fetchall())

    def delete_result(self, project_id: int, result_id: int) -> None:
        with self.db.connect() as conn:
            conn.execute("DELETE FROM results WHERE id = ? AND project_id = ?", (result_id, project_id))
