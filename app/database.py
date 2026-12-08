"""SQLite connection management and schema."""
from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    client TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    old_status TEXT,
    new_status TEXT NOT NULL,
    changed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    uploaded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS file_inspections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    inspector TEXT NOT NULL,        -- e.g. 'apk_metadata', 'manifest_security_evidence'
    status TEXT NOT NULL,           -- 'ok' or 'failed'
    sha256 TEXT,
    metadata_json TEXT,             -- structured JSON output of the inspector
    error TEXT,
    inspected_at TEXT NOT NULL,
    UNIQUE (file_id, inspector)
);

CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file_id INTEGER REFERENCES files(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

-- ---- assessment pipeline (static evidence, findings, verification, reporting) ----
CREATE TABLE IF NOT EXISTS static_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    extractor TEXT NOT NULL,
    extractor_version TEXT NOT NULL,
    status TEXT NOT NULL,           -- 'ok' or 'failed'
    sha256 TEXT,
    data_json TEXT,
    error TEXT,
    extracted_at TEXT NOT NULL,
    UNIQUE (file_id, extractor)
);

CREATE TABLE IF NOT EXISTS dynamic_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_id INTEGER REFERENCES findings(id) ON DELETE SET NULL,
    import_batch TEXT NOT NULL,
    category TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    event_type TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    class_name TEXT,
    method_name TEXT,
    component TEXT,
    data TEXT NOT NULL,             -- sanitised on import
    redactions_json TEXT NOT NULL,
    screenshot_ref TEXT,
    rule_ref TEXT,
    imported_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rule_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    catalog_version TEXT NOT NULL,
    summary_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file_id INTEGER REFERENCES files(id) ON DELETE SET NULL,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    impact TEXT NOT NULL,
    affected_component TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
    suggested_severity TEXT NOT NULL CHECK (suggested_severity IN ('high', 'medium', 'low')),
    severity_rationale TEXT NOT NULL,
    severity_reviewed INTEGER NOT NULL DEFAULT 0,
    confidence TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    confidence_rationale TEXT NOT NULL,
    remediation TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('candidate', 'verified', 'false_positive', 'remediated', 'retested')),
    retest_result TEXT CHECK (retest_result IN ('fixed', 'not_fixed')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (project_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS finding_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,             -- manifest | code | dynamic | verification | remediation | retest
    source_ref TEXT NOT NULL,
    summary TEXT NOT NULL,
    data_json TEXT NOT NULL,
    dynamic_evidence_id INTEGER REFERENCES dynamic_evidence(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    masvs_id TEXT NOT NULL,
    masvs_name TEXT NOT NULL,
    mastg_id TEXT,
    mastg_name TEXT
);

CREATE TABLE IF NOT EXISTS finding_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT,
    notes TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS retests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    retested_at TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('fixed', 'not_fixed')),
    notes TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project_workflow (
    project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    dynamic_status TEXT NOT NULL DEFAULT 'pending',
    dynamic_completed_at TEXT,
    authorization_statement TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    findings_included INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id, status);
CREATE INDEX IF NOT EXISTS idx_dynamic_project ON dynamic_evidence(project_id);
CREATE INDEX IF NOT EXISTS idx_finding_evidence ON finding_evidence(finding_id);
CREATE INDEX IF NOT EXISTS idx_finding_history ON finding_history(finding_id);

CREATE INDEX IF NOT EXISTS idx_files_project ON files(project_id);
CREATE INDEX IF NOT EXISTS idx_notes_project ON notes(project_id);
CREATE INDEX IF NOT EXISTS idx_results_project ON results(project_id);
CREATE INDEX IF NOT EXISTS idx_history_project ON status_history(project_id);

-- ---- schema version bookkeeping (P0 migration framework) ----
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL,
    backup_path TEXT
);
"""


class MigrationError(RuntimeError):
    """A migration was refused or could not be verified. The database is left as it was
    (or, if a check failed after migrating, a verified backup path is named in the message)."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    statements: tuple[str, ...]


# Ordered, append-only list. Never edit or remove an entry once released; add a new one.
# Every statement must be additive (see ``validate_additive``).
MIGRATIONS: tuple[Migration, ...] = (
    # Tables created by SCHEMA (CREATE TABLE IF NOT EXISTS). Recorded so a database's
    # version says which schema it has been brought up to.
    Migration(1, "baseline_schema", ()),
    # Cloud-mode ownership column (2026-10-08). Existing local projects belong to 'local'.
    Migration(2, "projects_owner_id", (
        "ALTER TABLE projects ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'local'",
        "CREATE INDEX IF NOT EXISTS idx_projects_owner ON projects(owner_id)",
    )),
)
CURRENT_SCHEMA_VERSION = MIGRATIONS[-1].version
BACKUP_DIR_NAME = "db-backups"

_ADDITIVE = re.compile(
    r"^\s*(CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+\w+"
    r"|CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+\w+\s+ON\s+\w+"
    r"|ALTER\s+TABLE\s+\w+\s+ADD\s+COLUMN\s+\w+)\b",
    re.IGNORECASE)
_ADD_COLUMN = re.compile(r"^\s*ALTER\s+TABLE\s+(\w+)\s+ADD\s+COLUMN\s+(\w+)", re.IGNORECASE)


def validate_additive(statement: str) -> None:
    """Allow only CREATE TABLE/INDEX IF NOT EXISTS and ALTER TABLE ... ADD COLUMN, one per entry."""
    body = statement.strip().rstrip(";")
    if ";" in body or not _ADDITIVE.match(body):
        raise MigrationError(f"Refusing non-additive migration statement: {statement.strip()[:80]!r}")
    m = _ADD_COLUMN.match(body)
    if m and re.search(r"\bNOT\s+NULL\b", body, re.I) and not re.search(r"\bDEFAULT\b", body, re.I):
        raise MigrationError("ADD COLUMN ... NOT NULL requires a DEFAULT so existing rows stay valid.")


def _user_tables(conn: sqlite3.Connection) -> set[str]:
    return {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")}


def _row_counts(conn: sqlite3.Connection, tables: set[str]) -> dict[str, int]:
    return {t: conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in sorted(tables)}


def _version(conn: sqlite3.Connection) -> int:
    if "schema_migrations" not in _user_tables(conn):
        return 0
    row = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
    return int(row[0] or 0)


class Database:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.last_backup: Path | None = None   # backup made by the most recent init(), if any
        self.applied: list[int] = []           # migration versions applied by the most recent init()

    @property
    def backup_dir(self) -> Path:
        return self.path.parent / BACKUP_DIR_NAME

    def init(self) -> None:
        """Create or upgrade the schema.

        For an existing database that is behind the current schema, a verified copy is
        written to ``<data dir>/db-backups/`` *before* anything is changed. Migrations are
        additive only, are recorded in ``schema_migrations``, and existing row counts are
        checked afterwards. A fresh database gets no backup (there is nothing to lose).
        """
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.last_backup, self.applied = None, []
        for m in MIGRATIONS:
            for stmt in m.statements:
                validate_additive(stmt)
        with self.connect() as conn:
            before_tables = _user_tables(conn)
            version = _version(conn)
            before_counts = _row_counts(conn, before_tables)
        pending = [m for m in MIGRATIONS if m.version > version]
        if before_tables and pending:
            self.last_backup = self.backup(f"pre-v{CURRENT_SCHEMA_VERSION}", before_counts)
        with self.connect() as conn:
            conn.executescript(SCHEMA)
            for m in pending:
                for stmt in m.statements:
                    add = _ADD_COLUMN.match(stmt)
                    if add and add.group(2) in {r["name"] for r in conn.execute(f"PRAGMA table_info({add.group(1)})")}:
                        continue  # column already present (database upgraded by an earlier version)
                    conn.execute(stmt)
                conn.execute("INSERT INTO schema_migrations (version, name, applied_at, backup_path)"
                             " VALUES (?, ?, ?, ?)",
                             (m.version, m.name, datetime.now(timezone.utc).isoformat(timespec="seconds"),
                              str(self.last_backup) if self.last_backup else None))
                self.applied.append(m.version)
            after_counts = _row_counts(conn, before_tables)
        lost = {t: (before_counts[t], after_counts.get(t, 0)) for t in before_counts
                if after_counts.get(t, 0) < before_counts[t]}
        if lost:
            raise MigrationError(f"Row counts decreased during migration {lost}; "
                                 f"restore from {self.last_backup}.")

    def schema_version(self) -> int:
        with self.connect() as conn:
            return _version(conn)

    def backup(self, label: str = "manual", expected_counts: dict[str, int] | None = None) -> Path:
        """Write a consistent copy with SQLite's online backup API and verify it.

        The copy must pass ``PRAGMA integrity_check`` and have the same row count in every
        table as the source. Backups are never deleted automatically.
        """
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = self.backup_dir / f"{self.path.stem}-{stamp}-{label}.db"
        n = 1
        while target.exists():
            n += 1
            target = self.backup_dir / f"{self.path.stem}-{stamp}-{label}-{n}.db"
        src = sqlite3.connect(self.path)
        try:
            if expected_counts is None:
                expected_counts = _row_counts(src, _user_tables(src))
            dst = sqlite3.connect(target)
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
        check = sqlite3.connect(f"file:{target}?mode=ro", uri=True)
        try:
            ok = check.execute("PRAGMA integrity_check").fetchone()[0]
            counts = _row_counts(check, _user_tables(check))
        finally:
            check.close()
        if ok != "ok" or any(counts.get(t) != c for t, c in expected_counts.items()):
            raise MigrationError(f"Backup verification failed for {target}; the database was not migrated.")
        return target

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
