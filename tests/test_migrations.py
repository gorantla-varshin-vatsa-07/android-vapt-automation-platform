"""P0: additive migration framework and old-database compatibility.

Old databases are built with the schemas earlier versions created, filled with records in
every lifecycle state (including legacy Info/Critical manual results), then upgraded by the
current code. Every pre-existing row must survive unchanged, a verified backup must exist
before anything changed, and the migrated assessment must still open and produce a report.
"""
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database as dbmod
from app.config import Settings
from app.database import (
    CURRENT_SCHEMA_VERSION, MIGRATIONS, SCHEMA, Database, MigrationError, validate_additive,
)
from app.main import create_app

ROOT = Path(__file__).resolve().parents[1]
T = "2026-10-08T10:00:00+00:00"

# The schema the earliest version created (projects, files, notes, manual results only).
EARLY_SCHEMA = """
CREATE TABLE projects (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
    client TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE status_history (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL
    REFERENCES projects(id) ON DELETE CASCADE, old_status TEXT, new_status TEXT NOT NULL, changed_at TEXT NOT NULL);
CREATE TABLE files (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL REFERENCES projects(id)
    ON DELETE CASCADE, original_name TEXT NOT NULL, stored_name TEXT NOT NULL, content_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL, sha256 TEXT NOT NULL, uploaded_at TEXT NOT NULL);
CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL REFERENCES projects(id)
    ON DELETE CASCADE, body TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE results (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL REFERENCES projects(id)
    ON DELETE CASCADE, file_id INTEGER REFERENCES files(id) ON DELETE SET NULL, title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
"""


def _schema_without_bookkeeping() -> str:
    return SCHEMA.split("-- ---- schema version bookkeeping")[0]


def _seed_early(conn):
    conn.execute("INSERT INTO projects (name, client, description, status, created_at, updated_at)"
                 " VALUES ('MovieBlast', 'Lab', 'Legacy assessment', 'in_progress', ?, ?)", (T, T))
    conn.execute("INSERT INTO status_history (project_id, old_status, new_status, changed_at)"
                 " VALUES (1, 'new', 'in_progress', ?)", (T,))
    conn.execute("INSERT INTO files (project_id, original_name, stored_name, content_type, size_bytes, sha256,"
                 " uploaded_at) VALUES (1, 'movieblast.apk', 'abc.apk', 'application/octet-stream', 10, ?, ?)",
                 ("a" * 64, T))
    conn.execute("INSERT INTO notes (project_id, body, created_at) VALUES (1, 'Kick-off note', ?)", (T,))
    for sev, title in (("info", "Legacy info result"), ("critical", "Legacy critical result"),
                       ("high", "Legacy high result")):
        conn.execute("INSERT INTO results (project_id, file_id, title, category, severity, detail, created_at)"
                     " VALUES (1, 1, ?, 'manual', ?, 'kept', ?)", (title, sev, T))


def _seed_assessment(conn):
    _seed_early(conn)
    conn.execute("INSERT INTO file_inspections (file_id, project_id, inspector, status, sha256, metadata_json,"
                 " inspected_at) VALUES (1, 1, 'apk_metadata', 'failed', ?, NULL, ?)", ("a" * 64, T))
    conn.execute("INSERT INTO static_evidence (project_id, file_id, extractor, extractor_version, status, sha256,"
                 " data_json, error, extracted_at) VALUES (1, 1, 'code_evidence', '1', 'failed', NULL, NULL,"
                 " 'legacy', ?)", (T,))
    conn.execute("INSERT INTO rule_runs (project_id, started_at, finished_at, catalog_version, summary_json)"
                 " VALUES (1, ?, ?, '1.0.0', '{}')", (T, T))
    statuses = [("candidate", None), ("verified", None), ("false_positive", None), ("remediated", None),
                ("retested", "fixed"), ("retested", "not_fixed")]
    for i, (st, rr) in enumerate(statuses, 1):
        conn.execute(
            "INSERT INTO findings (project_id, file_id, rule_id, rule_version, fingerprint, title, description,"
            " impact, affected_component, severity, suggested_severity, severity_rationale, severity_reviewed,"
            " confidence, confidence_rationale, remediation, status, retest_result, created_at, updated_at)"
            " VALUES (1, 1, 'DEBUGGABLE', '1.0.0', ?, ?, 'd', 'i', 'com.movieblast/.Main', 'high', 'high', 'r', ?,"
            " 'high', 'c', 'fix it', ?, ?, ?, ?)",
            (f"fp{i}", f"Finding {i} {st}", 1 if st != "candidate" else 0, st, rr, T, T))
        conn.execute("INSERT INTO finding_evidence (finding_id, kind, source_ref, summary, data_json, created_at)"
                     " VALUES (?, 'manifest', 'manifest:application', 'debuggable=true', '{}', ?)", (i, T))
        conn.execute("INSERT INTO finding_mappings (finding_id, masvs_id, masvs_name, mastg_id, mastg_name)"
                     " VALUES (?, 'MASVS-RESILIENCE-4', 'Debugging', NULL, NULL)", (i,))
        conn.execute("INSERT INTO finding_history (finding_id, action, from_status, to_status, notes, details_json,"
                     " created_at) VALUES (?, 'created', NULL, 'candidate', 'seed', '{}', ?)", (i, T))
        if st == "retested":
            conn.execute("INSERT INTO retests (finding_id, retested_at, result, notes, evidence_json, created_at)"
                         " VALUES (?, ?, ?, 'retest notes', '[]', ?)", (i, T, rr, T))
    conn.execute("INSERT INTO dynamic_evidence (project_id, finding_id, import_batch, category, source_tool,"
                 " event_type, observed_at, data, redactions_json, imported_at) VALUES (1, 2, 'b1', 'logcat',"
                 " 'logcat', 'log_line', ?, 'D/Login: password=[REDACTED]', '[]', ?)", (T, T))
    conn.execute("INSERT INTO project_workflow (project_id, dynamic_status, authorization_statement)"
                 " VALUES (1, 'pending', 'Authorised lab test')")
    conn.execute("INSERT INTO reports (project_id, filename, sha256, size_bytes, findings_included, created_at)"
                 " VALUES (1, 'old-report.pdf', ?, 100, 3, ?)", ("b" * 64, T))


def build_old_db(path: Path, variant: str) -> None:
    """variant: 'early' | 'pre_cloud' (assessment tables, no owner_id) | 'cloud_era' (owner_id, no versioning)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    if variant == "early":
        conn.executescript(EARLY_SCHEMA)
        _seed_early(conn)
    else:
        conn.executescript(_schema_without_bookkeeping())
        if variant == "cloud_era":
            conn.execute("ALTER TABLE projects ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'local'")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_projects_owner ON projects(owner_id)")
        _seed_assessment(conn)
    conn.commit()
    conn.close()


def dump(path: Path) -> dict[str, list[tuple]]:
    """Every row of every table, restricted to the columns the table had originally."""
    conn = sqlite3.connect(path)
    out = {}
    for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info({t})")]
        out[t] = (cols, conn.execute(f"SELECT * FROM {t} ORDER BY rowid").fetchall())
    conn.close()
    return out


def assert_rows_preserved(before, after):
    for table, (cols, rows) in before.items():
        a_cols, a_rows = after[table]
        idx = [a_cols.index(c) for c in cols]
        assert [tuple(r[i] for i in idx) for r in a_rows] == rows, table


VARIANTS = ["early", "pre_cloud", "cloud_era"]


@pytest.mark.parametrize("variant", VARIANTS)
def test_old_database_is_backed_up_then_migrated_without_data_loss(tmp_path, variant):
    path = tmp_path / "data" / "assessments.db"
    build_old_db(path, variant)
    before = dump(path)
    db = Database(path)
    db.init()

    # verified backup exists and is identical to the pre-migration database
    assert db.last_backup is not None and db.last_backup.parent == path.parent / "db-backups"
    assert dump(db.last_backup) == before
    assert sqlite3.connect(db.last_backup).execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    after = dump(path)
    assert_rows_preserved(before, after)
    assert db.schema_version() == CURRENT_SCHEMA_VERSION
    assert db.applied == [m.version for m in MIGRATIONS]
    projects_cols, project_rows = after["projects"]
    assert project_rows[0][projects_cols.index("owner_id")] == "local"
    # legacy Info/Critical manual results remain readable
    rcols, rrows = after["results"]
    assert sorted(r[rcols.index("severity")] for r in rrows) == ["critical", "high", "info"]
    # every table of the current schema now exists
    assert set(dump(path)) >= {"findings", "dynamic_evidence", "retests", "reports", "schema_migrations"}
    # the migration log records the backup it relied on
    logged = sqlite3.connect(path).execute("SELECT backup_path FROM schema_migrations").fetchall()
    assert {r[0] for r in logged} == {str(db.last_backup)}


@pytest.mark.parametrize("variant", VARIANTS)
def test_migration_is_idempotent_and_makes_no_second_backup(tmp_path, variant):
    path = tmp_path / "assessments.db"
    build_old_db(path, variant)
    Database(path).init()
    snapshot = dump(path)
    again = Database(path)
    again.init()
    assert again.last_backup is None and again.applied == []
    assert dump(path) == snapshot
    assert len(list((tmp_path / "db-backups").iterdir())) == 1


def test_fresh_database_gets_current_version_and_no_backup(tmp_path):
    db = Database(tmp_path / "assessments.db")
    db.init()
    assert db.last_backup is None
    assert not (tmp_path / "db-backups").exists()
    assert db.schema_version() == CURRENT_SCHEMA_VERSION


@pytest.mark.parametrize("variant", ["pre_cloud", "cloud_era"])
def test_migrated_assessment_still_opens_and_reports(tmp_path, variant):
    data = tmp_path / "data"
    build_old_db(data / "assessments.db", variant)
    settings = Settings(data_dir=data, max_upload_bytes=1024 * 1024)
    with TestClient(create_app(settings)) as c:
        assert "MovieBlast" in c.get("/").text
        detail = c.get("/projects/1")
        assert detail.status_code == 200
        assert "Legacy critical result" in detail.text and "Legacy info result" in detail.text
        for url in ("/projects/1/assessment", "/projects/1/findings", "/projects/1/findings/5",
                    "/projects/1/evidence", "/projects/1/evidence?view=dynamic", "/projects/1/reports",
                    "/findings", "/reports", "/rules"):
            assert c.get(url).status_code == 200, url
        assert "Finding 6 retested" in c.get("/projects/1/findings").text
        r = c.post("/projects/1/reports", follow_redirects=False)
        assert r.status_code == 303
        assert len(c.get("/projects/1/reports").text.split("/projects/1/reports/")) > 2


def test_early_database_project_still_opens(tmp_path):
    data = tmp_path / "data"
    build_old_db(data / "assessments.db", "early")
    with TestClient(create_app(Settings(data_dir=data))) as c:
        assert c.get("/projects/1").status_code == 200
        assert c.get("/projects/1/assessment").status_code == 200


@pytest.mark.parametrize("stmt", [
    "DROP TABLE findings",
    "ALTER TABLE findings RENAME TO old_findings",
    "ALTER TABLE findings DROP COLUMN impact",
    "DELETE FROM results",
    "UPDATE results SET severity = 'high'",
    "CREATE TABLE IF NOT EXISTS x (a INT); DROP TABLE findings",
    "ALTER TABLE findings ADD COLUMN extra TEXT NOT NULL",
    "CREATE TABLE findings (id INT)",
])
def test_non_additive_statements_are_refused(stmt):
    with pytest.raises(MigrationError):
        validate_additive(stmt)


@pytest.mark.parametrize("stmt", [
    "CREATE TABLE IF NOT EXISTS dynamic_test_cases (id INTEGER PRIMARY KEY)",
    "CREATE INDEX IF NOT EXISTS idx_x ON findings(rule_id)",
    "ALTER TABLE dynamic_evidence ADD COLUMN test_case_id INTEGER",
    "ALTER TABLE projects ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'local'",
])
def test_additive_statements_are_allowed(stmt):
    validate_additive(stmt)


def test_released_migrations_are_additive_and_ordered():
    versions = [m.version for m in MIGRATIONS]
    assert versions == sorted(versions) == list(range(1, len(versions) + 1))
    for m in MIGRATIONS:
        for s in m.statements:
            validate_additive(s)


def test_a_bad_migration_is_refused_before_the_database_is_touched(tmp_path, monkeypatch):
    path = tmp_path / "assessments.db"
    build_old_db(path, "cloud_era")
    before = dump(path)
    bad = dbmod.Migration(CURRENT_SCHEMA_VERSION + 1, "bad", ("DROP TABLE results",))
    monkeypatch.setattr(dbmod, "MIGRATIONS", MIGRATIONS + (bad,))
    with pytest.raises(MigrationError):
        Database(path).init()
    assert dump(path) == before
    assert not (tmp_path / "db-backups").exists()


def test_failed_backup_verification_stops_migration(tmp_path, monkeypatch):
    path = tmp_path / "assessments.db"
    build_old_db(path, "pre_cloud")
    before = dump(path)
    real = dbmod._row_counts
    calls = {"n": 0}

    def lying_counts(conn, tables):          # the backup copy reports a missing row
        counts = real(conn, tables)
        calls["n"] += 1
        if calls["n"] == 2 and counts.get("findings"):
            counts["findings"] -= 1
        return counts

    monkeypatch.setattr(dbmod, "_row_counts", lying_counts)
    with pytest.raises(MigrationError, match="Backup verification failed"):
        Database(path).init()
    assert dump(path) == before                # original untouched


def test_compat_check_script_never_modifies_the_original(tmp_path):
    path = tmp_path / "assessments.db"
    build_old_db(path, "cloud_era")
    raw = path.read_bytes()
    out = subprocess.run([sys.executable, str(ROOT / "scripts" / "check_db_compat.py"), "--db", str(path),
                          "--json"], capture_output=True, text=True, cwd=ROOT, check=True)
    report = json.loads(out.stdout)
    assert report["ok"] is True
    assert report["schema_version_before"] == 0 and report["schema_version_after"] == CURRENT_SCHEMA_VERSION
    assert report["projects"] == 1 and report["rows_lost"] == {}
    assert report["pages_ok"] is True
    assert path.read_bytes() == raw
    assert not (tmp_path / "db-backups").exists()
