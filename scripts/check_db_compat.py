#!/usr/bin/env python3
"""Check that an existing assessments.db upgrades cleanly, WITHOUT touching it.

The original is opened read-only and copied (SQLite online backup) into a temporary
directory. The copy is migrated with the current code, every pre-existing row is compared,
and the main pages of every project are rendered against the copy. Only counts are printed:
no project names, evidence or other record contents.

Usage:
    python scripts/check_db_compat.py --db data/assessments.db [--json]
Exit code 0 = compatible, 1 = a problem was found.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _dump(conn):
    out = {}
    for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
        cols = [r[1] for r in conn.execute(f'PRAGMA table_info("{t}")')]
        out[t] = (cols, conn.execute(f'SELECT * FROM "{t}" ORDER BY rowid').fetchall())
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--db", required=True, type=Path)
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()
    if not args.db.is_file():
        print(f"No database at {args.db}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="assess-compat-") as tmp:
        os.environ["ASSESS_DATA_DIR"] = tmp          # keep app import away from ./data
        from fastapi.testclient import TestClient
        from app.config import Settings
        from app.database import CURRENT_SCHEMA_VERSION, Database, _version
        from app.main import create_app

        data = Path(tmp) / "data"
        data.mkdir()
        copy = data / "assessments.db"
        src = sqlite3.connect(f"file:{args.db.resolve()}?mode=ro", uri=True)
        try:
            dst = sqlite3.connect(copy)
            src.backup(dst)
            dst.close()
            before = _dump(src)
            version_before = _version(src)
        finally:
            src.close()

        report = {"ok": False, "schema_version_before": version_before,
                  "schema_version_target": CURRENT_SCHEMA_VERSION, "rows_lost": {}, "errors": []}
        try:
            db = Database(copy)
            db.init()
            conn = sqlite3.connect(copy)
            after = _dump(conn)
            report["schema_version_after"] = _version(conn)
            report["integrity"] = conn.execute("PRAGMA integrity_check").fetchone()[0]
            conn.close()
            for t, (cols, rows) in before.items():
                a_cols, a_rows = after[t]
                idx = [a_cols.index(c) for c in cols]
                if [tuple(r[i] for i in idx) for r in a_rows] != rows:
                    report["rows_lost"][t] = {"before": len(rows), "after": len(a_rows)}
            report["tables"] = {t: len(rows) for t, (_c, rows) in sorted(before.items())}
            ids = [r[0] for r in after.get("projects", ([], []))[1]]
            report["projects"] = len(ids)
            bad = []
            with TestClient(create_app(Settings(data_dir=data))) as c:
                for url in ["/", "/findings", "/reports", "/rules"]:
                    if c.get(url).status_code != 200:
                        bad.append(url)
                for pid in ids:
                    for suffix in ("", "/assessment", "/findings", "/evidence", "/reports"):
                        url = f"/projects/{pid}{suffix}"
                        if c.get(url).status_code != 200:
                            bad.append(url)
            report["pages_ok"] = not bad
            report["failed_pages"] = bad
            report["ok"] = (not report["rows_lost"] and not bad and report["integrity"] == "ok"
                            and report["schema_version_after"] == CURRENT_SCHEMA_VERSION)
        except Exception as exc:  # report, never raise a traceback full of record data
            report["errors"].append(f"{type(exc).__name__}: {str(exc)[:300]}")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("Compatible" if report["ok"] else "PROBLEM FOUND")
        for k, v in report.items():
            if k != "ok":
                print(f"  {k}: {v}")
        print("The original database was opened read-only and was not modified.")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
