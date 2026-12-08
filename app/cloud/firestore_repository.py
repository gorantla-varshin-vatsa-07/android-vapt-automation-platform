"""Firestore implementations of ``Repository`` and ``AssessmentRepository``.

Same public methods, arguments and return shapes as the SQLite repositories, so every router and
service (findings lifecycle, rule engine, workflow, reporting) runs unchanged on either backend.

Document layout (ownership is part of the path, so queries are always owner-scoped)::

    users/{owner}/projects/{project_id}                       project (owner_id, name, status, ...)
        status_history/{id}
        files/{file_id}                                      upload metadata (+ object_name)
            inspections/{inspector}                          inspector output (metadata_json)
        notes/{id}
        results/{id}                                         legacy manual results table
        static_evidence/{file_id}__{extractor}               metadata; the large JSON payload is a
                                                             gzip object in Cloud Storage (data_object)
        dynamic_evidence/{id}                                sanitised, inert imported evidence
        rule_runs/{id}
        findings/{finding_id}
            evidence/{id}  mappings/{id}  history/{id}  retests/{id}
        finding_keys/{fingerprint}                           uniqueness guard (one finding per fingerprint)
        workflow/state
        reports/{report_id}                                  PDF metadata (+ object_name)
    counters/{name}                                          integer id allocation

Design notes
* ``{owner}`` is the server-verified Firebase uid of the signed-in user (``require_owner``). It is
  never taken from the browser. A request for another user's project id simply resolves to a
  document that does not exist under the caller's path, so it is reported as not found.
* Child records live under their project, so their ownership is inherited from the parent path.
* JSON payloads are stored as JSON strings exactly as in SQLite. This preserves the data model
  byte-for-byte and avoids Firestore restrictions on nested arrays and map depth.
* Multi-document changes (a finding with its evidence, mappings and history; a status change with
  its history row) are written in one atomic batch. Duplicate findings are rejected atomically by
  ``create`` on ``finding_keys/{fingerprint}``.
"""
from __future__ import annotations

import gzip
import hashlib
import json
from typing import Any

from app.cloud.document_store import AlreadyExistsError, DocumentStore, Write
from app.cloud.object_store import ObjectNotFound, ObjectStore, project_prefix
from app.models import DEFAULT_STATUS, STATUSES, utcnow
from app.principal import owner_segment, require_owner
from app.services.storage import StorageReadError

FINDING_STATUSES = ("candidate", "verified", "false_positive", "remediated", "retested")
_SEV_ORDER = {"high": 0, "medium": 1, "low": 2}


def _load(raw: str | None, default: Any = None) -> Any:
    return json.loads(raw) if raw else default


def _by_id(items: list[tuple[str, dict]]) -> list[dict]:
    return sorted((d for _, d in items), key=lambda d: d.get("id") or 0)


class _Base:
    def __init__(self, docs: DocumentStore, objects: ObjectStore) -> None:
        self.docs = docs
        self.objects = objects

    # ---- owner-scoped paths ---------------------------------------------
    @staticmethod
    def _owner() -> str:
        return owner_segment(require_owner())

    def _projects(self) -> str:
        return f"users/{self._owner()}/projects"

    def _project(self, project_id: int) -> str:
        return f"{self._projects()}/{int(project_id)}"

    def _exists(self, project_id: int) -> bool:
        return self.docs.get(self._project(project_id)) is not None

    def _touch(self, project_id: int) -> Write:
        return Write("update", self._project(project_id), {"updated_at": utcnow()})


class FirestoreRepository(_Base):
    """Projects, status history, files, inspections, notes and manual results."""

    # ---- projects -------------------------------------------------------
    def create_project(self, name: str, client: str = "", description: str = "",
                       owner_id: str | None = None) -> int:
        owner = require_owner()
        if owner_id is not None and owner_id != owner:
            # The owner is always the verified caller; a different value is never accepted.
            raise PermissionError("A project can only be created for the signed-in user.")
        ts = utcnow()
        pid = self.docs.allocate_ids("projects")
        hid = self.docs.allocate_ids("status_history")
        path = self._project(pid)
        self.docs.commit([
            Write("create", path, {"id": pid, "name": name, "client": client, "description": description,
                                   "status": DEFAULT_STATUS, "created_at": ts, "updated_at": ts,
                                   "owner_id": owner}),
            Write("create", f"{path}/status_history/{hid}", {"id": hid, "project_id": pid, "old_status": None,
                                                              "new_status": DEFAULT_STATUS, "changed_at": ts}),
        ])
        return pid

    def get_project(self, project_id: int) -> dict[str, Any] | None:
        return self.docs.get(self._project(project_id))

    def _counts(self, project_id: int) -> dict[str, int]:
        path = self._project(project_id)
        statuses = [d.get("status") for _, d in self.docs.list(f"{path}/findings")]
        return {
            "file_count": self.docs.count(f"{path}/files"),
            "note_count": self.docs.count(f"{path}/notes"),
            "result_count": self.docs.count(f"{path}/results"),
            "candidate_count": sum(1 for s in statuses if s == "candidate"),
            "confirmed_count": sum(1 for s in statuses if s in ("verified", "remediated", "retested")),
        }

    def list_projects(self, status: str | None = None, owner_id: str | None = None) -> list[dict[str, Any]]:
        # Owner-scoped by path: only the signed-in user's projects are ever read.
        rows = [d for _, d in self.docs.list(self._projects()) if not status or d.get("status") == status]
        out = [{**r, **self._counts(r["id"])} for r in rows]
        out.sort(key=lambda r: (r["updated_at"], r["id"]), reverse=True)
        return out

    def status_counts(self, owner_id: str | None = None) -> dict[str, int]:
        counts = {key: 0 for key in STATUSES}
        for _, d in self.docs.list(self._projects()):
            if d.get("status") in counts:
                counts[d["status"]] += 1
        return counts

    def update_status(self, project_id: int, new_status: str) -> bool:
        project = self.get_project(project_id)
        if project is None or project["status"] == new_status:
            return False
        ts = utcnow()
        hid = self.docs.allocate_ids("status_history")
        path = self._project(project_id)
        self.docs.commit([
            Write("update", path, {"status": new_status, "updated_at": ts}),
            Write("create", f"{path}/status_history/{hid}", {"id": hid, "project_id": int(project_id),
                                                              "old_status": project["status"],
                                                              "new_status": new_status, "changed_at": ts}),
        ])
        return True

    def status_history(self, project_id: int) -> list[dict[str, Any]]:
        return list(reversed(_by_id(self.docs.list(f"{self._project(project_id)}/status_history"))))

    def delete_project(self, project_id: int) -> None:
        if self._exists(project_id):
            self.docs.delete_tree(self._project(project_id))   # project and every sub-collection

    # ---- files ----------------------------------------------------------
    def add_file(self, project_id: int, meta: dict[str, Any]) -> int:
        if not self._exists(project_id):
            raise LookupError("Project not found.")
        fid = self.docs.allocate_ids("files")
        record = {"id": fid, "project_id": int(project_id), "original_name": meta["original_name"],
                  "stored_name": meta["stored_name"], "content_type": meta["content_type"],
                  "size_bytes": meta["size_bytes"], "sha256": meta["sha256"], "uploaded_at": utcnow()}
        if meta.get("object_name"):
            record["object_name"] = meta["object_name"]
        self.docs.commit([Write("create", f"{self._project(project_id)}/files/{fid}", record),
                          self._touch(project_id)])
        return fid

    def _inspection_status(self, project_id: int, file_id: int) -> str | None:
        rows = self.docs.list(f"{self._project(project_id)}/files/{int(file_id)}/inspections")
        if not rows:
            return None
        return "failed" if any(d.get("status") != "ok" for _, d in rows) else "ok"

    def list_files(self, project_id: int) -> list[dict[str, Any]]:
        files = _by_id(self.docs.list(f"{self._project(project_id)}/files"))
        files.reverse()
        return [{**f, "inspection_status": self._inspection_status(project_id, f["id"])} for f in files]

    def get_file(self, project_id: int, file_id: int) -> dict[str, Any] | None:
        return self.docs.get(f"{self._project(project_id)}/files/{int(file_id)}")

    def delete_file(self, project_id: int, file_id: int) -> None:
        path = self._project(project_id)
        if self.get_file(project_id, file_id) is None:
            return
        writes = [self._touch(project_id)]
        # SQLite semantics: static evidence and inspections cascade; results/findings keep the
        # record but lose the file link (ON DELETE SET NULL).
        for doc_id, d in self.docs.list(f"{path}/static_evidence"):
            if d.get("file_id") == int(file_id):
                writes.append(Write("delete", f"{path}/static_evidence/{doc_id}"))
                if d.get("data_object"):
                    self.objects.delete(d["data_object"])
        for col in ("results", "findings"):
            for doc_id, d in self.docs.list(f"{path}/{col}"):
                if d.get("file_id") == int(file_id):
                    writes.append(Write("update", f"{path}/{col}/{doc_id}", {"file_id": None}))
        self.docs.commit(writes)
        self.docs.delete_tree(f"{path}/files/{int(file_id)}")

    # ---- file inspections -----------------------------------------------
    def save_inspection(self, project_id: int, file_id: int, inspector: str, status: str,
                        sha256: str | None, metadata: dict[str, Any] | None, error: str | None) -> None:
        if self.get_file(project_id, file_id) is None:
            raise LookupError("File not found.")
        payload = json.dumps(metadata, sort_keys=True) if metadata is not None else None
        self.docs.commit([Write("set", f"{self._project(project_id)}/files/{int(file_id)}/inspections/{inspector}",
                                {"file_id": int(file_id), "project_id": int(project_id), "inspector": inspector,
                                 "status": status, "sha256": sha256, "metadata_json": payload, "error": error,
                                 "inspected_at": utcnow()})])

    def get_inspections(self, project_id: int, file_id: int) -> dict[str, dict[str, Any]]:
        rows = self.docs.list(f"{self._project(project_id)}/files/{int(file_id)}/inspections")
        out: dict[str, dict[str, Any]] = {}
        for _, data in sorted(rows, key=lambda r: r[1]["inspector"]):
            data = dict(data)
            data["metadata"] = _load(data.pop("metadata_json", None))
            out[data["inspector"]] = data
        return out

    def get_inspection(self, project_id: int, file_id: int, inspector: str) -> dict[str, Any] | None:
        return self.get_inspections(project_id, file_id).get(inspector)

    # ---- notes ----------------------------------------------------------
    def add_note(self, project_id: int, body: str) -> int:
        if not self._exists(project_id):
            raise LookupError("Project not found.")
        nid = self.docs.allocate_ids("notes")
        self.docs.commit([Write("create", f"{self._project(project_id)}/notes/{nid}",
                                {"id": nid, "project_id": int(project_id), "body": body, "created_at": utcnow()}),
                          self._touch(project_id)])
        return nid

    def list_notes(self, project_id: int) -> list[dict[str, Any]]:
        return list(reversed(_by_id(self.docs.list(f"{self._project(project_id)}/notes"))))

    def delete_note(self, project_id: int, note_id: int) -> None:
        path = f"{self._project(project_id)}/notes/{int(note_id)}"
        if self.docs.get(path) is not None:
            self.docs.commit([Write("delete", path)])

    # ---- results --------------------------------------------------------
    def add_result(self, project_id: int, title: str, category: str, severity: str,
                   detail: str, file_id: int | None) -> int:
        if not self._exists(project_id):
            raise LookupError("Project not found.")
        rid = self.docs.allocate_ids("results")
        self.docs.commit([Write("create", f"{self._project(project_id)}/results/{rid}",
                                {"id": rid, "project_id": int(project_id), "file_id": file_id, "title": title,
                                 "category": category, "severity": severity, "detail": detail,
                                 "created_at": utcnow()}),
                          self._touch(project_id)])
        return rid

    def list_results(self, project_id: int | None = None, owner_id: str | None = None) -> list[dict[str, Any]]:
        projects = ([self.get_project(project_id)] if project_id is not None
                    else [d for _, d in self.docs.list(self._projects())])
        out = []
        for p in sorted((p for p in projects if p), key=lambda p: p["id"]):
            files = {f["id"]: f["original_name"] for _, f in self.docs.list(f"{self._project(p['id'])}/files")}
            for r in _by_id(self.docs.list(f"{self._project(p['id'])}/results")):
                out.append({**r, "project_name": p["name"], "file_name": files.get(r.get("file_id"))})
        return out

    def delete_result(self, project_id: int, result_id: int) -> None:
        path = f"{self._project(project_id)}/results/{int(result_id)}"
        if self.docs.get(path) is not None:
            self.docs.commit([Write("delete", path)])


class FirestoreAssessmentRepository(_Base):
    """Static/dynamic evidence, rule runs, findings (+ evidence, mappings, history, re-tests), reports."""

    def _evidence_object(self, project_id: int, file_id: int, extractor: str) -> str:
        return f"{project_prefix(self._owner(), project_id)}evidence/file-{int(file_id)}-{extractor}.json.gz"

    # ---- static evidence ------------------------------------------------
    def save_static_evidence(self, project_id: int, file_id: int, extractor: str, version: str, status: str,
                             sha256: str | None, data: dict | None, error: str | None) -> None:
        path = f"{self._project(project_id)}/static_evidence/{int(file_id)}__{extractor}"
        existing = self.docs.get(path)
        sid = existing["id"] if existing else self.docs.allocate_ids("static_evidence")
        record = {"id": sid, "project_id": int(project_id), "file_id": int(file_id), "extractor": extractor,
                  "extractor_version": version, "status": status, "sha256": sha256, "error": error,
                  "extracted_at": utcnow(), "data_object": None, "data_sha256": None, "data_bytes": 0}
        if data is not None:
            # Code evidence for a real APK is several MB (DEX strings), beyond Firestore's 1 MiB
            # document limit, so the payload is kept as a private gzip object with an integrity hash.
            raw = json.dumps(data).encode()
            obj = self._evidence_object(project_id, file_id, extractor)
            self.objects.put_bytes(obj, gzip.compress(raw), "application/gzip",
                                   {"sha256": hashlib.sha256(raw).hexdigest()})
            record.update(data_object=obj, data_sha256=hashlib.sha256(raw).hexdigest(), data_bytes=len(raw))
        elif existing and existing.get("data_object"):
            self.objects.delete(existing["data_object"])
        self.docs.commit([Write("set", path, record)])

    def _evidence_data(self, row: dict) -> Any:
        if not row.get("data_object"):
            return None
        try:
            raw = gzip.decompress(self.objects.get_bytes(row["data_object"]))
        except ObjectNotFound:
            raise StorageReadError("Stored static evidence is missing from Cloud Storage.") from None
        if hashlib.sha256(raw).hexdigest() != row.get("data_sha256"):
            raise StorageReadError("Stored static evidence failed its integrity check.")
        return json.loads(raw)

    def static_evidence(self, project_id: int, with_data: bool = True) -> list[dict[str, Any]]:
        path = self._project(project_id)
        names = {f["id"]: f["original_name"] for _, f in self.docs.list(f"{path}/files")}
        out = []
        for row in _by_id(self.docs.list(f"{path}/static_evidence")):
            if row["file_id"] not in names:
                continue
            r = {k: v for k, v in row.items() if k not in ("data_object", "data_sha256", "data_bytes")}
            r["original_name"] = names[row["file_id"]]
            if with_data:
                r["data"] = self._evidence_data(row)
            out.append(r)
        return out

    # ---- dynamic evidence -----------------------------------------------
    def add_dynamic_evidence(self, project_id: int, batch: str, items: list[dict[str, Any]]) -> list[int]:
        if not self._exists(project_id):
            raise LookupError("Project not found.")
        if not items:
            return []
        first = self.docs.allocate_ids("dynamic_evidence", len(items))
        ts = utcnow()
        writes, ids = [], []
        for offset, it in enumerate(items):
            did = first + offset
            ids.append(did)
            writes.append(Write("create", f"{self._project(project_id)}/dynamic_evidence/{did}", {
                "id": did, "project_id": int(project_id), "finding_id": it.get("finding_id"), "import_batch": batch,
                "category": it["category"], "source_tool": it["source_tool"], "event_type": it["event_type"],
                "observed_at": it["observed_at"], "class_name": it.get("class_name"),
                "method_name": it.get("method_name"), "component": it.get("component"), "data": it["data"],
                "redactions_json": json.dumps(it["redactions"]), "screenshot_ref": it.get("screenshot_ref"),
                "rule_ref": it.get("rule_ref"), "imported_at": ts}))
        # An import is all-or-nothing, as in SQLite (one transaction); chunks of 450 stay within
        # Firestore's 500-write batch limit (the importer caps a document at 2000 items).
        done: list[Write] = []
        try:
            for start in range(0, len(writes), 450):
                self.docs.commit(writes[start:start + 450])
                done.extend(writes[start:start + 450])
        except Exception:
            for start in range(0, len(done), 450):     # roll back earlier chunks: nothing partial remains
                self.docs.commit([Write("delete", w.path) for w in done[start:start + 450]])
            raise
        return ids

    def dynamic_evidence(self, project_id: int, ids: list[int] | None = None) -> list[dict[str, Any]]:
        if ids is not None and not ids:
            return []
        rows = [d for _, d in self.docs.list(f"{self._project(project_id)}/dynamic_evidence")]
        if ids is not None:
            wanted = {int(i) for i in ids}
            rows = [r for r in rows if r["id"] in wanted]
        rows.sort(key=lambda r: (r["observed_at"], r["id"]))
        out = []
        for r in rows:
            r = dict(r)
            r["redactions"] = _load(r.pop("redactions_json", None), [])
            out.append(r)
        return out

    def link_dynamic_to_finding(self, dynamic_id: int, finding_id: int) -> None:
        # Dynamic ids are global, so find the owning project among the caller's own projects only.
        for _, p in self.docs.list(self._projects()):
            path = f"{self._project(p['id'])}/dynamic_evidence/{int(dynamic_id)}"
            row = self.docs.get(path)
            if row is not None:
                if row.get("finding_id") is None and self.docs.get(
                        f"{self._project(p['id'])}/findings/{int(finding_id)}") is not None:
                    self.docs.commit([Write("update", path, {"finding_id": int(finding_id)})])
                return

    # ---- rule runs ------------------------------------------------------
    def add_rule_run(self, project_id: int, started: str, catalog_version: str, summary: dict) -> int:
        rid = self.docs.allocate_ids("rule_runs")
        self.docs.commit([Write("create", f"{self._project(project_id)}/rule_runs/{rid}", {
            "id": rid, "project_id": int(project_id), "started_at": started, "finished_at": utcnow(),
            "catalog_version": catalog_version, "summary_json": json.dumps(summary)})])
        return rid

    def last_rule_run(self, project_id: int) -> dict[str, Any] | None:
        runs = _by_id(self.docs.list(f"{self._project(project_id)}/rule_runs"))
        if not runs:
            return None
        r = dict(runs[-1])
        r["summary"] = _load(r.pop("summary_json", None), {})
        return r

    # ---- findings -------------------------------------------------------
    def _finding_path(self, project_id: int, finding_id: int) -> str:
        return f"{self._project(project_id)}/findings/{int(finding_id)}"

    def finding_exists(self, project_id: int, fingerprint: str) -> int | None:
        row = self.docs.get(f"{self._project(project_id)}/finding_keys/{fingerprint}")
        return row["finding_id"] if row else None

    def create_finding(self, project_id: int, cf, history_note: str) -> int | None:
        if self.finding_exists(project_id, cf.fingerprint) is not None:
            return None
        ts = utcnow()
        fid = self.docs.allocate_ids("findings")
        fpath = self._finding_path(project_id, fid)
        writes = [
            # Atomic duplicate guard: if another request created this fingerprint first, the whole
            # batch (finding, evidence, mappings, history) is rejected.
            Write("create", f"{self._project(project_id)}/finding_keys/{cf.fingerprint}",
                  {"finding_id": fid, "created_at": ts}),
            Write("create", fpath, {
                "id": fid, "project_id": int(project_id), "file_id": cf.file_id, "rule_id": cf.rule_id,
                "rule_version": cf.rule_version, "fingerprint": cf.fingerprint, "title": cf.title,
                "description": cf.description, "impact": cf.impact, "affected_component": cf.affected_component,
                "severity": cf.severity, "suggested_severity": cf.severity,
                "severity_rationale": cf.severity_rationale, "severity_reviewed": 0, "confidence": cf.confidence,
                "confidence_rationale": cf.confidence_rationale, "remediation": cf.remediation,
                "status": "candidate", "retest_result": None, "created_at": ts, "updated_at": ts}),
        ]
        if cf.evidence:
            first = self.docs.allocate_ids("finding_evidence", len(cf.evidence))
            for i, ev in enumerate(cf.evidence):
                writes.append(Write("create", f"{fpath}/evidence/{first + i}", {
                    "id": first + i, "finding_id": fid, "kind": ev.kind, "source_ref": ev.source_ref,
                    "summary": ev.summary, "data_json": json.dumps(ev.data, default=str),
                    "dynamic_evidence_id": ev.dynamic_evidence_id, "created_at": ts}))
        if cf.mappings:
            first = self.docs.allocate_ids("finding_mappings", len(cf.mappings))
            for i, m in enumerate(cf.mappings):
                writes.append(Write("create", f"{fpath}/mappings/{first + i}", {
                    "id": first + i, "finding_id": fid, "masvs_id": m.masvs_id, "masvs_name": m.masvs_name,
                    "mastg_id": m.mastg_id, "mastg_name": m.mastg_name}))
        hid = self.docs.allocate_ids("finding_history")
        writes.append(Write("create", f"{fpath}/history/{hid}", {
            "id": hid, "finding_id": fid, "action": "created", "from_status": None, "to_status": "candidate",
            "notes": history_note, "details_json": json.dumps({"rule_version": cf.rule_version,
                                                               "confidence": cf.confidence}),
            "created_at": ts}))
        try:
            self.docs.commit(writes)
        except AlreadyExistsError:
            return None
        return fid

    def _mappings(self, project_id: int, finding_id: int) -> list[dict]:
        return _by_id(self.docs.list(f"{self._finding_path(project_id, finding_id)}/mappings"))

    def list_findings(self, project_id: int, status: str | None = None) -> list[dict[str, Any]]:
        rows = [d for _, d in self.docs.list(f"{self._project(project_id)}/findings")]
        if status:
            rows = [r for r in rows if r["status"] == status]
        out = []
        for r in rows:
            maps = self._mappings(project_id, r["id"])
            mastg = [m["mastg_id"] for m in maps if m.get("mastg_id")]
            out.append({**r, "masvs_ids": ", ".join(m["masvs_id"] for m in maps) if maps else None,
                        "mastg_ids": ", ".join(mastg) if mastg else None})
        out.sort(key=lambda f: (_SEV_ORDER.get(f["severity"], 3), _SEV_ORDER.get(f["confidence"], 3), f["id"]))
        return out

    def get_finding(self, project_id: int, finding_id: int) -> dict[str, Any] | None:
        fpath = self._finding_path(project_id, finding_id)
        row = self.docs.get(fpath)
        if row is None:
            return None
        f = dict(row)
        f["evidence"] = []
        for e in _by_id(self.docs.list(f"{fpath}/evidence")):
            e = dict(e)
            e["data"] = _load(e.pop("data_json", None), {})
            f["evidence"].append(e)
        f["mappings"] = self._mappings(project_id, finding_id)
        f["history"] = []
        for h in _by_id(self.docs.list(f"{fpath}/history")):
            h = dict(h)
            h["details"] = _load(h.pop("details_json", None), {})
            f["history"].append(h)
        f["retests"] = []
        for r in _by_id(self.docs.list(f"{fpath}/retests")):
            r = dict(r)
            r["evidence"] = _load(r.pop("evidence_json", None), {})
            f["retests"].append(r)
        return f

    def finding_counts(self, project_id: int) -> dict[str, int]:
        counts = {s: 0 for s in FINDING_STATUSES}
        for _, d in self.docs.list(f"{self._project(project_id)}/findings"):
            if d.get("status") in counts:
                counts[d["status"]] += 1
        return counts

    def _locate_finding(self, finding_id: int) -> str:
        """Path of a finding among the caller's own projects (``update_finding`` has no project id)."""
        for _, p in self.docs.list(self._projects()):
            path = self._finding_path(p["id"], finding_id)
            if self.docs.get(path) is not None:
                return path
        raise LookupError("Finding not found.")

    def update_finding(self, finding_id: int, fields: dict[str, Any], history: dict[str, Any],
                       evidence: list[dict[str, Any]] | None = None, retest: dict[str, Any] | None = None) -> None:
        """Apply field changes and append history/evidence atomically. Never deletes evidence."""
        ts = utcnow()
        fpath = self._locate_finding(finding_id)
        writes = [Write("update", fpath, {**fields, "updated_at": ts})]
        hid = self.docs.allocate_ids("finding_history")
        writes.append(Write("create", f"{fpath}/history/{hid}", {
            "id": hid, "finding_id": int(finding_id), "action": history["action"],
            "from_status": history.get("from_status"), "to_status": history.get("to_status"),
            "notes": history.get("notes", ""), "details_json": json.dumps(history.get("details", {})),
            "created_at": ts}))
        if evidence:
            first = self.docs.allocate_ids("finding_evidence", len(evidence))
            for i, ev in enumerate(evidence):
                writes.append(Write("create", f"{fpath}/evidence/{first + i}", {
                    "id": first + i, "finding_id": int(finding_id), "kind": ev["kind"],
                    "source_ref": ev["source_ref"], "summary": ev["summary"],
                    "data_json": json.dumps(ev.get("data", {})),
                    "dynamic_evidence_id": ev.get("dynamic_evidence_id"), "created_at": ts}))
        if retest:
            rid = self.docs.allocate_ids("retests")
            writes.append(Write("create", f"{fpath}/retests/{rid}", {
                "id": rid, "finding_id": int(finding_id), "retested_at": retest["retested_at"],
                "result": retest["result"], "notes": retest["notes"],
                "evidence_json": json.dumps(retest["evidence"]), "created_at": ts}))
        self.docs.commit(writes)

    # ---- workflow & reports ----------------------------------------------
    def workflow(self, project_id: int) -> dict[str, Any]:
        row = self.docs.get(f"{self._project(project_id)}/workflow/state")
        return row or {"project_id": project_id, "dynamic_status": "pending",
                       "dynamic_completed_at": None, "authorization_statement": ""}

    def set_workflow(self, project_id: int, **fields: Any) -> None:
        if not self._exists(project_id):
            raise LookupError("Project not found.")
        current = self.workflow(project_id)
        current.update(fields)
        self.docs.commit([Write("set", f"{self._project(project_id)}/workflow/state", {
            "project_id": int(project_id), "dynamic_status": current["dynamic_status"],
            "dynamic_completed_at": current["dynamic_completed_at"],
            "authorization_statement": current["authorization_statement"]})])

    def add_report(self, project_id: int, filename: str, sha256: str, size: int, findings: int) -> int:
        rid = self.docs.allocate_ids("reports")
        self.docs.commit([Write("create", f"{self._project(project_id)}/reports/{rid}", {
            "id": rid, "project_id": int(project_id), "filename": filename, "sha256": sha256, "size_bytes": size,
            "findings_included": findings, "created_at": utcnow(),
            "object_name": f"{project_prefix(self._owner(), project_id)}reports/{filename}"})])
        return rid

    def list_reports(self, project_id: int) -> list[dict[str, Any]]:
        return list(reversed(_by_id(self.docs.list(f"{self._project(project_id)}/reports"))))

    def get_report(self, project_id: int, report_id: int) -> dict[str, Any] | None:
        return self.docs.get(f"{self._project(project_id)}/reports/{int(report_id)}")
