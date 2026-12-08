"""Assessment pipeline status computed only from stored records."""
from __future__ import annotations

from typing import Any

STAGES = ["Uploaded", "Information Gathered", "Static Complete", "Dynamic", "Verification", "Risk Assigned",
          "Report Ready"]


def pipeline(repo, arepo, project_id: int) -> list[dict[str, Any]]:
    files = repo.list_files(project_id)
    apks = [f for f in files if f["original_name"].lower().endswith(".apk")]
    info = [f for f in apks if (repo.get_inspection(project_id, f["id"], "apk_metadata") or {}).get("status") == "ok"]
    run = arepo.last_rule_run(project_id)
    static_ok = {s["file_id"] for s in arepo.static_evidence(project_id, with_data=False) if s["status"] == "ok"}
    wf = arepo.workflow(project_id)
    dyn_count = len(arepo.dynamic_evidence(project_id))
    counts = arepo.finding_counts(project_id)
    findings = arepo.list_findings(project_id)
    confirmed = [f for f in findings if f["status"] in ("verified", "remediated", "retested")]
    reports = arepo.list_reports(project_id)

    stages = []

    def add(name, state, detail):
        stages.append({"name": name, "state": state, "detail": detail})

    add("Uploaded", "done" if apks else "pending", f"{len(apks)} APK(s)" if apks else "Upload an APK")
    add("Information Gathered", "done" if info else "pending",
        f"Metadata for {len(info)} APK(s)" if info else "Waiting for a valid APK")
    static_done = bool(run) and bool(info) and all(f["id"] in static_ok for f in info)
    add("Static Complete", "done" if static_done else "pending",
        f"Last run {run['finished_at'][:16].replace('T', ' ')}" if run else "Run static analysis")
    dyn_done = wf["dynamic_status"] == "complete"
    add("Dynamic " + ("Complete" if dyn_done else "Pending"), "done" if dyn_done else "pending",
        f"{dyn_count} imported observation(s)")
    pending = counts["candidate"]
    verification_done = static_done and pending == 0 and bool(findings)
    add("Verification", "done" if verification_done else "pending",
        f"{pending} candidate(s) awaiting review" if pending else
        ("All candidates reviewed" if findings else "No findings yet"))
    unreviewed = [f for f in confirmed if not f["severity_reviewed"]]
    risk_done = verification_done and not unreviewed
    add("Risk Assigned", "done" if risk_done else "pending",
        f"{len(unreviewed)} confirmed finding(s) need severity review" if unreviewed else
        f"{len(confirmed)} confirmed finding(s) assessed")
    add("Report Ready", "done" if (risk_done and reports) else ("ready" if risk_done else "pending"),
        f"{len(reports)} report(s) generated" if reports else ("Generate the report" if risk_done else "Not yet"))
    current_set = False
    for s in stages:
        if s["state"] != "done" and not current_set:
            s["current"] = True
            current_set = True
    return stages
