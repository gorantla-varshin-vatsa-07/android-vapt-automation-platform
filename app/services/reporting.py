"""PDF report generation with ReportLab, from stored assessment data only.

The report never invents findings and never computes a CVSS score. Detailed
findings are those a tester confirmed (Verified, Remediated, Re-tested);
unreviewed candidates and false positives are only counted.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

from app.services.findings import CONFIRMED, SEVERITY_LABELS, STATUS_LABELS

SECTIONS = [
    "Cover Page", "Application Identity", "Package Name", "Version", "SHA-256",
    "Scope and Authorization Statement", "Executive Summary", "Methodology",
    "Findings Summary", "Detailed Findings", "Evidence", "Impact", "Severity", "Affected Component",
    "OWASP MASVS Mapping", "OWASP MASTG Mapping", "Remediation", "Re-testing Results", "Conclusion", "References",
]
METHODOLOGY = [
    ("Application Preparation", "The APK was uploaded to the assessment platform, its SHA-256 was recorded and "
     "the archive was validated as a well-formed Android package. The APK was never executed or installed by the "
     "platform."),
    ("Information Gathering", "Package identity, version, SDK levels, permissions and components were extracted "
     "read-only from AndroidManifest.xml and resources.arsc."),
    ("Static Analysis", "Manifest security evidence and code evidence (DEX string constants and API call sites, "
     "string resources and text assets) were extracted read-only and evaluated by versioned rules covering "
     "debuggability, backup, cleartext traffic, exported components, permissions, embedded secrets, cryptography "
     "and WebView configuration. Rules only produce candidate findings."),
    ("Dynamic Analysis", "The tester performed dynamic testing manually and imported sanitised observations "
     "(Logcat, storage, network, WebView, session and permission observations) as structured JSON. The platform "
     "does not automate emulators, ADB, Frida or proxies."),
    ("Vulnerability Verification", "Every candidate finding was reviewed manually and marked Verified or False "
     "Positive with notes and supporting evidence. No finding is verified automatically."),
    ("Risk Assessment", "The tester assigned a qualitative severity (High, Medium or Low) to each confirmed finding "
     "considering exploitability and impact in context. No CVSS score is calculated."),
    ("Remediation", "Remediation guidance is provided per finding; remediation notes and status were recorded "
     "without altering the original evidence."),
    ("Re-testing", "Remediated findings were re-tested and recorded as Fixed or Not Fixed with re-test evidence."),
]
REFERENCES = [
    "OWASP Mobile Application Security Verification Standard (MASVS) v2 - https://mas.owasp.org/MASVS/",
    "OWASP Mobile Application Security Testing Guide (MASTG) - https://mas.owasp.org/MASTG/",
    "OWASP Mobile Application Security Weakness Enumeration (MASWE) - https://mas.owasp.org/MASWE/",
    "Android Developers: App manifest overview - https://developer.android.com/guide/topics/manifest/manifest-intro",
    "Android Developers: Network security configuration - https://developer.android.com/privacy-and-security/security-config",
    "Android Developers: Security best practices - https://developer.android.com/privacy-and-security/security-best-practices",
]
DEFAULT_AUTHORIZATION = (
    "This assessment was performed for academic, defensive purposes on an application that the assessor was "
    "authorized to test (or on an intentionally vulnerable laboratory application). Testing was limited to the "
    "APK and environment listed in scope. No exploitation of third-party systems was performed.")


def _p(text: Any, style) -> Paragraph:
    return Paragraph(escape(str(text if text is not None else "-")).replace("\n", "<br/>"), style)


class ReportBuilder:
    def __init__(self) -> None:
        ss = getSampleStyleSheet()
        self.h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=15, spaceBefore=10, spaceAfter=6,
                                 textColor=colors.HexColor("#1d2b4a"))
        self.h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12, spaceBefore=8, spaceAfter=4)
        self.h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10.5, spaceBefore=6, spaceAfter=2)
        self.body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=9.5, leading=13)
        self.small = ParagraphStyle("small", parent=self.body, fontSize=8, leading=10)
        self.cell = ParagraphStyle("cell", parent=self.body, fontSize=8, leading=10)
        self.title = ParagraphStyle("title", parent=ss["Title"], fontSize=24, leading=30, alignment=TA_CENTER)
        self.center = ParagraphStyle("center", parent=self.body, alignment=TA_CENTER, fontSize=11, leading=16)

    def table(self, rows: list[list[Any]], widths: list[float], header: bool = True) -> Table:
        data = [[c if isinstance(c, Paragraph) else _p(c, self.cell) for c in r] for r in rows]
        t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
        style = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c9ced6")),
                 ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]
        if header:
            style.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8ecf3")))
        t.setStyle(TableStyle(style))
        return t

    def kv(self, rows: list[tuple[str, Any]]) -> Table:
        return self.table([[k, v] for k, v in rows], [45 * mm, 125 * mm], header=False)


def _footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.grey)
    canvas.drawString(18 * mm, 10 * mm, "Confidential - authorized security assessment - generated by Assessment Manager")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def gather(repo, arepo, project_id: int) -> dict[str, Any]:
    project = repo.get_project(project_id)
    files = repo.list_files(project_id)
    apks = []
    for f in files:
        md = repo.get_inspection(project_id, f["id"], "apk_metadata")
        if md and md["status"] == "ok":
            apks.append({"file": f, "metadata": md["metadata"]})
    findings = [arepo.get_finding(project_id, f["id"]) for f in arepo.list_findings(project_id)]
    return {"project": project, "files": files, "apks": apks, "findings": findings,
            "counts": arepo.finding_counts(project_id), "workflow": arepo.workflow(project_id),
            "dynamic": arepo.dynamic_evidence(project_id), "last_run": arepo.last_rule_run(project_id)}


def build_pdf(data: dict[str, Any], out_path: Path) -> dict[str, Any]:
    b = ReportBuilder()
    project = data["project"]
    apk = data["apks"][0] if data["apks"] else None
    md = apk["metadata"] if apk else {}
    confirmed = [f for f in data["findings"] if f["status"] in CONFIRMED]
    by_sev = {s: [f for f in confirmed if f["severity"] == s] for s in ("high", "medium", "low")}
    counts = data["counts"]
    now = datetime.now(timezone.utc)
    story: list[Any] = []
    W = [170 * mm]

    def section(n: int, extra: str = ""):
        story.append(Paragraph(f"{n}. {SECTIONS[n - 1]}{extra}", b.h1))

    # 1 Cover
    story += [Spacer(1, 40 * mm), Paragraph("1. Cover Page", b.small),
              Paragraph("Android Application Security Assessment Report", b.title), Spacer(1, 8 * mm),
              _p(md.get("application_name") or project["name"], b.center),
              _p(f"{md.get('package_name') or 'No APK metadata'}  -  version {md.get('version_name') or '-'}", b.center),
              Spacer(1, 12 * mm),
              _p(f"Assessment: {project['name']}" + (f"  |  Client: {project['client']}" if project["client"] else ""),
                 b.center),
              _p(f"Report generated {now.strftime('%Y-%m-%d %H:%M UTC')}", b.center),
              _p(f"Confirmed findings: {len(confirmed)}  |  Unreviewed candidates: {counts['candidate']}  |  "
                 f"False positives: {counts['false_positive']}", b.center),
              Spacer(1, 30 * mm),
              _p("Confidential. Prepared from the stored assessment records for authorized, defensive use.",
                 b.center), PageBreak()]

    # 2-5 identity
    section(2)
    if apk:
        arch = md.get("archive", {})
        story.append(b.kv([("Application name", md.get("application_name")), ("Package", md.get("package_name")),
                           ("Version", f"{md.get('version_name')} (code {md.get('version_code')})"),
                           ("Min / target SDK", f"{md.get('min_sdk')} / {md.get('target_sdk')}"),
                           ("File", f"{apk['file']['original_name']} ({apk['file']['size_bytes']} bytes)"),
                           ("Signing", f"v1 files: {len(arch.get('v1_signature_files', []))}; "
                                       f"v2+ signing block: {'yes' if arch.get('has_apk_signing_block') else 'no'}"),
                           ("Components", f"{len(md.get('activities', []))} activities, {len(md.get('services', []))} "
                                          f"services, {len(md.get('receivers', []))} receivers, "
                                          f"{len(md.get('providers', []))} providers")]))
    else:
        story.append(_p("No APK with valid metadata is stored for this assessment.", b.body))
    section(3)
    story.append(_p(md.get("package_name") or "Not available", b.body))
    section(4)
    story.append(_p(f"Version name {md.get('version_name') or '-'}, version code {md.get('version_code') or '-'}",
                    b.body))
    section(5)
    story.append(_p(md.get("sha256") or "Not available", b.body))
    if apk:
        story.append(_p(f"Verified against the upload hash: "
                        f"{'yes' if md.get('sha256') == apk['file']['sha256'] else 'no'}", b.small))

    # 6 Scope
    section(6)
    statement = (data["workflow"].get("authorization_statement") or "").strip() or DEFAULT_AUTHORIZATION
    story.append(_p(statement, b.body))
    story.append(Spacer(1, 3 * mm))
    story.append(b.table([["In-scope file", "SHA-256", "Size"]] +
                         [[f["original_name"], f["sha256"], f"{f['size_bytes']} bytes"] for f in data["files"]]
                         or [["-", "-", "-"]], [50 * mm, 95 * mm, 25 * mm]))

    # 7 Executive summary
    section(7)
    if confirmed:
        story.append(_p(
            f"The assessment identified {len(confirmed)} confirmed finding(s): {len(by_sev['high'])} High, "
            f"{len(by_sev['medium'])} Medium and {len(by_sev['low'])} Low. "
            f"{sum(1 for f in confirmed if f['status'] == 'retested' and f['retest_result'] == 'fixed')} of them "
            f"were re-tested as fixed. {counts['false_positive']} candidate(s) were rejected as false positives and "
            f"{counts['candidate']} candidate(s) remain unreviewed and are not reported as vulnerabilities.", b.body))
    else:
        story.append(_p(
            f"No confirmed findings were recorded. {counts['candidate']} candidate(s) remain unreviewed and "
            f"{counts['false_positive']} were rejected as false positives.", b.body))
    story.append(Spacer(1, 2 * mm))
    story.append(b.table([["Severity", "Confirmed findings"]] +
                         [[SEVERITY_LABELS[s], str(len(by_sev[s]))] for s in ("high", "medium", "low")],
                         [60 * mm, 40 * mm]))

    # 8 Methodology
    section(8)
    for i, (name, text) in enumerate(METHODOLOGY, 1):
        story.append(Paragraph(f"8.{i} {escape(name)}", b.h3))
        story.append(_p(text, b.body))
    run = data["last_run"]
    if run:
        story.append(_p(f"Static rule catalog {run['catalog_version']}, last evaluated {run['finished_at']}; "
                        f"{len(data['dynamic'])} dynamic observation(s) imported.", b.small))

    # 9 Findings summary
    story.append(PageBreak())
    section(9)
    for s in ("high", "medium", "low"):
        story.append(Paragraph(f"{SEVERITY_LABELS[s]} ({len(by_sev[s])})", b.h2))
        if by_sev[s]:
            story.append(b.table([["ID", "Title", "Status", "Confidence"]] +
                                 [[f"F-{f['id']}", f["title"], STATUS_LABELS[f["status"]], f["confidence"].title()]
                                  for f in by_sev[s]], [15 * mm, 105 * mm, 25 * mm, 25 * mm]))
        else:
            story.append(_p(f"No {SEVERITY_LABELS[s]} findings.", b.body))

    # 10 Detailed findings
    section(10)
    if not confirmed:
        story.append(_p("No confirmed findings to detail.", b.body))
    for f in confirmed:
        verif = [h for h in f["history"] if h["action"] == "verified"]
        block = [Paragraph(f"F-{f['id']}: {escape(f['title'])}", b.h2),
                 b.kv([("Rule", f"{f['rule_id']} v{f['rule_version']}"), ("Status", STATUS_LABELS[f["status"]]),
                       ("Severity", SEVERITY_LABELS[f["severity"]]), ("Confidence", f["confidence"].title()),
                       ("Affected component", f["affected_component"]),
                       ("Verification", verif[-1]["notes"] if verif else "-")]),
                 Spacer(1, 2 * mm), _p(f["description"], b.body)]
        story.append(KeepTogether(block))

    def per_finding(n: int, render):
        section(n)
        if not confirmed:
            story.append(_p("No confirmed findings.", b.body))
        for f in confirmed:
            story.append(Paragraph(f"F-{f['id']}: {escape(f['title'])}", b.h3))
            render(f)

    def ev(f):
        rows = [["Type", "Reference", "Summary"]]
        for e in f["evidence"][:10]:
            d = e["data"]
            detail = e["summary"]
            for k in ("masked_value", "api", "data", "text"):
                if d.get(k):
                    detail += f" | {k}: {str(d[k])[:160]}"
            if d.get("location") and str(d["location"]) not in detail:
                detail += f" | location: {d['location']}"
            rows.append([e["kind"], e["source_ref"][:60], detail])
        story.append(b.table(rows, [22 * mm, 45 * mm, 103 * mm]))
    per_finding(11, ev)
    per_finding(12, lambda f: story.append(_p(f["impact"], b.body)))
    per_finding(13, lambda f: story.append(b.kv([
        ("Final severity", SEVERITY_LABELS[f["severity"]]),
        ("Rule-suggested severity", SEVERITY_LABELS[f["suggested_severity"]]),
        ("Reviewed by tester", "yes" if f["severity_reviewed"] else "no"),
        ("Rationale", f["severity_rationale"])])))
    section(14)
    story.append(b.table([["ID", "Affected component", "File"]] +
                         [[f"F-{f['id']}", f["affected_component"],
                           next((x["original_name"] for x in data["files"] if x["id"] == f["file_id"]), "dynamic evidence")]
                          for f in confirmed] if confirmed else [["-", "No confirmed findings", "-"]],
                         [15 * mm, 115 * mm, 40 * mm]))
    section(15)
    story.append(b.table([["ID", "MASVS control", "Control name"]] +
                         [[f"F-{f['id']}", m["masvs_id"], m["masvs_name"]] for f in confirmed for m in f["mappings"]]
                         or [["-", "-", "No mapping recorded"]], [15 * mm, 40 * mm, 115 * mm]))
    section(16)
    story.append(b.table([["ID", "MASTG test", "Test name"]] +
                         [[f"F-{f['id']}", m["mastg_id"] or "No reliable mapping",
                           m["mastg_name"] or "No MASTG test case is mapped for this rule"]
                          for f in confirmed for m in f["mappings"]]
                         or [["-", "-", "No mapping recorded"]], [15 * mm, 40 * mm, 115 * mm]))

    def rem(f):
        story.append(_p(f["remediation"], b.body))
        notes = [h for h in f["history"] if h["action"] in ("remediation_note", "marked_remediated")]
        for h in notes:
            story.append(_p(f"{h['created_at']} - {h['notes']}", b.small))
    per_finding(17, rem)
    section(18)
    retests = [(f, r) for f in confirmed for r in f["retests"]]
    story.append(b.table([["ID", "Re-tested", "Result", "Notes"]] +
                         [[f"F-{f['id']}", r["retested_at"], "Fixed" if r["result"] == "fixed" else "Not Fixed",
                           r["notes"]] for f, r in retests] if retests else [["-", "-", "-", "No re-tests recorded"]],
                         [15 * mm, 40 * mm, 22 * mm, 93 * mm]))

    section(19)
    open_items = [f for f in confirmed if not (f["status"] == "retested" and f["retest_result"] == "fixed")]
    story.append(_p(
        (f"{len(open_items)} confirmed finding(s) remain open ("
         f"{sum(1 for f in open_items if f['severity'] == 'high')} High). Prioritise High findings, then Medium. "
         if open_items else "All confirmed findings were re-tested as fixed. ") +
        "Static signals that were not confirmed by the tester are not reported as vulnerabilities. "
        "Results reflect the stored evidence at the time of report generation.", b.body))
    section(20)
    for ref in REFERENCES:
        story.append(_p("- " + ref, b.small))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(out_path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=18 * mm,
                            title=f"Security assessment - {project['name']}", author="Assessment Manager")
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    raw = out_path.read_bytes()
    return {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "findings": len(confirmed)}


def generate_report(repo, arepo, reports_dir: Path | None, project_id: int, report_store=None) -> dict[str, Any]:
    """Build the PDF and record its metadata.

    ``report_store`` decides where the PDF lives: local mode writes it under ``reports_dir``;
    cloud mode writes it to a temporary file, uploads it to private Cloud Storage and removes
    the temporary copy. Report metadata is stored only after the PDF is safely published.
    """
    data = gather(repo, arepo, project_id)
    if data["project"] is None:
        raise LookupError("Project not found.")
    if report_store is None:
        from app.services.storage import LocalReportStore
        report_store = LocalReportStore(Path(reports_dir))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    filename = f"assessment-{project_id}-{stamp}.pdf"
    with report_store.output_path(project_id, filename) as out:
        meta = build_pdf(data, out)
        report_store.publish(project_id, filename, out, meta["sha256"])
    rid = arepo.add_report(project_id, filename, meta["sha256"], meta["size"], meta["findings"])
    return {"id": rid, "filename": filename, "path": out, **meta}
