"""Phase 7: central rule evaluation, de-duplication and persistence."""
from app.rules import AnalysisTarget, CandidateFinding, EvaluationContext
from app.rules.registry import RuleRegistry, default_registry
from app.services.rule_engine import evaluate_rules
from tests.apk_builder import build_apk, default_manifest
from tests.conftest import REAL_APK, make_project, upload
from tests.helpers import apk_target, by_rule, findings, run_static, setup_assessment


def test_engine_creates_only_candidates(client):
    pid, _ = setup_assessment(client, build_apk(default_manifest(app_attrs={"debuggable": True, "allowBackup": True})))
    run_static(client, pid)
    items = findings(client, pid)
    assert items and all(f["status"] == "candidate" for f in items)
    assert by_rule(items, "DEBUGGABLE") and by_rule(items, "BACKUP_ENABLED")
    assert findings(client, pid, "verified") == []


def test_rerun_is_deduplicated_and_deterministic(client):
    pid, _ = setup_assessment(client)
    run_static(client, pid)
    first = findings(client, pid)
    run_static(client, pid)
    second = findings(client, pid)
    assert [f["id"] for f in first] == [f["id"] for f in second]
    summary = client.get(f"/projects/{pid}/rule-runs/latest").json()["summary"]
    assert summary["created"] == 0 and summary["duplicates"] == len(first)


def test_false_positive_is_not_recreated(client):
    pid, _ = setup_assessment(client)
    run_static(client, pid)
    f = findings(client, pid)[0]
    client.post(f"/projects/{pid}/findings/{f['id']}/false-positive", data={"notes": "Expected behaviour"})
    run_static(client, pid)
    same = [x for x in findings(client, pid) if x["fingerprint"] == f["fingerprint"]]
    assert len(same) == 1 and same[0]["status"] == "false_positive"


def test_finding_preserves_version_confidence_component_evidence_mapping(client):
    pid, _ = setup_assessment(client)
    run_static(client, pid)
    f = by_rule(findings(client, pid), "EXPORTED_COMPONENT")[0]
    d = client.get(f"/projects/{pid}/findings/{f['id']}/json").json()
    assert d["rule_version"] == default_registry().get("EXPORTED_COMPONENT").version
    assert d["confidence"] in ("high", "medium", "low") and d["confidence_rationale"]
    assert d["affected_component"].startswith("com.example.demo.")
    assert d["evidence"] and d["evidence"][0]["kind"] == "manifest"
    assert d["mappings"] and d["mappings"][0]["masvs_id"] == "MASVS-PLATFORM-1"
    assert d["history"][0]["action"] == "created"


def test_missing_evidence_fails_gracefully(client):
    pid = make_project(client)
    run_static(client, pid)  # no files at all
    summary = client.get(f"/projects/{pid}/rule-runs/latest").json()["summary"]
    assert summary["created"] == 0 and summary["errors"] == {}
    assert "DEBUGGABLE" in summary["skipped"] and "HARDCODED_SECRET" in summary["skipped"]


def test_corrupted_stored_apk_does_not_crash_static_analysis(client, settings):
    pid, fid = setup_assessment(client)
    (stored,) = [p for p in settings.upload_dir.rglob("*.apk")]
    stored.write_bytes(b"corrupted after upload")
    r = client.post(f"/projects/{pid}/static-analysis", follow_redirects=False)
    assert r.status_code == 303 and "could%20not%20be%20analysed" in r.headers["location"]
    assert client.get(f"/projects/{pid}/assessment").status_code == 200


def test_source_file_uploads_are_analysed(client):
    pid = make_project(client)
    upload(client, pid, "Crypto.java",
           b'package com.lab; class Crypto { void e() throws Exception { Cipher.getInstance("DES"); } }')
    run_static(client, pid)
    assert by_rule(findings(client, pid), "WEAK_CIPHER_ALGORITHM")


def test_faulty_rule_is_isolated(tmp_path):
    reg = default_registry()

    def broken(rule, ctx):
        raise RuntimeError("boom")
        yield  # pragma: no cover

    custom = RuleRegistry([*reg.all()], reg.catalog_version, reg.owasp_source)
    custom.rules["DEBUGGABLE"] = type(reg.get("DEBUGGABLE"))(**{**reg.get("DEBUGGABLE").__dict__, "evaluate": broken})
    ctx = EvaluationContext(1, [apk_target(tmp_path, build_apk(default_manifest(app_attrs={"allowBackup": True})))])
    result = evaluate_rules(ctx, custom)
    assert "DEBUGGABLE" in result["errors"] and "BACKUP_ENABLED" in result["evaluated"]
    assert any(c.rule_id == "BACKUP_ENABLED" for c in result["candidates"])


def test_rules_cannot_emit_non_candidate_status(tmp_path):
    reg = default_registry()

    def sneaky(rule, ctx):
        f = rule.candidate(target_key="x", affected_component="c", discriminator="d", evidence=[],
                           confidence="high", confidence_rationale="r")
        f.status = "verified"
        yield f

    custom = RuleRegistry([*reg.all()], reg.catalog_version, reg.owasp_source)
    custom.rules["DEBUGGABLE"] = type(reg.get("DEBUGGABLE"))(**{**reg.get("DEBUGGABLE").__dict__, "evaluate": sneaky})
    ctx = EvaluationContext(1, [apk_target(tmp_path)])
    result = evaluate_rules(ctx, custom)
    assert "DEBUGGABLE" in result["errors"] and not any(c.rule_id == "DEBUGGABLE" for c in result["candidates"])


def test_fingerprint_is_independent_of_rule_version(tmp_path):
    rule = default_registry().get("DEBUGGABLE")
    a = rule.candidate(target_key="t", affected_component="c", discriminator="d", evidence=[], confidence="high",
                       confidence_rationale="r")
    b = CandidateFinding(**{**a.__dict__, "rule_version": "9.9.9"})
    assert a.fingerprint == b.fingerprint


def test_real_binary_eye_static_run(big_client):
    pid = make_project(big_client)
    upload(big_client, pid, REAL_APK.name, REAL_APK.read_bytes())
    run_static(big_client, pid)
    items = findings(big_client, pid)
    rules = {f["rule_id"] for f in items}
    assert rules == {"BACKUP_ENABLED", "CLEARTEXT_TRAFFIC", "EXPORTED_COMPONENT", "PERMISSION_REVIEW", "WEAK_HASH"}
    assert all(f["status"] == "candidate" for f in items)
    assert not by_rule(items, "DEBUGGABLE") and not by_rule(items, "HARDCODED_SECRET")
