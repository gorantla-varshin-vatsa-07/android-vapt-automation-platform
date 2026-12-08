"""Rule registry (versioned, data-driven) and OWASP MASVS/MASTG mapping."""
import json
import re

import pytest

from app.rules.base import SEVERITIES
from app.rules.registry import RULES_DIR, RuleRegistry, RuleRegistryError, default_registry, load_owasp_registry

REQUIRED = ["DEBUGGABLE", "BACKUP_ENABLED", "CLEARTEXT_TRAFFIC", "EXPORTED_COMPONENT", "PERMISSION_REVIEW",
            "HARDCODED_SECRET", "WEAK_CIPHER_ALGORITHM", "ECB_MODE", "WEAK_HASH", "STATIC_IV",
            "HARDCODED_CRYPTO_KEY", "INSECURE_CRYPTO_CONFIG", "WEBVIEW_JAVASCRIPT_INTERFACE", "WEBVIEW_FILE_ACCESS",
            "WEBVIEW_INSECURE_SETTINGS", "SENSITIVE_DATA_IN_LOGS", "SENSITIVE_DATA_IN_LOCAL_STORAGE"]


def test_all_rules_registered_with_metadata():
    reg = default_registry()
    assert [r.id for r in reg.all()] == REQUIRED
    for r in reg.all():
        assert re.fullmatch(r"\d+\.\d+\.\d+", r.version)
        assert r.title and r.description and r.impact and r.remediation and r.confidence_logic
        assert r.evidence_requirements and callable(r.evaluate)
        assert r.default_severity in ("high", "medium", "low")
        assert any(r.owasp.values()), r.id


def test_severity_scale_has_no_critical():
    assert SEVERITIES == ("high", "medium", "low")
    catalog = json.loads((RULES_DIR / "catalog.json").read_text())
    assert "critical" not in json.dumps(catalog).lower()


def test_every_mapping_id_exists_and_is_consistent():
    owasp = load_owasp_registry()
    for r in default_registry().all():
        for key, maps in r.owasp.items():
            for m in maps:
                assert m.masvs_id in owasp["masvs"] and m.masvs_name == owasp["masvs"][m.masvs_id]
                if m.mastg_id:
                    assert re.fullmatch(r"MASTG-TEST-\d{4}", m.mastg_id)
                    assert owasp["mastg"][m.mastg_id]["masvs"] == m.masvs_id
                    assert m.mastg_name == owasp["mastg"][m.mastg_id]["name"]


def test_unreliable_mapping_is_left_empty_not_invented():
    (m,) = default_registry().get("HARDCODED_SECRET").mappings()
    assert m.masvs_id == "MASVS-STORAGE-1" and m.mastg_id is None and m.mastg_name is None


def test_mapping_keys_select_specific_tests():
    r = default_registry().get("EXPORTED_COMPONENT")
    assert {k: r.mappings(k)[0].mastg_id for k in ("activity", "service", "receiver", "provider")} == {
        "activity": "MASTG-TEST-0364", "service": "MASTG-TEST-0365", "receiver": "MASTG-TEST-0366",
        "provider": "MASTG-TEST-0355"}
    assert r.mappings("unknown-key") == r.mappings()  # falls back to default


def _write(tmp_path, mutate):
    catalog = json.loads((RULES_DIR / "catalog.json").read_text())
    mutate(catalog)
    p = tmp_path / "catalog.json"
    p.write_text(json.dumps(catalog))
    return p


@pytest.mark.parametrize("mutate,message", [
    (lambda c: c["rules"][0].update(owasp={"default": [{"masvs": "MASVS-FAKE-9", "mastg": None}]}), "unknown MASVS"),
    (lambda c: c["rules"][0].update(owasp={"default": [{"masvs": "MASVS-RESILIENCE-4", "mastg": "MASTG-TEST-9999"}]}),
     "unknown MASTG"),
    (lambda c: c["rules"][0].update(owasp={"default": [{"masvs": "MASVS-STORAGE-1", "mastg": "MASTG-TEST-0226"}]}),
     "belongs to"),
    (lambda c: c["rules"][0].update(default_severity="critical"), "default severity"),
    (lambda c: c["rules"][0].update(version="1.0"), "version"),
    (lambda c: c["rules"].append(dict(c["rules"][0])), "Duplicate"),
    (lambda c: c["rules"][0].update(id="NO_EVALUATOR"), "no evaluator"),
    (lambda c: c["rules"][0].update(remediation=""), "remediation"),
])
def test_registry_validation(tmp_path, mutate, message):
    with pytest.raises(RuleRegistryError, match=message):
        RuleRegistry.from_files(_write(tmp_path, mutate))
