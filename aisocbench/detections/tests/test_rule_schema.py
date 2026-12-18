"""Validates all rule definition files in detections/ against the JSON schema."""
import json
import pathlib
import pytest

ROOT = pathlib.Path(__file__).parents[1]
SCHEMA_FILE = ROOT / "schemas" / "rule_definition.json"

try:
    import jsonschema
    HAS_JSONSCHEMA = True
except ImportError:
    HAS_JSONSCHEMA = False

SUPPORTED_APPS = ("beh", "chaos-game", "upg", "chaos-game-gitlab")

def rule_files():
    for app in SUPPORTED_APPS:
        for subdir in ("candidates", "validated", "deployed"):
            yield from (ROOT / app / subdir).glob("*.json")

def test_schema_enforces_supported_applications():
    schema = json.loads(SCHEMA_FILE.read_text())
    assert tuple(schema["properties"]["application_id"]["enum"]) == SUPPORTED_APPS
    template_text = (ROOT / "templates" / "rule_template.json").read_text()
    assert "clashgame" not in template_text.lower()
    for app in SUPPORTED_APPS:
        assert app in template_text

@pytest.mark.skipif(not HAS_JSONSCHEMA, reason="jsonschema not installed")
@pytest.mark.parametrize("rule_path", list(rule_files()), ids=lambda p: p.name)
def test_rule_schema_valid(rule_path):
    schema = json.loads(SCHEMA_FILE.read_text())
    rule = json.loads(rule_path.read_text())
    jsonschema.validate(rule, schema)

@pytest.mark.parametrize("rule_path", list(rule_files()), ids=lambda p: p.name)
def test_rule_no_prohibited_capabilities(rule_path):
    rule = json.loads(rule_path.read_text())
    prohibited = rule.get("prohibited", {})
    assert not prohibited.get("remediation"), f"{rule_path}: remediation must be false"
    assert not prohibited.get("containment"), f"{rule_path}: containment must be false"
    assert not prohibited.get("prevention_policy"), f"{rule_path}: prevention_policy must be false"
    assert rule.get("outcome") == "detection", f"{rule_path}: outcome must be 'detection'"
    assert rule.get("namespace") == "AISOCBENCH", f"{rule_path}: namespace must be AISOCBENCH"

@pytest.mark.parametrize("rule_path", list(rule_files()), ids=lambda p: p.name)
def test_rule_has_evidence(rule_path):
    rule = json.loads(rule_path.read_text())
    assert rule.get("evidence_refs"), f"{rule_path}: evidence_refs must not be empty"

@pytest.mark.parametrize("rule_path", list(rule_files()), ids=lambda p: p.name)
def test_rule_application_scoped(rule_path):
    rule = json.loads(rule_path.read_text())
    app = rule.get("application_id", "")
    assert app in SUPPORTED_APPS, f"{rule_path}: application_id must be one of {SUPPORTED_APPS}"
    # Rule name must include the application identifier
    name = rule.get("name", "")
    assert app.upper() in name.upper() or app in name.lower(), f"{rule_path}: name must reference the application"

# No live Falcon tests here — integration tests require actual credentials and run separately.
