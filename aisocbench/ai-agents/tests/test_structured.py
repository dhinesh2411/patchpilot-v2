import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyst import Settings, analyze, provider

TOKEN = "test-credential-for-local-service-contract"
CONFIG = Settings.load({"SOC_AGENT_TOKEN": TOKEN, "SOC_AI_MODEL": "model", "SOC_OLLAMA_URL": "http://127.0.0.1:11434"})
RECORDS = [{"seq": i + 1, "title": "LSASS read", "kind": "alert" if i < 12 else "context_historical", "detail": f"record {i}"}
           for i in range(20)]
BODY = {"model": "model", "role": "deep", "context": {"records": RECORDS}}
BASE = {"type": "observation", "assessment": "LSASS memory was read.", "records": [1], "uncertainty": "No logon data."}


class StructuredOutputTests(unittest.TestCase):
    def test_stage_roles_return_disposition_and_cited_analyses(self):
        answer = {**BASE,
                  "disposition": {"assessment": "True Positive", "confidence": 92, "justification": "Clear dump"},
                  "findingSummary": "Credential dumping on FIN-WS-042.", "description": "Longer text token=abc123secret",
                  "analyses": [
                      {"key": "historical", "status": "completed", "confidence": 0.5, "justification": "One match",
                       "details": [{"text": "Similar case", "records": [13]}, {"text": "Uncited", "records": []},
                                   {"text": "Bad cite", "records": [99]}]},
                      {"key": "historical", "status": "completed", "confidence": 1, "justification": "dup", "details": []},
                      {"key": "vulnerability", "status": "completed", "confidence": 0.9, "justification": "none",
                       "details": [{"text": "invented", "records": []}]},
                      {"key": "unknown", "status": "completed", "confidence": 1, "justification": "x", "details": []},
                  ],
                  "recommendations": [{"priority": "high", "category": "containment", "actionType": "isolate_host",
                                       "target": "FIN-WS-042", "rationale": "Stop spread",
                                       "howTo": "Contain the host. Bearer abcdefghijklmnopqrstuvwxyz", "highImpactContainment": True}]}
        result = analyze(CONFIG, BODY, lambda *a: (answer, (1, 2)))
        self.assertEqual(result["disposition"], {"assessment": "true_positive", "confidence": 0.92, "justification": "Clear dump"})
        self.assertNotIn("abc123secret", result["description"])
        keys = [a["key"] for a in result["analyses"]]
        self.assertEqual(keys, ["historical", "vulnerability"])
        hist, vuln = result["analyses"]
        self.assertEqual(hist["status"], "completed")
        self.assertEqual(hist["details"], [{"text": "Similar case", "recordIds": [13]}])
        self.assertEqual(vuln["status"], "skipped", "a section with no cited support is skipped")
        self.assertIsNone(vuln["confidence"])
        self.assertIn("[redacted]", result["recommendations"][0]["howTo"])

    def test_missing_or_invalid_structure_degrades_without_failing(self):
        answer = {**BASE, "disposition": {"assessment": "malicious", "confidence": "high"}, "analyses": "nope"}
        result = analyze(CONFIG, BODY, lambda *a: (answer, None))
        self.assertIsNone(result["disposition"])
        self.assertEqual(result["analyses"], [])
        self.assertEqual(result["findingSummary"], "")

    def test_non_stage_roles_keep_the_compact_shape(self):
        result = analyze(CONFIG, {**BODY, "role": "assistant"}, lambda *a: (BASE, None))
        self.assertNotIn("disposition", result)
        self.assertNotIn("analyses", result)

    def test_schema_requests_analyses_only_for_stage_roles(self):
        sent = []

        class Resp:
            def __init__(self, body):
                self.body = body
            def read(self, _n=None):
                return self.body
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        class Opener:
            def open(self, req, timeout=None):
                sent.append(json.loads(req.data))
                return Resp(json.dumps({"message": {"content": json.dumps(BASE)}}).encode())

        snap = {"records": [{"id": 1, "kind": "alert", "title": "t", "detail": "d", "observedAt": None}], "severity": 3,
                "request": "", "partial": False, "priorAssessments": "null"}
        with patch("analyst.build_opener", return_value=Opener()):
            provider(CONFIG, "model", "advanced", snap)
            provider(CONFIG, "model", "intel", snap)
        stage, intel = sent[0]["format"], sent[1]["format"]
        self.assertIn("analyses", stage["required"])
        self.assertIn("howTo", stage["properties"]["recommendations"]["items"]["required"])
        self.assertNotIn("analyses", intel["properties"])
        self.assertNotIn("howTo", intel["properties"]["recommendations"]["items"]["properties"])

    def test_free_form_fallback_shape_is_normalised(self):
        answer = {**BASE, "disposition": "true_positive", "confidence": 0.95, "justification": "Dump plus C2",
                  "analyses": {"historical": {"state": "completed", "confidence": 0.8, "justification": "Prior case",
                                              "details": ["Prior cradle on the host [Ref: 13]", "No citation here"]}},
                  "recommendations": [{"howTo": "Isolate the host FIN-WS-042 from the network. Then verify.",
                                       "rationale": "Stops spread"}]}
        result = analyze(CONFIG, BODY, lambda *a: (answer, None))
        self.assertEqual(result["disposition"]["assessment"], "true_positive")
        self.assertEqual(result["disposition"]["confidence"], 0.95)
        self.assertEqual(result["analyses"][0]["details"], [{"text": "Prior cradle on the host", "recordIds": [13]}])
        self.assertEqual(result["recommendations"][0]["actionType"], "Isolate the host FIN-WS-042 from the network")


if __name__ == "__main__":
    unittest.main()
