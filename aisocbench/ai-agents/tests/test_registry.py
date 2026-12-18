import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from registry import ROLES,MODEL_INSTRUCTIONS,view


class RegistryTest(unittest.TestCase):
    def test_roles_and_capabilities(self):
        self.assertEqual(len(set(x.key for x in ROLES)),13)
        self.assertEqual(set(MODEL_INSTRUCTIONS),{"triage","deep","advanced","intel","assistant"})
        # New worker roles must not become model roles (they have sensitive tool access).
        for key in ("threat_hunt","detection_engineering","correlation","risk_assessment"):
            self.assertEqual({r.runtime for r in ROLES if r.key==key},{"worker"})
        for model_enabled in [True,False]:
            catalog={r["key"]:r for r in view(model_enabled)}
            self.assertNotIn("remediation",catalog)
            self.assertEqual(catalog["triage"]["capability"],"model_configured" if model_enabled else "model_unconfigured")
            self.assertEqual(catalog["assistant"]["capability"],"model_configured" if model_enabled else "model_unconfigured")
            self.assertEqual(catalog["supervisor"]["runtime"],"worker")
