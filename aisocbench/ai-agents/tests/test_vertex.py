import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from analyst import Problem, ServiceAccountToken, Settings, provider

TOKEN = "test-credential-for-local-service-contract"
SNAPSHOT = {"partial": True, "records": [{"id": 1, "title": "Sign-in", "kind": "alert", "detail": "x"}]}
ANSWER = {"type": "observation", "assessment": "Sign-in observed.", "records": [1], "uncertainty": "none",
          "investigation": {"whatHappened": "a", "targetedAsset": "b", "technique": "c", "impact": "d",
                            "affectedAssets": []}, "recommendations": []}


def key_file(directory, **overrides):
    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    info = {"type": "service_account", "client_email": "soc@example-project.iam.gserviceaccount.com",
            "private_key": pem, "private_key_id": "k1", "token_uri": "https://oauth2.googleapis.com/token",
            **overrides}
    path = Path(directory) / "sa.json"
    path.write_text(json.dumps(info), encoding="utf8")
    return str(path)


class Response:
    def __init__(self, body):
        self.body = json.dumps(body).encode()

    def read(self, _limit=None):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Opener:
    def __init__(self):
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        if request.full_url == "https://oauth2.googleapis.com/token":
            return Response({"access_token": "ya29.test-access", "expires_in": 3600})
        return Response({"choices": [{"message": {"content": json.dumps(ANSWER)}}],
                         "usage": {"prompt_tokens": 11, "completion_tokens": 7}})


class VertexSettingsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def env(self, **extra):
        return {"SOC_AGENT_TOKEN": TOKEN, "SOC_AI_PROVIDER": "vertex", "SOC_AI_MODEL": "google/gemini-2.5-flash",
                "GOOGLE_CLOUD_PROJECT": "example-project", "GOOGLE_APPLICATION_CREDENTIALS": key_file(self.dir.name),
                **extra}

    def test_builds_regional_and_global_endpoints(self):
        regional = Settings.load(self.env(GOOGLE_CLOUD_LOCATION="us-central1"))
        self.assertEqual(regional.endpoint, "https://us-central1-aiplatform.googleapis.com/v1/projects/example-project/"
                                            "locations/us-central1/endpoints/openapi/chat/completions")
        self.assertTrue(regional.configured)
        self.assertEqual(regional.key, "")
        glob = Settings.load(self.env())
        self.assertTrue(glob.endpoint.startswith("https://aiplatform.googleapis.com/v1/projects/example-project/"
                                                 "locations/global/"))

    def test_rejects_invalid_configuration(self):
        for bad in ({"GOOGLE_CLOUD_PROJECT": "Bad_Project"}, {"GOOGLE_CLOUD_LOCATION": "us central"},
                    {"SOC_AI_PROVIDER": "anthropic"}):
            with self.assertRaises(ValueError):
                Settings.load(self.env(**bad))
        with self.assertRaises(ValueError):
            ServiceAccountToken(key_file(self.dir.name, token_uri="https://evil.example/token"))
        with self.assertRaises(ValueError):
            ServiceAccountToken(key_file(self.dir.name, type="authorized_user"))

    def test_unconfigured_without_credentials(self):
        settings = Settings.load(self.env(GOOGLE_APPLICATION_CREDENTIALS=""))
        self.assertFalse(settings.configured)

    def test_mints_caches_and_sends_access_token(self):
        settings = Settings.load(self.env(GOOGLE_CLOUD_LOCATION="us-central1"))
        opener = Opener()
        with patch("analyst.build_opener", return_value=opener):
            answer, usage = provider(settings, "google/gemini-2.5-flash", "triage", SNAPSHOT)
            provider(settings, "google/gemini-2.5-flash", "triage", SNAPSHOT)
        self.assertEqual(answer["assessment"], "Sign-in observed.")
        self.assertEqual(usage, (11, 7))
        token_calls = [r for r in opener.requests if r.full_url.endswith("/token")]
        self.assertEqual(len(token_calls), 1)
        grant = parse_qs(token_calls[0].data.decode())
        self.assertEqual(grant["grant_type"], ["urn:ietf:params:oauth:grant-type:jwt-bearer"])
        model_calls = [r for r in opener.requests if not r.full_url.endswith("/token")]
        self.assertTrue(all(r.get_header("Authorization") == "Bearer ya29.test-access" for r in model_calls))

    def test_token_rejection_maps_to_credential_problem(self):
        settings = Settings.load(self.env())

        class Denied:
            def open(self, request, timeout=None):
                raise HTTPError(request.full_url, 400, "invalid_grant", {}, None)

        with patch("analyst.build_opener", return_value=Denied()):
            with self.assertRaises(Problem) as caught:
                settings.bearer()
        self.assertEqual((caught.exception.status, caught.exception.code), (424, "provider_credentials"))

    def test_retries_rate_limit_then_succeeds(self):
        settings = Settings.load(self.env())

        class Limited(Opener):
            def __init__(self):
                super().__init__()
                self.limited = 0

            def open(self, request, timeout=None):
                if not request.full_url.endswith("/token") and self.limited < 1:
                    self.limited += 1
                    self.requests.append(request)
                    raise HTTPError(request.full_url, 429, "rate limited", {"Retry-After": "0"}, None)
                return super().open(request, timeout)

        opener = Limited()
        with patch("analyst.build_opener", return_value=opener), patch("analyst.time.sleep") as sleep:
            answer, _ = provider(settings, "google/gemini-2.5-flash", "deep", SNAPSHOT)
        self.assertEqual(answer["assessment"], "Sign-in observed.")
        self.assertEqual(len([r for r in opener.requests if not r.full_url.endswith("/token")]), 2)
        sleep.assert_called_once()

    def test_persistent_rate_limit_is_bounded_and_unavailable(self):
        settings = Settings.load(self.env())

        class AlwaysLimited(Opener):
            def open(self, request, timeout=None):
                if request.full_url.endswith("/token"):
                    return super().open(request, timeout)
                self.requests.append(request)
                raise HTTPError(request.full_url, 503, "busy", {}, None)

        opener = AlwaysLimited()
        with patch("analyst.build_opener", return_value=opener), patch("analyst.time.sleep"):
            with self.assertRaises(Problem) as caught:
                provider(settings, "google/gemini-2.5-flash", "triage", SNAPSHOT)
        self.assertEqual(caught.exception.code, "provider_unavailable")
        self.assertEqual(len(opener.requests) - 1, 3, "one attempt plus two bounded retries")

    def test_provider_401_mints_fresh_token_once(self):
        settings = Settings.load(self.env())

        class Expired(Opener):
            def __init__(self):
                super().__init__()
                self.tokens = 0

            def open(self, request, timeout=None):
                if request.full_url.endswith("/token"):
                    self.tokens += 1
                    self.requests.append(request)
                    return Response({"access_token": f"ya29.t{self.tokens}", "expires_in": 3600})
                self.requests.append(request)
                if request.get_header("Authorization") == "Bearer ya29.t1":
                    raise HTTPError(request.full_url, 401, "expired", {}, None)
                return Response({"choices": [{"message": {"content": json.dumps(ANSWER)}}], "usage": {}})

        opener = Expired()
        with patch("analyst.build_opener", return_value=opener):
            answer, _ = provider(settings, "google/gemini-2.5-flash", "triage", SNAPSHOT)
        self.assertEqual(answer["assessment"], "Sign-in observed.")
        self.assertEqual(opener.tokens, 2)


if __name__ == "__main__":
    unittest.main()
