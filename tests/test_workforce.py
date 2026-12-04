import tempfile
import unittest
from pathlib import Path

from guardianfx.security import ApiError
from guardianfx.workforce import CATALOG, Guardian, OllamaClient, Workforce, heuristic_analysis


class FakeOllama:
    def __init__(self, models=None, fail=False):
        self.base_url = "fake://ollama"
        self.models = models or []
        self.fail = fail
        self.calls = []

    def tags(self):
        if self.fail:
            raise RuntimeError("Ollama is not reachable at fake://ollama (connection refused). Start Ollama, then refresh.")
        return self.models

    def generate(self, model, prompt, system, timeout=180.0):
        self.calls.append(model)
        if self.fail:
            raise RuntimeError("model crashed")
        return f"analysis from {model}"


def installed(tag="qwen3:8b"):
    return [{"name": tag, "size": 5_200_000_000, "family": "qwen3", "parameters": "8B", "quantization": "Q4_K_M"}]


class WorkforceTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / "workforce.json"

    def tearDown(self):
        self.folder.cleanup()

    def test_consent_is_required_before_install(self):
        workforce = Workforce(self.path, FakeOllama(installed("qwen3:8b")))
        self.assertTrue(workforce.requires_consent())
        with self.assertRaises(ApiError) as caught:
            workforce.install("guardian-core", "tester")
        self.assertEqual(caught.exception.status, 428)

    def test_consent_is_recorded_and_persisted(self):
        workforce = Workforce(self.path, FakeOllama())
        consent = workforce.grant_consent("tester", ["guardian-core"])
        self.assertTrue(consent["granted"])
        self.assertFalse(workforce.requires_consent())
        reloaded = Workforce(self.path, FakeOllama())
        self.assertFalse(reloaded.requires_consent())
        self.assertEqual(reloaded.consent["accepted"], ["guardian-core"])

    def test_unknown_model_in_consent_is_refused(self):
        workforce = Workforce(self.path, FakeOllama())
        with self.assertRaises(ApiError):
            workforce.grant_consent("tester", ["not-a-model"])

    def test_status_marks_installed_and_routes(self):
        workforce = Workforce(self.path, FakeOllama(installed("qwen3:8b")))
        workforce.grant_consent("tester")
        status = workforce.status()
        core = next(model for model in status["catalog"] if model["id"] == "guardian-core")
        self.assertTrue(core["installed"])
        self.assertEqual(status["assignments"]["remediation_plan"]["modelId"], "guardian-core")
        self.assertFalse(status["assignments"]["rule_authoring"]["ready"])

    def test_unknown_model_id_raises_404_with_the_list(self):
        workforce = Workforce(self.path, FakeOllama())
        with self.assertRaises(ApiError) as caught:
            workforce.install("nope", "tester")
        self.assertEqual(caught.exception.status, 404)
        self.assertIn("guardian-core", caught.exception.message)

    def test_assignment_override_wins_and_can_be_cleared(self):
        both = installed("qwen3:4b") + installed("qwen3:8b")
        workforce = Workforce(self.path, FakeOllama(both))
        # Default for this task is the first catalogue entry that covers it.
        self.assertEqual(workforce.status()["assignments"]["device_identification"]["modelId"], "guardian-core")
        workforce.assign("device_identification", "guardian-light")
        self.assertEqual(workforce.status()["assignments"]["device_identification"]["modelId"], "guardian-light")
        workforce.assign("device_identification", None)
        self.assertEqual(workforce.status()["assignments"]["device_identification"]["modelId"], "guardian-core")

    def test_install_already_present_does_no_work(self):
        workforce = Workforce(self.path, FakeOllama(installed("qwen3:8b")))
        workforce.grant_consent("tester")
        job = workforce.install("guardian-core", "tester")
        self.assertEqual(job["state"], "already-installed")


class GuardianTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / "workforce.json"

    def tearDown(self):
        self.folder.cleanup()

    def test_no_consent_falls_back_without_ai(self):
        guardian = Guardian(Workforce(self.path, FakeOllama(installed())))
        result = guardian.run("report_writing", {"devices": [{"riskScore": 50}], "gateway": "192.168.0.1"})
        self.assertFalse(result["usedAi"])
        self.assertIn("permission", result["reason"])
        self.assertTrue(result["estimated"])

    def test_installed_model_is_used(self):
        client = FakeOllama(installed("qwen3:8b"))
        workforce = Workforce(self.path, client)
        workforce.grant_consent("tester")
        result = Guardian(workforce).run("report_writing", {"devices": []})
        self.assertTrue(result["usedAi"])
        self.assertEqual(result["model"]["tag"], "qwen3:8b")
        self.assertEqual(client.calls, ["qwen3:8b"])
        self.assertFalse(result["estimated"])

    def test_generate_failure_falls_back_with_the_reason(self):
        client = FakeOllama(installed("qwen3:8b"), fail=True)
        workforce = Workforce(self.path, client)
        workforce.grant_consent("tester")
        result = Guardian(workforce).run("report_writing", {"devices": []})
        self.assertFalse(result["usedAi"])
        self.assertIn("not reachable", result["reason"])

    def test_unknown_task_is_400(self):
        guardian = Guardian(Workforce(self.path, FakeOllama()))
        with self.assertRaises(ApiError) as caught:
            guardian.run("take_over_world", {})
        self.assertEqual(caught.exception.status, 400)


class HeuristicTests(unittest.TestCase):
    def test_triage_orders_by_severity_and_names_next_action(self):
        findings = [
            {"severity": "low", "title": "Printer", "ip": "10.0.0.2", "recommendation": "isolate printer"},
            {"severity": "critical", "title": "Telnet", "ip": "10.0.0.3", "recommendation": "disable telnet"},
        ]
        result = heuristic_analysis("vulnerability_triage", {"findings": findings})
        self.assertIn("1. [CRITICAL] Telnet", result["text"])
        self.assertIn("Next action: disable telnet", result["text"])

    def test_device_guess_uses_ports_not_guesswork(self):
        result = heuristic_analysis("device_identification", {"ip": "10.0.0.9", "vendor": "Axis", "hostname": "cam", "openPorts": [554]})
        self.assertEqual(result["structured"]["guess"], "a camera or video device")

    def test_unknown_task_says_so(self):
        result = heuristic_analysis("nonsense", {})
        self.assertIn("no deterministic analyser", result["text"])


if __name__ == "__main__":
    unittest.main()
