import http.client
import json
import shutil
import tempfile
import threading
import unittest
from pathlib import Path

from guardianfx.server import GuardianService, Server


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = Path(tempfile.mkdtemp(prefix="guardianfx-test-"))
        cls.service = GuardianService(cls.home)
        cls.password = cls.service.users.bootstrap_password
        cls.server = Server(("127.0.0.1", 0), cls.service)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        shutil.rmtree(cls.home, ignore_errors=True)

    def request(self, method, path, body=None, token=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        connection.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        status = response.status
        response_headers = dict(response.getheaders())
        connection.close()
        payload = json.loads(raw) if raw and response_headers.get("Content-Type", "").startswith("application/json") else raw
        return status, payload, response_headers

    def login(self, password=None, email="admin@guardianfx.local"):
        status, payload, _ = self.request("POST", "/api/auth/login",
                                          {"email": email, "password": password or self.password})
        self.assertEqual(status, 200, payload)
        return payload["accessToken"]

    def test_health_is_public(self):
        status, payload, _ = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "ok")

    def test_login_and_me(self):
        token = self.login()
        status, payload, _ = self.request("GET", "/api/auth/me", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["role"], "superadmin")
        self.assertTrue(payload["mustChangePassword"])

    def test_bad_password_is_401(self):
        status, payload, _ = self.request("POST", "/api/auth/login",
                                          {"email": "admin@guardianfx.local", "password": "wrong-password"})
        self.assertEqual(status, 401)
        self.assertEqual(payload["error"]["code"], "invalid_credentials")

    def test_api_without_token_is_401(self):
        status, payload, _ = self.request("GET", "/api/status")
        self.assertEqual(status, 401)
        self.assertEqual(payload["error"]["code"], "auth_required")

    def test_user_role_cannot_read_audit(self):
        self.service.users.create("user@example.com", "Plain User", "user", "UserPassw0rd!")
        token = self.login("UserPassw0rd!", "user@example.com")
        status, payload, _ = self.request("GET", "/api/audit", token=token)
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"]["code"], "forbidden")

    def test_user_role_cannot_start_a_scan(self):
        self.service.users.create("user2@example.com", "Plain User", "user", "UserPassw0rd!")
        token = self.login("UserPassw0rd!", "user2@example.com")
        status, payload, _ = self.request("POST", "/api/lan/scan", {}, token=token)
        self.assertEqual(status, 403)

    def test_admin_can_read_status(self):
        token = self.login()
        status, payload, _ = self.request("GET", "/api/status", token=token)
        self.assertEqual(status, 200)
        for key in ("version", "deviceCount", "workforce", "threats", "audit"):
            self.assertIn(key, payload)

    def test_workforce_requires_consent_before_install(self):
        token = self.login()
        status, workforce, _ = self.request("GET", "/api/workforce", token=token)
        self.assertEqual(status, 200)
        self.assertTrue(workforce["requiresConsent"])
        status, payload, _ = self.request("POST", "/api/workforce/install/guardian-core", {}, token=token)
        self.assertEqual(status, 428)
        self.assertEqual(payload["error"]["code"], "consent_required")

    def test_threats_status_is_honest_when_empty(self):
        token = self.login()
        status, payload, _ = self.request("GET", "/api/threats/status", token=token)
        self.assertEqual(status, 200)
        self.assertFalse(payload["available"])
        self.assertIn("Sync", payload["message"])

    def test_plugin_list_and_invoke(self):
        token = self.login()
        status, payload, _ = self.request("GET", "/api/plugins", token=token)
        self.assertEqual(status, 200)
        ids = {plugin["id"] for plugin in payload["plugins"]}
        self.assertIn("lan-patrol", ids)
        status, result, _ = self.request(
            "POST", "/api/plugins/lan-patrol/invoke",
            {"action": "digest", "payload": {"devices": [], "findings": []}}, token=token,
        )
        self.assertEqual(status, 200, result)
        self.assertEqual(result["result"]["deviceCount"], 0)

    def test_audit_records_and_verifies(self):
        token = self.login()
        status, payload, _ = self.request("GET", "/api/audit/verify", token=token)
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        self.assertGreaterEqual(payload["checked"], 1)
        status, listing, _ = self.request("GET", "/api/audit?limit=5", token=token)
        self.assertEqual(status, 200)
        self.assertTrue(listing["records"])

    def test_static_ui_served_with_security_headers(self):
        status, payload, headers = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"GuardianFX", payload)
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_malformed_json_is_400(self):
        token = self.login()
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("POST", "/api/guardian/run", body="{broken",
                           headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        response = connection.getresponse()
        payload = json.loads(response.read())
        connection.close()
        self.assertEqual(response.status, 400)
        self.assertEqual(payload["error"]["code"], "bad_json")

    def test_unknown_route_is_404(self):
        token = self.login()
        status, payload, _ = self.request("GET", "/api/does-not-exist", token=token)
        self.assertEqual(status, 404)

    def test_guardian_run_returns_deterministic_fallback(self):
        token = self.login()
        status, payload, _ = self.request("POST", "/api/guardian/run",
                                          {"task": "report_writing", "context": {"devices": []}}, token=token)
        self.assertEqual(status, 200)
        self.assertFalse(payload["usedAi"])
        self.assertIn("permission", payload["reason"])


if __name__ == "__main__":
    unittest.main()
