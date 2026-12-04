import http.client
import json
import os
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from guardianfx.server import GuardianService, Server
from tests.fake_github import FakeGitHub


class DistributionApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = FakeGitHub(private=True)
        cls.url = cls.api.start()
        cls.home = Path(tempfile.mkdtemp(prefix="guardianfx-api-"))
        cls.env = mock.patch.dict(os.environ, {
            "GUARDIANFX_GITHUB_API": cls.url,
            "GUARDIANFX_GITHUB_TOKEN": "test-token",
            "GUARDIANFX_SYNC_REPO": "demo/guardianfx",
            "GUARDIANFX_PLUGIN_REPO": "demo/guardianfx",
            "GUARDIANFX_UPDATE_REPO": "demo/guardianfx",
        })
        cls.env.start()
        try:
            cls.service = GuardianService(cls.home)
            cls.password = cls.service.users.bootstrap_password
            cls.server = Server(("127.0.0.1", 0), cls.service)
            cls.port = cls.server.server_address[1]
            cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
            cls.thread.start()
        except BaseException:
            cls.env.stop()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        cls.env.stop()
        cls.api.stop()
        shutil.rmtree(cls.home, ignore_errors=True)

    def request(self, method, path, body=None, token=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        connection.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        payload = json.loads(raw) if raw else None
        connection.close()
        return response.status, payload

    def login(self):
        status, payload = self.request("POST", "/api/auth/login",
                                       {"email": "admin@guardianfx.local", "password": self.password})
        self.assertEqual(status, 200, payload)
        return payload["accessToken"]

    def test_cloud_status_reports_configuration(self):
        token = self.login()
        status, payload = self.request("GET", "/api/cloud", token=token)
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["configured"])
        self.assertEqual(payload["repository"], "demo/guardianfx")
        self.assertTrue(payload["tokenPresent"])

    def test_registry_catalog_without_a_cache_is_actionable(self):
        token = self.login()
        status, payload = self.request("GET", "/api/cloud/registry", token=token)
        self.assertEqual(status, 200, payload)
        self.assertFalse(payload["verified"])
        self.assertIn("registry refresh", payload["error"])

    def test_registry_install_requires_an_id(self):
        token = self.login()
        status, payload = self.request("POST", "/api/cloud/registry/install", {}, token=token)
        self.assertEqual(status, 422)
        self.assertEqual(payload["error"]["code"], "validation")

    def test_update_check_reports_an_untrusted_channel(self):
        # The fake channel has no signed manifest, so the route must fail closed.
        token = self.login()
        status, payload = self.request("POST", "/api/cloud/update/check", {}, token=token)
        self.assertEqual(status, 502)
        self.assertEqual(payload["error"]["code"], "update_error")

    def test_cloud_routes_require_a_session(self):
        status, payload = self.request("GET", "/api/cloud")
        self.assertEqual(status, 401)
        self.assertEqual(payload["error"]["code"], "auth_required")


if __name__ == "__main__":
    unittest.main()
