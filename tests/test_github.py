import unittest

from guardianfx.github import GitHub, GitHubError, repo_slug
from tests.fake_github import FakeGitHub


class RepoSlugTests(unittest.TestCase):
    def test_parses_owner_and_repo(self) -> None:
        self.assertEqual(repo_slug("SWS-Dewsigner/guardianfx"), ("SWS-Dewsigner", "guardianfx"))

    def test_handles_surrounding_slashes(self) -> None:
        self.assertEqual(repo_slug("/demo/repo/"), ("demo", "repo"))

    def test_rejects_empty_or_malformed(self) -> None:
        for value in ("", None, "just-a-name", "owner/repo/extra", "bad owner/repo"):
            self.assertIsNone(repo_slug(value), value)


class GitHubClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.api = FakeGitHub()
        self.url = self.api.start()
        self.client = GitHub(token="test-token", api=self.url)

    def tearDown(self) -> None:
        self.api.stop()

    def test_read_file_and_sha(self) -> None:
        self.api.seed("docs/readme.md", "# GuardianFX\n")
        data, sha = self.client.contents("demo", "guardianfx", "docs/readme.md")
        self.assertEqual(data, b"# GuardianFX\n")
        self.assertEqual(sha, FakeGitHub.blob_sha(data))

    def test_directory_listing_distinguishes_files_and_folders(self) -> None:
        self.api.seed("plugins/one/manifest.json", "{}")
        self.api.seed("plugins/one/plugin.py", "")
        entries = self.client.directory("demo", "guardianfx", "plugins/one")
        self.assertEqual({entry["name"] for entry in entries}, {"manifest.json", "plugin.py"})

    def test_write_then_update_uses_sha(self) -> None:
        created = self.client.put_text("demo", "guardianfx", "state.json", "{}", "add state")
        self.assertIn("commit", created)
        first_sha = self.api.blob_sha(self.api.files["state.json"])
        self.client.put_text("demo", "guardianfx", "state.json", '{"a":1}', "update", sha=first_sha)
        self.assertEqual(self.api.files["state.json"], b'{"a":1}')

    def test_stale_sha_reports_conflict(self) -> None:
        self.api.seed("state.json", "{}")
        with self.assertRaises(GitHubError) as caught:
            self.client.put_text("demo", "guardianfx", "state.json", "{}", "update", sha="0" * 40)
        self.assertEqual(caught.exception.status, 409)
        self.assertIn("retry", str(caught.exception))

    def test_missing_file_is_a_404_with_context(self) -> None:
        with self.assertRaises(GitHubError) as caught:
            self.client.contents("demo", "guardianfx", "absent.json")
        self.assertEqual(caught.exception.status, 404)
        self.assertIn("demo/guardianfx", str(caught.exception))

    def test_write_without_token_explains_the_variable(self) -> None:
        self.client.token = ""
        with self.assertRaises(GitHubError) as caught:
            self.client.put_text("demo", "guardianfx", "state.json", "{}", "add")
        self.assertEqual(caught.exception.status, 401)
        self.assertIn("GUARDIANFX_GITHUB_TOKEN", str(caught.exception))

    def test_create_repository(self) -> None:
        result = self.client.create_repository("guardianfx-sync", private=True, description="snapshots")
        self.assertEqual(result["name"], "guardianfx-sync")
        self.assertTrue(self.api.created[0]["private"])

    def test_repository_reports_private(self) -> None:
        self.assertTrue(self.client.repository("demo", "guardianfx")["private"])
        self.api.private = False
        self.assertFalse(self.client.repository("demo", "guardianfx")["private"])


if __name__ == "__main__":
    unittest.main()
