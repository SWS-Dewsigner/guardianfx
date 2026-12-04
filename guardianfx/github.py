"""Minimal GitHub REST client built on urllib.

Used by three features that must talk to a real repository:

* cloud sync pushes an encrypted-nothing-but-private snapshot to a private repo,
* the plugin registry reads ``registry.json`` and plugin sources,
* the updater reads ``update.json`` and the release archive.

Only the endpoints those features need are implemented. Reads work without a
token (public repositories); every write needs one. Tokens are read from the
environment and are never written to disk or into a log line.
"""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_API = "https://api.github.com"
SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class GitHubError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def repo_slug(value: str | None) -> tuple[str, str] | None:
    """Parse ``owner/repo``; returns None for empty or malformed input."""
    text = (value or "").strip().strip("/")
    if not SLUG_RE.match(text):
        return None
    owner, repo = text.split("/", 1)
    return owner, repo


class GitHub:
    def __init__(self, token: str | None = None, api: str | None = None, timeout: float = 30.0) -> None:
        self.token = token or os.environ.get("GUARDIANFX_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
        self.api = (api or os.environ.get("GUARDIANFX_GITHUB_API") or DEFAULT_API).rstrip("/")
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.token)

    # -- transport -------------------------------------------------------
    def request(self, method: str, path: str, body: dict | None = None) -> dict:
        url = f"{self.api}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "GuardianFX/1",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = response.read()
                return json.loads(payload.decode("utf-8")) if payload else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")
            raise GitHubError(exc.code, self._explain(exc, detail, method, path)) from exc
        except urllib.error.URLError as exc:
            raise GitHubError(
                0,
                f"Could not reach GitHub at {self.api}: {exc.reason}. Check the network connection "
                "or set GUARDIANFX_GITHUB_API to a reachable endpoint.",
            ) from exc
        except TimeoutError as exc:
            raise GitHubError(0, f"GitHub did not answer within {self.timeout:g}s ({method} {path}).") from exc

    def _explain(self, exc: urllib.error.HTTPError, detail: str, method: str, path: str) -> str:
        message = ""
        try:
            message = str(json.loads(detail).get("message", ""))
        except (ValueError, AttributeError):
            message = detail.strip()[:200]
        if exc.code == 401:
            return (
                "GitHub rejected the token (401). Create a fine-grained token with Contents: read/write "
                "for the target repository and set GUARDIANFX_GITHUB_TOKEN."
            )
        if exc.code == 403 and "rate limit" in message.lower():
            reset = exc.headers.get("x-ratelimit-reset", "")
            return (
                f"GitHub rate limit reached while reading {path}. Authenticate with GUARDIANFX_GITHUB_TOKEN "
                f"or wait until {reset or 'the limit resets'}."
            )
        if exc.code == 403:
            return f"GitHub refused {method} {path}: {message or 'the token lacks the required scope'}"
        if exc.code == 404:
            return (
                f"GitHub returned 404 for {method} {path}. The repository, path or ref does not exist, "
                "or the token cannot see it."
            )
        if exc.code == 409:
            return f"{path} changed while it was being written (409). Re-read it and retry."
        return f"GitHub returned {exc.code} for {method} {path}: {message or detail.strip()[:200]}"

    def _contents_path(self, owner: str, repo: str, path: str) -> str:
        quoted = urllib.parse.quote(path.strip("/"), safe="/")
        return f"/repos/{owner}/{repo}/contents/{quoted}"

    def _require_token(self, action: str) -> None:
        if not self.configured:
            raise GitHubError(
                401,
                f"{action} needs a GitHub token. Set GUARDIANFX_GITHUB_TOKEN to a fine-grained token "
                "with Contents: read/write on the target repository.",
            )

    # -- endpoints -------------------------------------------------------
    def user(self) -> dict:
        return self.request("GET", "/user")

    def repository(self, owner: str, repo: str) -> dict:
        return self.request("GET", f"/repos/{owner}/{repo}")

    def create_repository(self, name: str, private: bool = True, description: str = "") -> dict:
        self._require_token("Creating a repository")
        return self.request("POST", "/user/repos", {"name": name, "private": private, "description": description})

    def contents(self, owner: str, repo: str, path: str, ref: str | None = None) -> tuple[bytes, str]:
        """Read one file. Returns ``(bytes, blob_sha)``."""
        suffix = f"?ref={urllib.parse.quote(ref)}" if ref else ""
        payload = self.request("GET", self._contents_path(owner, repo, path) + suffix)
        if isinstance(payload, list):
            raise GitHubError(400, f"{path} is a directory in {owner}/{repo}; list it and pick a file")
        if payload.get("type") not in (None, "file"):
            raise GitHubError(400, f"{path} in {owner}/{repo} is a {payload.get('type')}, not a file")
        if payload.get("encoding") == "base64" and payload.get("content") is not None:
            raw = base64.b64decode("".join(str(payload["content"]).split()))
        elif payload.get("download_url"):
            request = urllib.request.Request(payload["download_url"], headers={"User-Agent": "GuardianFX/1"})
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        else:
            raise GitHubError(502, f"{path} in {owner}/{repo} has no readable content")
        return raw, str(payload.get("sha", ""))

    def directory(self, owner: str, repo: str, path: str = "", ref: str | None = None) -> list[dict]:
        suffix = f"?ref={urllib.parse.quote(ref)}" if ref else ""
        quoted = urllib.parse.quote(path.strip("/"), safe="/")
        payload = self.request("GET", f"/repos/{owner}/{repo}/contents/{quoted}{suffix}")
        if not isinstance(payload, list):
            raise GitHubError(400, f"{path} in {owner}/{repo} is a file, not a directory")
        return payload

    def put(self, owner: str, repo: str, path: str, data: bytes, message: str,
            sha: str | None = None, branch: str | None = None) -> dict:
        self._require_token(f"Writing {path}")
        body: dict = {
            "message": message,
            "content": base64.b64encode(data).decode("ascii"),
        }
        if sha:
            body["sha"] = sha
        if branch:
            body["branch"] = branch
        return self.request("PUT", self._contents_path(owner, repo, path), body)

    def put_text(self, owner: str, repo: str, path: str, text: str, message: str,
                 sha: str | None = None, branch: str | None = None) -> dict:
        return self.put(owner, repo, path, text.encode("utf-8"), message, sha=sha, branch=branch)

    def delete(self, owner: str, repo: str, path: str, message: str, sha: str, branch: str | None = None) -> dict:
        self._require_token(f"Deleting {path}")
        body: dict = {"message": message, "sha": sha}
        if branch:
            body["branch"] = branch
        return self.request("DELETE", self._contents_path(owner, repo, path), body)
