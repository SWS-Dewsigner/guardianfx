"""A local HTTP stand-in for the GitHub REST API.

The distribution features talk to GitHub over real HTTP, so the tests exercise
the real client, URL encoding and status handling against a loopback server
instead of monkeypatching urllib. The subset implemented here is exactly what
cloud sync, the plugin registry and the updater use: repository metadata,
contents read/write/delete, directory listing and repository creation.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse


class FakeGitHub:
    def __init__(self, private: bool = True, owner: str = "demo", repo: str = "guardianfx") -> None:
        self.private = private
        self.owner = owner
        self.repo = repo
        self.files: dict[str, bytes] = {}
        self.requests: list[tuple[str, str]] = []
        self.commits: list[str] = []
        self.created: list[dict] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def blob_sha(data: bytes) -> str:
        return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()

    def seed(self, path: str, data: bytes | str) -> None:
        self.files[path.strip("/")] = data.encode("utf-8") if isinstance(data, str) else data

    def repo_info(self) -> dict:
        return {
            "private": self.private,
            "default_branch": "main",
            "full_name": f"{self.owner}/{self.repo}",
        }

    # -- lifecycle -------------------------------------------------------
    def start(self) -> str:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args) -> None:
                return

            def _send(self, status: int, payload: dict | list) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _parts(self) -> list[str]:
                return [unquote(piece) for piece in urlparse(self.path).path.strip("/").split("/")]

            def _body(self) -> dict:
                length = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(length) or b"{}")

            def do_GET(self) -> None:
                parts = self._parts()
                outer.requests.append(("GET", "/".join(parts)))
                if parts == ["user"]:
                    return self._send(200, {"login": outer.owner})
                if len(parts) == 3 and parts[0] == "repos":
                    return self._send(200, outer.repo_info())
                if len(parts) >= 4 and parts[0] == "repos" and parts[3] == "contents":
                    return self._contents("/".join(parts[4:]))
                return self._send(404, {"message": "Not Found"})

            def _contents(self, relative: str) -> None:
                if relative in outer.files:
                    data = outer.files[relative]
                    return self._send(200, {
                        "type": "file",
                        "encoding": "base64",
                        "content": base64.b64encode(data).decode("ascii"),
                        "sha": outer.blob_sha(data),
                        "path": relative,
                        "size": len(data),
                    })
                prefix = f"{relative}/" if relative else ""
                children: dict[str, dict] = {}
                for name in outer.files:
                    if not name.startswith(prefix):
                        continue
                    rest = name[len(prefix):]
                    head = rest.split("/", 1)[0]
                    is_file = "/" not in rest
                    children.setdefault(head, {
                        "name": head,
                        "path": prefix + head,
                        "type": "file" if is_file else "dir",
                        "sha": outer.blob_sha(outer.files[name]) if is_file else "",
                    })
                if children:
                    return self._send(200, list(children.values()))
                return self._send(404, {"message": "Not Found"})

            def do_PUT(self) -> None:
                parts = self._parts()
                outer.requests.append(("PUT", "/".join(parts)))
                if not self.headers.get("Authorization"):
                    return self._send(401, {"message": "Requires authentication"})
                if len(parts) < 5 or parts[0] != "repos" or parts[3] != "contents":
                    return self._send(404, {"message": "Not Found"})
                relative = "/".join(parts[4:])
                body = self._body()
                existing = outer.files.get(relative)
                expected = outer.blob_sha(existing) if existing is not None else None
                if body.get("sha") != expected:
                    return self._send(409, {"message": "sha does not match"})
                data = base64.b64decode(body.get("content", ""))
                outer.files[relative] = data
                outer.commits.append(str(body.get("message", "")))
                return self._send(200 if existing is not None else 201, {
                    "content": {"sha": outer.blob_sha(data), "path": relative},
                    "commit": {"sha": hashlib.sha1(f"{relative}:{len(outer.commits)}".encode()).hexdigest()},
                })

            def do_DELETE(self) -> None:
                parts = self._parts()
                outer.requests.append(("DELETE", "/".join(parts)))
                if not self.headers.get("Authorization"):
                    return self._send(401, {"message": "Requires authentication"})
                relative = "/".join(parts[4:])
                body = self._body()
                existing = outer.files.get(relative)
                if existing is None:
                    return self._send(404, {"message": "Not Found"})
                if body.get("sha") != outer.blob_sha(existing):
                    return self._send(409, {"message": "sha does not match"})
                del outer.files[relative]
                return self._send(200, {"commit": {"sha": "deleted"}})

            def do_POST(self) -> None:
                parts = self._parts()
                outer.requests.append(("POST", "/".join(parts)))
                if parts == ["user", "repos"]:
                    if not self.headers.get("Authorization"):
                        return self._send(401, {"message": "Requires authentication"})
                    body = self._body()
                    outer.created.append(body)
                    return self._send(201, {"name": body.get("name"), "private": body.get("private", False)})
                return self._send(404, {"message": "Not Found"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://127.0.0.1:{self._server.server_port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
