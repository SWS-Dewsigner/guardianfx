"""The GuardianFX AI workforce.

GuardianFX is the orchestrator: it owns the task list, decides which installed
free model handles a task, and answers deterministically when no model is
available. Models are Ollama tags from the public library, so they run offline
after one download and need no key, account or subscription.

Consent is explicit and recorded. Nothing is downloaded before the operator
accepts the download list, and every pull reports the exact bytes Ollama moves.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

from .security import ApiError
from .util import atomic_write_json, human_bytes, now_iso, read_json

OLLAMA_URL = os.environ.get("GUARDIANFX_OLLAMA", "http://127.0.0.1:11434")

# Free, local, open-weight models. Sizes are Ollama's published downloads and
# are labelled "~" in the UI; the installed size is read from Ollama itself.
CATALOG: list[dict] = [
    {
        "id": "guardian-core",
        "tag": "qwen3:8b",
        "name": "Qwen3 8B",
        "publisher": "Alibaba Qwen",
        "license": "Apache-2.0",
        "estimatedBytes": 5_200_000_000,
        "tasks": ["device_identification", "remediation_plan", "report_writing"],
        "note": "General reasoning with tool use; the default GuardianFX worker.",
    },
    {
        "id": "guardian-light",
        "tag": "qwen3:4b",
        "name": "Qwen3 4B",
        "publisher": "Alibaba Qwen",
        "license": "Apache-2.0",
        "estimatedBytes": 2_600_000_000,
        "tasks": ["device_identification", "report_writing"],
        "note": "Smaller worker for low-RAM machines; covers device naming and reports.",
    },
    {
        "id": "guardian-triage",
        "tag": "deepseek-r1:8b",
        "name": "DeepSeek R1 Distill 8B",
        "publisher": "DeepSeek",
        "license": "MIT",
        "estimatedBytes": 4_900_000_000,
        "tasks": ["vulnerability_triage"],
        "note": "Step-by-step reasoning for ranking findings; slower, better triage.",
    },
    {
        "id": "guardian-code",
        "tag": "qwen2.5-coder:7b",
        "name": "Qwen2.5 Coder 7B",
        "publisher": "Alibaba Qwen",
        "license": "Apache-2.0",
        "estimatedBytes": 4_700_000_000,
        "tasks": ["rule_authoring"],
        "note": "Writes and repairs GuardianFX rule and plugin code.",
    },
    {
        "id": "guardian-embed",
        "tag": "nomic-embed-text",
        "name": "Nomic Embed Text",
        "publisher": "Nomic AI",
        "license": "Apache-2.0",
        "estimatedBytes": 274_000_000,
        "tasks": ["similarity"],
        "note": "Embeddings for grouping like findings without a cloud call.",
    },
]

TASKS: dict[str, dict] = {
    "device_identification": {
        "label": "Identify a device",
        "system": (
            "You are GuardianFX, the LAN Patrol analyst. Given a device record with "
            "MAC vendor, hostname and open ports, name the device type and explain "
            "the evidence. Answer in at most 120 words. Never invent a fact that is "
            "not in the record."
        ),
    },
    "vulnerability_triage": {
        "label": "Triage findings",
        "system": (
            "You are GuardianFX, a defensive security analyst. Rank the supplied "
            "LAN findings by risk to this household, name the single most urgent "
            "action, and state the evidence each ranking rests on. At most 180 words."
        ),
    },
    "remediation_plan": {
        "label": "Plan remediation",
        "system": (
            "You are GuardianFX. Produce a safe, ordered remediation plan for the "
            "supplied findings. Only recommend actions a home administrator can "
            "take without a subscription. Call out anything that could lock the "
            "user out of a device. At most 200 words."
        ),
    },
    "report_writing": {
        "label": "Write the report",
        "system": (
            "You are GuardianFX. Turn the supplied scan data into a short plain-"
            "English report: what is on the network and what is risky. Use only "
            "the facts supplied. Do not compare with earlier scans: this snapshot "
            "is all you have. At most 200 words."
        ),
    },
    "rule_authoring": {
        "label": "Author a rule",
        "system": (
            "You write GuardianFX declarative rules as JSON objects of the shape "
            '{"when": <event>, "if": [<condition>], "then": <action>}. Use only the '
            "documented fields. Return JSON only."
        ),
    },
    "similarity": {
        "label": "Group similar findings",
        "system": "You group security findings by root cause. Return the groups only.",
    },
}


def catalog_entry(model_id: str) -> dict:
    for entry in CATALOG:
        if entry["id"] == model_id:
            return entry
    raise ApiError(404, f"No workforce model with id '{model_id}'. Known ids: {', '.join(m['id'] for m in CATALOG)}", "model_unknown")


class OllamaClient:
    """Minimal Ollama HTTP client with honest errors."""

    def __init__(self, base_url: str = OLLAMA_URL, timeout: float = 2.5) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _request(self, path: str, payload: dict | None = None, timeout: float | None = None) -> urllib.request.Request:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "EchoCraft-GuardianFX/1.0"},
            method="POST" if data is not None else "GET",
        )
        return request

    def tags(self) -> list[dict]:
        try:
            with urllib.request.urlopen(self._request("/api/tags"), timeout=self.timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Ollama is not reachable at {self.base_url} ({exc.reason}). Start Ollama, then refresh.") from exc
        models = payload.get("models", [])
        return [
            {
                "name": item.get("name", ""),
                "size": int(item.get("size", 0)),
                "family": (item.get("details") or {}).get("family", ""),
                "parameters": (item.get("details") or {}).get("parameter_size", ""),
                "quantization": (item.get("details") or {}).get("quantization_level", ""),
            }
            for item in models
        ]

    def generate(self, model: str, prompt: str, system: str, timeout: float = 180.0) -> str:
        payload = {"model": model, "prompt": prompt, "system": system, "stream": False, "options": {"temperature": 0.2}}
        try:
            with urllib.request.urlopen(self._request("/api/generate", payload), timeout=timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise RuntimeError(f"Ollama rejected the request for '{model}' (HTTP {exc.code}): {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Ollama stopped responding while running '{model}' ({exc.reason}).") from exc
        text = (body.get("response") or "").strip()
        if not text:
            raise RuntimeError(f"Ollama returned an empty answer for '{model}'.")
        return text

    def pull(self, tag: str, on_progress: Callable[[dict], None] | None = None) -> dict:
        payload = {"model": tag, "stream": True}
        last: dict = {}
        with urllib.request.urlopen(self._request("/api/pull", payload), timeout=3600) as response:
            for raw in response:
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if "error" in event:
                    raise RuntimeError(f"Ollama could not pull '{tag}': {event['error']}")
                last = event
                if on_progress:
                    on_progress(event)
        return last


class Workforce:
    """Consent, installed-model inventory, routing and install jobs."""

    def __init__(self, state_path: Path, client: OllamaClient | None = None) -> None:
        self.state_path = Path(state_path)
        self.client = client or OllamaClient()
        self._lock = threading.RLock()
        self._jobs: dict[str, dict] = {}
        self._state = read_json(self.state_path, {"consent": None, "assignments": {}})
        if not isinstance(self._state, dict):
            raise ValueError(f"{self.state_path} must contain a JSON object")

    # -- consent ---------------------------------------------------------
    @property
    def consent(self) -> dict | None:
        return self._state.get("consent")

    def requires_consent(self) -> bool:
        consent = self.consent
        return not (isinstance(consent, dict) and consent.get("granted"))

    def grant_consent(self, actor: str, accepted: list[str] | None = None) -> dict:
        accepted_ids = accepted or [entry["id"] for entry in CATALOG]
        unknown = [model_id for model_id in accepted_ids if model_id not in {e["id"] for e in CATALOG}]
        if unknown:
            raise ApiError(400, f"Unknown workforce model(s): {', '.join(unknown)}", "model_unknown")
        consent = {
            "granted": True,
            "at": now_iso(),
            "actor": actor,
            "accepted": accepted_ids,
            "statement": "The operator allowed GuardianFX to download these free Ollama models for offline use.",
        }
        with self._lock:
            self._state["consent"] = consent
            self._save()
        return consent

    def revoke_consent(self, actor: str) -> dict:
        with self._lock:
            self._state["consent"] = {"granted": False, "at": now_iso(), "actor": actor, "accepted": []}
            self._save()
        return self._state["consent"]

    def _save(self) -> None:
        atomic_write_json(self.state_path, self._state)

    # -- inventory -------------------------------------------------------
    def installed(self) -> tuple[list[dict], str | None]:
        try:
            return self.client.tags(), None
        except RuntimeError as exc:
            return [], str(exc)

    def status(self) -> dict:
        models, error = self.installed()
        installed_tags = {model["name"] for model in models}
        catalog = []
        for entry in CATALOG:
            item = dict(entry)
            item["installed"] = entry["tag"] in installed_tags
            item["estimatedHuman"] = "~" + human_bytes(entry["estimatedBytes"])
            item["pulledBy"] = "Ollama" if item["installed"] else None
            catalog.append(item)
        assignments = {}
        for task, meta in TASKS.items():
            chosen = self.route_model(task, models)
            assignments[task] = {
                "task": task,
                "label": meta["label"],
                "modelId": chosen["id"] if chosen else None,
                "modelName": chosen["name"] if chosen else None,
                "tag": chosen["tag"] if chosen else None,
                "ready": bool(chosen),
            }
        return {
            "consent": self.consent,
            "requiresConsent": self.requires_consent(),
            "ollama": {"reachable": error is None, "endpoint": self.client.base_url, "error": error},
            "installed": models,
            "catalog": catalog,
            "assignments": assignments,
            "totalInstalledHuman": human_bytes(sum(m["size"] for m in models)),
            "tasks": [{"id": task, **meta} for task, meta in TASKS.items()],
        }

    # -- routing ---------------------------------------------------------
    def _override(self, task: str) -> str | None:
        value = (self._state.get("assignments") or {}).get(task)
        return value if isinstance(value, str) else None

    def assign(self, task: str, model_id: str | None) -> dict:
        if task not in TASKS:
            raise ApiError(400, f"Unknown task '{task}'. Tasks: {', '.join(TASKS)}", "task_unknown")
        with self._lock:
            assignments = dict(self._state.get("assignments") or {})
            if model_id is None:
                assignments.pop(task, None)
            else:
                catalog_entry(model_id)
                assignments[task] = model_id
            self._state["assignments"] = assignments
            self._save()
        return {"task": task, "modelId": model_id}

    def route_model(self, task: str, models: list[dict] | None = None) -> dict | None:
        """Pick an installed model for a task, or None when nothing is ready."""
        if models is None:
            models, _ = self.installed()
        installed_tags = {model["name"] for model in models}
        override = self._override(task)
        if override:
            entry = catalog_entry(override)
            if entry["tag"] in installed_tags:
                return entry
        for entry in CATALOG:
            if task in entry["tasks"] and entry["tag"] in installed_tags:
                return entry
        return None

    # -- installs --------------------------------------------------------
    def install(self, model_id: str, actor: str) -> dict:
        entry = catalog_entry(model_id)
        if self.requires_consent():
            raise ApiError(428, "GuardianFX needs permission before downloading models. Accept the workforce download list first.", "consent_required")
        models, error = self.installed()
        if error:
            raise ApiError(503, error, "ollama_unavailable")
        if entry["tag"] in {model["name"] for model in models}:
            return {"state": "already-installed", "modelId": model_id, "tag": entry["tag"]}

        job_id = f"pull-{int(time.time())}-{model_id}"
        job = {
            "id": job_id,
            "modelId": model_id,
            "tag": entry["tag"],
            "state": "running",
            "startedAt": now_iso(),
            "progress": 0,
            "completed": 0,
            "total": entry["estimatedBytes"],
            "totalHuman": "~" + human_bytes(entry["estimatedBytes"]),
            "status": "contacting Ollama",
            "error": None,
            "actor": actor,
        }
        with self._lock:
            self._jobs[job_id] = job

        def run() -> None:
            def on_event(event: dict) -> None:
                with self._lock:
                    if event.get("total"):
                        job["total"] = int(event["total"])
                        job["totalHuman"] = human_bytes(job["total"])
                    if event.get("completed"):
                        job["completed"] = int(event["completed"])
                    if job["total"]:
                        job["progress"] = round(100 * job["completed"] / job["total"], 1)
                    job["status"] = str(event.get("status") or job["status"])

            try:
                self.client.pull(entry["tag"], on_event)
                with self._lock:
                    job.update(state="done", progress=100, status="installed", finishedAt=now_iso(),
                               totalHuman=human_bytes(job["total"]))
            except Exception as exc:  # the job records the failure for the UI
                with self._lock:
                    job.update(state="failed", error=str(exc), finishedAt=now_iso())

        threading.Thread(target=run, name=f"pull-{model_id}", daemon=True).start()
        return job

    def job(self, job_id: str) -> dict:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            raise ApiError(404, f"No install job '{job_id}'", "job_unknown")
        return dict(job)

    def jobs(self) -> list[dict]:
        with self._lock:
            return [dict(job) for job in self._jobs.values()]


class Guardian:
    """GuardianFX itself: routes a task to a model, or answers deterministically."""

    def __init__(self, workforce: Workforce) -> None:
        self.workforce = workforce

    def _fallback(self, task: str, context: dict, reason: str) -> dict:
        analysis = heuristic_analysis(task, context)
        return {
            "task": task,
            "usedAi": False,
            "model": None,
            "reason": reason,
            "text": analysis["text"],
            "structured": analysis["structured"],
            "estimated": True,
            "at": now_iso(),
        }

    def run(self, task: str, context: dict) -> dict:
        if task not in TASKS:
            raise ApiError(400, f"Unknown task '{task}'. Tasks: {', '.join(TASKS)}", "task_unknown")
        if self.workforce.requires_consent():
            return self._fallback(task, context, "Model workforce permission has not been granted yet.")
        models, error = self.workforce.installed()
        if error:
            return self._fallback(task, context, error)
        entry = self.workforce.route_model(task, models)
        if entry is None:
            return self._fallback(task, context, "No installed model covers this task. Install a workforce model or run a pull.")
        prompt = f"Task: {TASKS[task]['label']}\nData: {json.dumps(context, indent=2, sort_keys=True)}"
        started = time.monotonic()
        try:
            text = self.workforce.client.generate(entry["tag"], prompt, TASKS[task]["system"])
        except RuntimeError as exc:
            return self._fallback(task, context, str(exc))
        return {
            "task": task,
            "usedAi": True,
            "model": {"id": entry["id"], "name": entry["name"], "tag": entry["tag"], "license": entry["license"]},
            "reason": None,
            "text": text,
            "structured": None,
            "estimated": False,
            "latencyMs": int((time.monotonic() - started) * 1000),
            "at": now_iso(),
        }


def heuristic_analysis(task: str, context: dict) -> dict:
    """Deterministic analysis used when no model is available.

    Every sentence here is derived from the supplied context; nothing is
    invented. The result is marked estimated because it is rule-based, not
    model output.
    """
    if task == "device_identification":
        vendor = context.get("vendor") or "an unknown vendor"
        ports = context.get("openPorts") or []
        hostname = context.get("hostname") or "no hostname"
        guess = "unknown device"
        if context.get("isGateway"):
            guess = "the network gateway/router"
        elif 554 in ports:
            guess = "a camera or video device"
        elif 9100 in ports:
            guess = "a printer"
        elif 62078 in ports:
            guess = "an iPhone"
        elif 445 in ports or 3389 in ports:
            guess = "a Windows computer or file server"
        elif 80 in ports or 443 in ports:
            guess = "a device with a web interface"
        text = (
            f"{hostname} at {context.get('ip', 'unknown address')} is made by {vendor}. "
            f"Open ports point to {guess}. Confidence is limited to what the scan saw; "
            "no credentials were used and no device was modified."
        )
        return {"text": text, "structured": {"guess": guess, "vendor": vendor, "ports": ports}}

    if task in {"vulnerability_triage", "remediation_plan"}:
        findings = context.get("findings") or []
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        ranked = sorted(findings, key=lambda item: order.get(str(item.get("severity", "info")).lower(), 5))
        lines = []
        for index, finding in enumerate(ranked[:6], start=1):
            lines.append(f"{index}. [{finding.get('severity', 'info').upper()}] {finding.get('title', 'finding')} on {finding.get('ip', 'unknown')}")
        text = "No model is installed, so this is the deterministic ranking.\n" + ("\n".join(lines) if lines else "No findings were supplied.")
        actions = [finding.get("recommendation") for finding in ranked if finding.get("recommendation")]
        if actions:
            text += "\nNext action: " + actions[0]
        return {"text": text, "structured": {"ranked": ranked[:20], "actions": actions[:10]}}

    if task == "report_writing":
        devices = context.get("devices") or []
        risky = [device for device in devices if int(device.get("riskScore", 0)) >= 25]
        text = (
            f"{len(devices)} devices answered on this network; {len(risky)} carry a high or critical finding. "
            f"Gateway: {context.get('gateway') or 'not identified'}. "
            "This summary is rule-based because no model is installed."
        )
        return {"text": text, "structured": {"deviceCount": len(devices), "riskyCount": len(risky)}}

    return {
        "text": "No model is installed and no deterministic analyser exists for this task.",
        "structured": {},
    }
