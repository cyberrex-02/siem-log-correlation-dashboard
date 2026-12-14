"""Threaded HTTP REST API and SOC Dashboard static server."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from siem.collectors import IngestionPipeline
from siem.simulator import run_simulation
from siem.storage import SIEMStorage


MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
}


class SIEMHTTPServer(ThreadingHTTPServer):
    """HTTP server carrying references to storage, pipeline, and web assets."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        storage: SIEMStorage,
        pipeline: IngestionPipeline,
        web_dir: Path,
    ) -> None:
        self.storage = storage
        self.pipeline = pipeline
        self.web_dir = web_dir.resolve()
        super().__init__(server_address, SIEMRequestHandler)


class SIEMRequestHandler(BaseHTTPRequestHandler):
    """REST API + static SOC dashboard request handler."""

    server: SIEMHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress noisy per-request stderr logs during tests and normal operation
        return

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok", "rules_loaded": len(self.server.pipeline.engine.rules)})
            return

        if path == "/api/stats":
            self._send_json(HTTPStatus.OK, self.server.storage.get_dashboard_stats())
            return

        if path == "/api/rules":
            rules = [r.to_dict() for r in self.server.pipeline.engine.rules]
            self._send_json(HTTPStatus.OK, {"total": len(rules), "items": rules})
            return

        if path == "/api/logs":
            limit = min(int(qs.get("limit", ["100"])[0]), 500)
            offset = max(int(qs.get("offset", ["0"])[0]), 0)
            res = self.server.storage.query_events(
                source=qs.get("source", [None])[0],
                severity=qs.get("severity", [None])[0],
                src_ip=qs.get("src_ip", [None])[0],
                host=qs.get("host", [None])[0],
                search=qs.get("q", [None])[0],
                limit=limit,
                offset=offset,
            )
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/alerts":
            limit = min(int(qs.get("limit", ["100"])[0]), 500)
            offset = max(int(qs.get("offset", ["0"])[0]), 0)
            res = self.server.storage.query_alerts(
                status=qs.get("status", [None])[0],
                severity=qs.get("severity", [None])[0],
                rule_id=qs.get("rule_id", [None])[0],
                search=qs.get("q", [None])[0],
                limit=limit,
                offset=offset,
            )
            self._send_json(HTTPStatus.OK, res)
            return

        if path.startswith("/api/alerts/"):
            alert_id = path.split("/api/alerts/", 1)[1].strip("/")
            alert = self.server.storage.get_alert_with_evidence(alert_id)
            if alert is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Alert not found"})
                return
            self._send_json(HTTPStatus.OK, alert)
            return

        self._serve_static(path)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            body = self._read_json_body()
        except (json.JSONDecodeError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON payload: {exc}"})
            return

        if path == "/api/ingest":
            source_hint = body.get("source_hint")
            logs = body.get("logs")
            if isinstance(logs, str):
                lines = [logs]
            elif isinstance(logs, list):
                lines = [json.dumps(item) if isinstance(item, dict) else str(item) for item in logs]
            elif "log" in body:
                item = body["log"]
                lines = [json.dumps(item) if isinstance(item, dict) else str(item)]
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Provide 'logs' (list/string) or 'log'"})
                return

            result = self.server.pipeline.ingest_batch(lines, source_hint=source_hint)
            self._send_json(HTTPStatus.ACCEPTED, result)
            return

        if path == "/api/simulate":
            scenario = str(body.get("scenario", "all"))
            try:
                result = run_simulation(self.server.pipeline, scenario=scenario)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, result)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

    def do_PATCH(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if not path.startswith("/api/alerts/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})
            return

        alert_id = path.split("/api/alerts/", 1)[1].strip("/")
        try:
            body = self._read_json_body()
        except (json.JSONDecodeError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON payload: {exc}"})
            return

        try:
            updated = self.server.storage.update_alert(
                alert_id,
                status=body.get("status"),
                analyst_notes=body.get("analyst_notes"),
            )
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if updated is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Alert not found"})
            return
        self._send_json(HTTPStatus.OK, updated)

    def _serve_static(self, req_path: str) -> None:
        rel = "index.html" if req_path in {"", "/"} else req_path.lstrip("/")
        target = (self.server.web_dir / rel).resolve()
        if not str(target).startswith(str(self.server.web_dir)) or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return

        mime = MIME_TYPES.get(target.suffix.lower(), "application/octet-stream")
        content = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)
