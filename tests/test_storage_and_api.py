"""Integration tests for SQLite storage and REST API endpoints."""

from email.message import Message
import io
import json
from pathlib import Path

from siem.collectors import IngestionPipeline
from siem.correlation import CorrelationEngine
from siem.server import SIEMRequestHandler
from siem.storage import SIEMStorage


ROOT = Path(__file__).resolve().parent.parent
RULES_PATH = ROOT / "config" / "rules" / "default_rules.yaml"
WEB_DIR = ROOT / "web"


class _DummyServer:
    def __init__(self, storage: SIEMStorage, pipeline: IngestionPipeline, web_dir: Path) -> None:
        self.storage = storage
        self.pipeline = pipeline
        self.web_dir = web_dir.resolve()


class _TestableHandler(SIEMRequestHandler):
    """In-memory adapter for SIEMRequestHandler without opening network sockets."""

    def __init__(self, server: _DummyServer, method: str, path: str, body: dict | None = None) -> None:
        self.server = server  # type: ignore[assignment]
        self.path = path
        self.command = method
        raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
        self.rfile = io.BytesIO(raw_body)
        self.wfile = io.BytesIO()
        self.headers = Message()
        if raw_body:
            self.headers["Content-Length"] = str(len(raw_body))
        self.status_code = 0
        self.resp_headers: dict[str, str] = {}

    def send_response(self, code: int, message: str | None = None) -> None:
        self.status_code = int(code)

    def send_header(self, keyword: str, value: str) -> None:
        self.resp_headers[keyword] = value

    def end_headers(self) -> None:
        return

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self.status_code = int(code)


def _dispatch(server: _DummyServer, method: str, path: str, body: dict | None = None) -> tuple[int, bytes]:
    handler = _TestableHandler(server, method, path, body)
    getattr(handler, f"do_{method}")()
    return handler.status_code, handler.wfile.getvalue()


def _dispatch_json(server: _DummyServer, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    status, raw = _dispatch(server, method, path, body)
    return status, json.loads(raw.decode("utf-8"))


def test_storage_and_rest_api_lifecycle(tmp_path):
    storage = SIEMStorage(tmp_path / "test_siem.db")
    engine = CorrelationEngine.from_yaml(RULES_PATH)
    pipeline = IngestionPipeline(storage=storage, engine=engine)
    srv = _DummyServer(storage=storage, pipeline=pipeline, web_dir=WEB_DIR)

    try:
        status, health = _dispatch_json(srv, "GET", "/api/health")
        assert status == 200
        assert health["status"] == "ok"
        assert health["rules_loaded"] >= 10

        # Ingest raw log via /api/ingest
        status, ingested = _dispatch_json(
            srv,
            "POST",
            "/api/ingest",
            {
                "source_hint": "web",
                "logs": [
                    '203.0.113.77 - - [14/Dec/2026:10:00:00 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
                ],
            },
        )
        assert status == 202
        assert ingested["events_ingested"] == 1
        assert ingested["alerts_triggered"] >= 1

        # Trigger simulation via /api/simulate
        status, sim = _dispatch_json(srv, "POST", "/api/simulate", {"scenario": "ssh_compromise"})
        assert status == 200
        assert sim["events_ingested"] == 9
        assert sim["alerts_triggered"] >= 3

        # Query alerts & verify triage update
        status, alerts_res = _dispatch_json(srv, "GET", "/api/alerts")
        assert status == 200
        assert alerts_res["total"] >= 4
        alert_id = alerts_res["items"][0]["alert_id"]

        status, detail = _dispatch_json(srv, "GET", f"/api/alerts/{alert_id}")
        assert status == 200
        assert len(detail["evidence_events"]) >= 1

        status, patched = _dispatch_json(
            srv,
            "PATCH",
            f"/api/alerts/{alert_id}",
            {"status": "INVESTIGATING", "analyst_notes": "Contained host"},
        )
        assert status == 200
        assert patched["status"] == "INVESTIGATING"
        assert patched["analyst_notes"] == "Contained host"

        # Invalid status rejected cleanly
        status, err = _dispatch_json(srv, "PATCH", f"/api/alerts/{alert_id}", {"status": "INVALID_STATE"})
        assert status == 400
        assert "Invalid alert status" in err["error"]

        # Query stats & logs & rules
        status, stats = _dispatch_json(srv, "GET", "/api/stats")
        assert status == 200
        assert stats["total_events"] == 10
        assert stats["open_alerts"] >= 4

        status, logs_res = _dispatch_json(srv, "GET", "/api/logs?source=linux_auth")
        assert status == 200
        assert logs_res["total"] == 9

        status, rules_res = _dispatch_json(srv, "GET", "/api/rules")
        assert status == 200
        assert rules_res["total"] >= 10

        # Static dashboard HTML served
        status, html_bytes = _dispatch(srv, "GET", "/")
        assert status == 200
        assert b"SentinelPulse" in html_bytes
    finally:
        storage.close()
