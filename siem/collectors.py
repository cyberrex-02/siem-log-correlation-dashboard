"""Log collectors: ingestion pipeline, UDP syslog receiver, and file tailer/replay."""

from __future__ import annotations

from pathlib import Path
import socketserver
import threading
import time
from typing import Callable, Iterable

from siem.correlation import CorrelationEngine
from siem.models import Alert, NormalizedEvent
from siem.parsers import parse_log_line
from siem.storage import SIEMStorage


class IngestionPipeline:
    """Thread-safe pipeline that parses raw logs, stores events, and runs correlation."""

    def __init__(self, storage: SIEMStorage, engine: CorrelationEngine) -> None:
        self.storage = storage
        self.engine = engine
        self._lock = threading.Lock()

    def ingest_line(self, raw_line: str, source_hint: str | None = None) -> tuple[NormalizedEvent | None, list[Alert]]:
        """Parse, store, and correlate a single raw log line."""
        event = parse_log_line(raw_line, source_hint=source_hint)
        if event is None:
            return None, []
        return self.ingest_event(event)

    def ingest_event(self, event: NormalizedEvent) -> tuple[NormalizedEvent, list[Alert]]:
        """Store a NormalizedEvent and evaluate correlation rules."""
        with self._lock:
            self.storage.insert_event(event)
            alerts = self.engine.process_event(event)
            for alert in alerts:
                self.storage.upsert_alert(alert)
        return event, alerts

    def ingest_batch(
        self, lines: Iterable[str], source_hint: str | None = None
    ) -> dict[str, int]:
        """Ingest multiple log lines and return ingestion/alert counts."""
        events_ingested = 0
        alerts_triggered = 0
        for line in lines:
            if not line or not line.strip():
                continue
            ev, alerts = self.ingest_line(line, source_hint=source_hint)
            if ev is not None:
                events_ingested += 1
                alerts_triggered += len(alerts)
        return {
            "events_ingested": events_ingested,
            "alerts_triggered": alerts_triggered,
        }

    def ingest_file(self, file_path: str | Path, source_hint: str | None = None) -> dict[str, int]:
        """Replay all lines from a log file into the SIEM pipeline."""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Log file not found: {path}")

        inferred_hint = source_hint
        if inferred_hint is None:
            name = path.name.lower()
            if "auth" in name or "ssh" in name:
                inferred_hint = "auth"
            elif "nginx" in name or "apache" in name or "access" in name:
                inferred_hint = "web"
            elif "fw" in name or "ufw" in name or "firewall" in name:
                inferred_hint = "firewall"
            elif "win" in name or "sysmon" in name:
                inferred_hint = "windows"

        with path.open("r", encoding="utf-8", errors="replace") as fh:
            return self.ingest_batch(fh, source_hint=inferred_hint)

    def ingest_directory(self, directory: str | Path) -> dict[str, int]:
        """Replay all .log and .jsonl files inside a directory."""
        dir_path = Path(directory)
        total_events = 0
        total_alerts = 0
        for file_path in sorted(dir_path.iterdir()):
            if file_path.is_file() and file_path.suffix.lower() in {".log", ".jsonl", ".txt"}:
                stats = self.ingest_file(file_path)
                total_events += stats["events_ingested"]
                total_alerts += stats["alerts_triggered"]
        return {"events_ingested": total_events, "alerts_triggered": total_alerts}


class _SyslogUDPHandler(socketserver.BaseRequestHandler):
    """UDP handler forwarding received syslog datagrams into the pipeline."""

    def handle(self) -> None:
        data = self.request[0]
        if not data:
            return
        text = data.decode("utf-8", errors="replace").strip()
        callback: Callable[[str], None] = self.server.on_log_line  # type: ignore[attr-defined]
        for line in text.splitlines():
            if line.strip():
                callback(line)


class _ThreadedUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True
    daemon_threads = True


class SyslogUDPCollector:
    """Background UDP Syslog collector (RFC 3164 / RFC 5424 compatible)."""

    def __init__(self, pipeline: IngestionPipeline, host: str = "127.0.0.1", port: int = 5514) -> None:
        self.pipeline = pipeline
        self.host = host
        self.port = port
        self._server: _ThreadedUDPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None:
            return self.port
        return int(self._server.server_address[1])

    def start(self) -> None:
        if self._server is not None:
            return
        self._server = _ThreadedUDPServer((self.host, self.port), _SyslogUDPHandler)
        self._server.on_log_line = lambda line: self.pipeline.ingest_line(line)  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True, name="syslog-udp")
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None


class LogFileTailer:
    """Polls one or more log files and ingests newly appended lines."""

    def __init__(
        self,
        pipeline: IngestionPipeline,
        watch_paths: list[tuple[Path, str | None]],
        poll_interval: float = 0.5,
    ) -> None:
        self.pipeline = pipeline
        self.watch_paths = watch_paths
        self.poll_interval = poll_interval
        self._offsets: dict[Path, int] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self, seek_to_end: bool = True) -> None:
        if self._thread is not None:
            return
        for path, _ in self.watch_paths:
            if path.exists() and seek_to_end:
                self._offsets[path] = path.stat().st_size
            else:
                self._offsets[path] = 0
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="log-tailer")
        self._thread.start()

    def _run(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(self.poll_interval)

    def poll_once(self) -> int:
        count = 0
        for path, hint in self.watch_paths:
            if not path.exists():
                continue
            size = path.stat().st_size
            last_offset = self._offsets.get(path, 0)
            if size < last_offset:
                last_offset = 0  # File rotated/truncated
            if size > last_offset:
                with path.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(last_offset)
                    new_data = fh.read()
                    self._offsets[path] = fh.tell()
                for line in new_data.splitlines():
                    if line.strip():
                        self.pipeline.ingest_line(line, source_hint=hint)
                        count += 1
        return count

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
