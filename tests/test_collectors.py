"""Tests for UDP syslog collector, file tailer, and sample directory replay."""

from pathlib import Path
import time

from siem.collectors import IngestionPipeline, LogFileTailer, _SyslogUDPHandler
from siem.correlation import CorrelationEngine
from siem.storage import SIEMStorage


ROOT = Path(__file__).resolve().parent.parent
RULES_PATH = ROOT / "config" / "rules" / "default_rules.yaml"
SAMPLES_DIR = ROOT / "data" / "sample_logs"


def test_syslog_udp_handler_and_file_tailer(tmp_path):
    storage = SIEMStorage(tmp_path / "collectors.db")
    engine = CorrelationEngine.from_yaml(RULES_PATH)
    pipeline = IngestionPipeline(storage=storage, engine=engine)

    class _DummyServer:
        on_log_line = staticmethod(lambda line: pipeline.ingest_line(line))

    log_file = tmp_path / "live_auth.log"
    log_file.write_text("", encoding="utf-8")
    tailer = LogFileTailer(pipeline, [(log_file, "auth")], poll_interval=0.05)
    tailer.start(seek_to_end=False)

    try:
        # Simulate incoming RFC 3164 UDP syslog datagram through _SyslogUDPHandler
        msg = b"<38>Dec 14 09:00:01 edge-01 sshd[111]: Failed password for root from 203.0.113.10 port 44444 ssh2"
        _SyslogUDPHandler((msg, None), ("127.0.0.1", 5514), _DummyServer())

        # Append line to watched log file for LogFileTailer
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write("Dec 14 09:00:05 edge-01 useradd[222]: new user: name=rogue, UID=1050, GID=1050\n")

        deadline = time.time() + 3.0
        while time.time() < deadline:
            res = storage.query_events()
            if res["total"] >= 2:
                break
            time.sleep(0.05)

        events = storage.query_events()
        assert events["total"] == 2
        alerts = storage.query_alerts()
        assert alerts["total"] >= 1
    finally:
        tailer.stop()
        storage.close()


def test_sample_directory_replay(tmp_path):
    storage = SIEMStorage(tmp_path / "samples.db")
    engine = CorrelationEngine.from_yaml(RULES_PATH)
    pipeline = IngestionPipeline(storage=storage, engine=engine)

    try:
        stats = pipeline.ingest_directory(SAMPLES_DIR)
        assert stats["events_ingested"] >= 35
        assert stats["alerts_triggered"] >= 8
        dash = storage.get_dashboard_stats()
        assert dash["monitored_sources"] == 4
        assert dash["critical_alerts"] >= 2
    finally:
        storage.close()
