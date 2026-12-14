"""Main CLI entrypoint for SentinelPulse SIEM & Log Correlation Dashboard."""

from __future__ import annotations

import argparse
from pathlib import Path
import signal
import sys

from siem.collectors import IngestionPipeline, LogFileTailer, SyslogUDPCollector
from siem.correlation import CorrelationEngine
from siem.server import SIEMHTTPServer
from siem.simulator import run_simulation
from siem.storage import SIEMStorage


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_RULES = BASE_DIR / "config" / "rules" / "default_rules.yaml"
DEFAULT_SAMPLES = BASE_DIR / "data" / "sample_logs"
DEFAULT_WEB = BASE_DIR / "web"
DEFAULT_DB = BASE_DIR / "data" / "siem.db"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SentinelPulse SIEM & Log Correlation Dashboard"
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP dashboard bind address")
    parser.add_argument("--port", type=int, default=8080, help="HTTP dashboard port")
    parser.add_argument("--syslog-host", default="127.0.0.1", help="UDP syslog bind address")
    parser.add_argument(
        "--syslog-port",
        type=int,
        default=5514,
        help="UDP syslog port (set 0 to disable UDP syslog listener)",
    )
    parser.add_argument("--db", default=str(DEFAULT_DB), help="SQLite database path")
    parser.add_argument("--rules", default=str(DEFAULT_RULES), help="YAML correlation rules path")
    parser.add_argument(
        "--seed-sample",
        action="store_true",
        help="Replay bundled multi-source sample logs on startup",
    )
    parser.add_argument(
        "--reset-db",
        action="store_true",
        help="Clear existing database events and alerts before starting",
    )
    parser.add_argument(
        "--watch",
        action="append",
        default=[],
        help="Additional log file path to tail continuously (can be repeated)",
    )
    parser.add_argument(
        "--simulate",
        choices=["all", "ssh_compromise", "web_c2", "port_scan", "windows_intrusion"],
        help="Run a built-in attack simulation on startup",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    storage = SIEMStorage(args.db)
    if args.reset_db:
        storage.clear_all()

    engine = CorrelationEngine.from_yaml(args.rules)
    pipeline = IngestionPipeline(storage=storage, engine=engine)

    if args.seed_sample and DEFAULT_SAMPLES.exists():
        stats = pipeline.ingest_directory(DEFAULT_SAMPLES)
        print(
            f"[+] Seeded sample logs: {stats['events_ingested']} events, "
            f"{stats['alerts_triggered']} alert triggers."
        )

    if args.simulate:
        sim_stats = run_simulation(pipeline, scenario=args.simulate)
        print(
            f"[+] Simulation '{sim_stats['scenario']}': {sim_stats['events_ingested']} events, "
            f"{sim_stats['alerts_triggered']} alert triggers."
        )

    syslog_collector: SyslogUDPCollector | None = None
    if args.syslog_port > 0:
        syslog_collector = SyslogUDPCollector(pipeline, host=args.syslog_host, port=args.syslog_port)
        syslog_collector.start()
        print(f"[+] UDP Syslog listener active on {args.syslog_host}:{syslog_collector.bound_port}")

    tailer: LogFileTailer | None = None
    if args.watch:
        watch_list = [(Path(p), None) for p in args.watch]
        tailer = LogFileTailer(pipeline, watch_list)
        tailer.start(seek_to_end=False)
        print(f"[+] Tailing {len(watch_list)} log file(s)")

    http_server = SIEMHTTPServer((args.host, args.port), storage=storage, pipeline=pipeline, web_dir=DEFAULT_WEB)
    print(f"[+] Loaded {len(engine.rules)} correlation rules from {args.rules}")
    print(f"[+] SentinelPulse SOC Dashboard running at http://{args.host}:{args.port}")
    print("[*] Press Ctrl+C to stop.")

    def _shutdown(signum: int, frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        http_server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down SentinelPulse SIEM...")
    finally:
        http_server.shutdown()
        http_server.server_close()
        if syslog_collector is not None:
            syslog_collector.stop()
        if tailer is not None:
            tailer.stop()
        storage.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
