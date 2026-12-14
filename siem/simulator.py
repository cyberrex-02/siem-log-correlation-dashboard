"""Realistic multi-source attack scenario simulator for live SIEM testing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from typing import Any

from siem.collectors import IngestionPipeline


def _fmt_syslog(dt: datetime) -> str:
    return dt.strftime("%b %d %H:%M:%S")


def _fmt_clf(dt: datetime) -> str:
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def _fmt_iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def run_simulation(pipeline: IngestionPipeline, scenario: str = "all") -> dict[str, Any]:
    """Generate and ingest realistic multi-source attack scenarios."""
    now = datetime.now(timezone.utc)
    selected = scenario.strip().lower()
    valid = {"all", "ssh_compromise", "web_c2", "port_scan", "windows_intrusion"}
    if selected not in valid:
        raise ValueError(f"Unknown simulation scenario '{scenario}'. Valid: {sorted(valid)}")

    batches: list[tuple[str, list[str]]] = []

    if selected in {"all", "ssh_compromise"}:
        attacker_ip = "185.220.101.45"
        host = "prod-bastion-01"
        t0 = now - timedelta(seconds=90)
        ssh_lines = [
            f"{_fmt_syslog(t0 + timedelta(seconds=i * 4))} {host} sshd[410{i}]: Failed password for invalid user admin from {attacker_ip} port {51000 + i} ssh2"
            for i in range(6)
        ]
        ssh_lines.append(
            f"{_fmt_syslog(t0 + timedelta(seconds=35))} {host} sshd[4110]: Accepted password for deploy from {attacker_ip} port 51099 ssh2"
        )
        ssh_lines.append(
            f"{_fmt_syslog(t0 + timedelta(seconds=48))} {host} sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash"
        )
        ssh_lines.append(
            f"{_fmt_syslog(t0 + timedelta(seconds=55))} {host} useradd[4199]: new user: name=svc_backup, UID=1099, GID=1099"
        )
        batches.append(("auth", ssh_lines))

    if selected in {"all", "web_c2"}:
        scanner_ip = "45.155.205.91"
        c2_ip = "198.51.100.77"
        t0 = now - timedelta(seconds=65)
        web_lines = [
            f'{scanner_ip} - - [{_fmt_clf(t0 + timedelta(seconds=i * 2))}] "GET /admin/config.php?id={i} HTTP/1.1" 404 512 "-" "Nikto/2.1.6"'
            for i in range(11)
        ]
        web_lines.extend(
            [
                f'{scanner_ip} - - [{_fmt_clf(t0 + timedelta(seconds=24))}] "GET /api/v1/users?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 500 1024 "-" "sqlmap/1.8"',
                f'{scanner_ip} - - [{_fmt_clf(t0 + timedelta(seconds=28))}] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 288 "-" "curl/8.4.0"',
            ]
        )
        batches.append(("web", web_lines))

        fw_c2_lines = [
            f"{_fmt_syslog(t0 + timedelta(seconds=40))} web-gateway-01 kernel: [UFW ALLOW] IN= OUT=eth0 SRC=10.0.2.15 DST={c2_ip} PROTO=TCP SPT=49822 DPT=4444"
        ]
        batches.append(("firewall", fw_c2_lines))

    if selected in {"all", "port_scan"}:
        scan_ip = "91.240.118.172"
        t0 = now - timedelta(seconds=40)
        ports = [21, 22, 23, 25, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5985, 8080]
        scan_lines = [
            f"{_fmt_syslog(t0 + timedelta(seconds=i))} fw-edge-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC={scan_ip} DST=10.0.1.10 PROTO=TCP SPT={42000 + i} DPT={port}"
            for i, port in enumerate(ports)
        ]
        batches.append(("firewall", scan_lines))

    if selected in {"all", "windows_intrusion"}:
        t0 = now - timedelta(seconds=30)
        win_events = [
            {
                "EventID": 4625,
                "UtcTime": _fmt_iso(t0),
                "Computer": "WIN-DC01.corp.local",
                "TargetUserName": "Administrator",
                "IpAddress": "10.0.4.88",
                "LogonType": 3,
            },
            {
                "EventID": 4688,
                "UtcTime": _fmt_iso(t0 + timedelta(seconds=8)),
                "Computer": "WIN-DC01.corp.local",
                "TargetUserName": "svc_build",
                "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
            },
            {
                "EventID": 4720,
                "UtcTime": _fmt_iso(t0 + timedelta(seconds=15)),
                "Computer": "WIN-DC01.corp.local",
                "TargetUserName": "audit_svc_tmp",
            },
            {
                "EventID": 1102,
                "UtcTime": _fmt_iso(t0 + timedelta(seconds=22)),
                "Computer": "WIN-DC01.corp.local",
                "TargetUserName": "svc_build",
            },
        ]
        batches.append(("windows", [json.dumps(ev) for ev in win_events]))

    total_events = 0
    total_alerts = 0
    for hint, lines in batches:
        res = pipeline.ingest_batch(lines, source_hint=hint)
        total_events += res["events_ingested"]
        total_alerts += res["alerts_triggered"]

    return {
        "scenario": selected,
        "events_ingested": total_events,
        "alerts_triggered": total_alerts,
    }
