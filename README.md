# SentinelPulse SIEM & Log Correlation Dashboard

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20Mapped-red)](https://attack.mitre.org/)

A lightweight, self-contained **Security Information and Event Management (SIEM)** & **Log Correlation Dashboard** built in Python for SOC-style monitoring, multi-source log ingestion, stateful alert correlation, MITRE ATT&CK mapping, and incident triage.

---

## Key Features

- **Multi-Source Log Ingestion & Normalization (ECS-inspired schema)**:
  - **Linux Auth / SSH (`auth.log`)** — failed/successful SSH logins, invalid users, `sudo` privilege escalation, user creation.
  - **Web Access / Reverse Proxy (Nginx/Apache Combined Log)** — HTTP status codes, SQLi/XSS/Path Traversal/Scanner probe detection, user agents, bytes sent.
  - **Firewall / Network (`ufw` / `iptables` / JSON Firewall)** — inbound/outbound ALLOW/DENY/DROP actions, port scans, C2 egress indicators.
  - **Windows Security Events (JSON / Sysmon-style)** — Event IDs `4624` (Logon), `4625` (Failed Logon), `4688` (Process Creation), `4720` (User Created), `1102` (Audit Log Cleared), PowerShell encoded commands.
  - **Live Ingestion Collectors**:
    - **UDP Syslog Receiver** (`RFC 3164` / `RFC 5424` on `0.0.0.0:5514`)
    - **HTTP JSON / Raw Batch Ingest API** (`POST /api/ingest`)
    - **Log File Tailer / Replay Collector** for `.log` and `.jsonl` files
- **Stateful Correlation Engine (YAML Sigma-inspired Rules)**:
  - **Single-Event Rules**: Encoded PowerShell execution, audit log clearing, web exploit payloads (SQLi/XSS/LFI), suspicious `sudo` / user creation.
  - **Threshold & Sliding-Window Aggregation Rules**: SSH brute force (`>= 5` failures in `120s`), web 4xx/scanner flood (`>= 12` errors in `60s`), network port scan (`>= 10` distinct destination ports in `60s`).
  - **Cross-Source Multi-Stage Kill-Chain Rules**:
    - *Brute Force -> Compromise -> Privilege Escalation*: Multiple failed SSH logins from an IP followed by a successful login from the same IP and subsequent `sudo`/account creation.
    - *Web Exploit Probe -> Suspicious Outbound Firewall Connection*: Web attack pattern against a host followed by outbound firewall traffic from that host to an external IP.
  - **Deduplication & Cooldowns**: Prevents alert fatigue by suppressing duplicate correlated alerts within a configurable cooldown window while incrementing hit counts and linking all contributing event IDs.
- **SOC Operations Dashboard**:
  - Real-time KPI cards (Total Events, Active Alerts, Critical/High Severity, Monitored Sources, Ingestion Rate).
  - Interactive **Event Timeline & Severity Distribution** charts (Canvas/SVG — zero external CDN dependencies, works completely offline).
  - **MITRE ATT&CK Tactics Coverage** matrix showing triggered techniques across Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, and Command & Control.
  - **Alert Triage Queue**: Filter by severity/status/rule, inspect correlated evidence events, add analyst notes, and transition status (`OPEN` -> `INVESTIGATING` -> `RESOLVED` / `FALSE_POSITIVE`).
  - **Live Log Explorer**: Full-text & field search (`source`, `severity`, `src_ip`, `host`, `event_type`), raw log inspection, and normalized JSON view.
  - **Built-in Attack Scenario Simulator**: Replay realistic multi-stage intrusion scenarios directly from the CLI or UI to test correlation rules live.

---

## Architecture

```
+-----------------------+      +-----------------------+      +-----------------------+
|   Log Sources         |      |  Collectors & Parsers |      |  Correlation Engine   |
|  - SSH / auth.log     | ---> |  - File Tailer/Replay | ---> |  - YAML Rule Loader   |
|  - Nginx / Web Access |      |  - UDP Syslog (:5514) |      |  - Sliding Windows    |
|  - Firewall / UFW     |      |  - HTTP Ingest API    |      |  - Cross-Source Chain |
|  - Windows / Sysmon   |      |  - Normalizer (ECS)   |      |  - Cooldown & Dedup   |
+-----------------------+      +-----------------------+      +-----------+-----------+
                                                                          |
                                                                          v
+-----------------------+      +-----------------------+      +-----------------------+
|   SOC Web Dashboard   | <--- |   REST API Server     | <--- |    SQLite Storage     |
|  - Live KPI & Charts  |      |  - /api/stats         |      |  - normalized_events  |
|  - Alert Triage Queue |      |  - /api/alerts        |      |  - alerts             |
|  - Log Explorer       |      |  - /api/logs          |      |  - alert_evidence     |
|  - MITRE ATT&CK View  |      |  - /api/simulate      |      |  - indexed queries    |
+-----------------------+      +-----------------------+      +-----------------------+
```

---

## Project Structure

```text
siem-log-correlation-dashboard/
├── config/
│   └── rules/
│       └── default_rules.yaml      # Sigma-style single, threshold, and chain rules
├── data/
│   └── sample_logs/                # Realistic multi-source sample logs for replay
│       ├── auth.log
│       ├── nginx_access.log
│       ├── firewall.log
│       └── windows_security.jsonl
├── siem/
│   ├── __init__.py
│   ├── models.py                   # NormalizedEvent, Alert, Rule dataclasses
│   ├── parsers.py                  # Auto-detecting & source-specific parsers
│   ├── correlation.py              # Stateful sliding-window & chain correlation engine
│   ├── storage.py                  # Thread-safe SQLite persistence & analytics queries
│   ├── collectors.py               # UDP Syslog server, file watcher/replay, HTTP ingest
│   ├── simulator.py                # Multi-stage attack scenario generator
│   └── server.py                   # Threaded HTTP REST API + static SOC UI server
├── web/
│   ├── index.html                  # SOC Dashboard UI
│   ├── styles.css                  # Dark-mode SOC theme
│   └── app.js                      # Dashboard client, charts, triage & live polling
├── tests/
│   ├── test_parsers.py
│   ├── test_correlation.py
│   ├── test_storage_and_api.py
│   └── test_collectors.py
├── run.py                          # Main CLI entrypoint
├── requirements.txt
├── .gitignore
└── LICENSE
```

---

## Quick Start

### 1. Clone & Install

```bash
git clone https://github.com/<your-username>/siem-log-correlation-dashboard.git
cd siem-log-correlation-dashboard
pip install -r requirements.txt
```

### 2. Run the SIEM & SOC Dashboard

Start the dashboard with sample multi-source log replay preloaded (great for immediate demoing):

```bash
python run.py --seed-sample
```

Or start with an empty database and live Syslog + HTTP ingestion enabled:

```bash
python run.py --host 127.0.0.1 --port 8080 --syslog-port 5514
```

Then open **http://127.0.0.1:8080** in your browser.

### 3. Simulate Live Multi-Stage Attacks

From the **SOC Dashboard UI**, click **"Run Attack Simulation"** (or run from CLI while the server is running, or use the built-in `--simulate` flag):

```bash
python run.py --seed-sample --simulate all
```

### 4. Send Logs via HTTP or Syslog

**HTTP Ingest (`POST /api/ingest`):**

```bash
curl -X POST http://127.0.0.1:8080/api/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "source_hint": "auth",
    "logs": [
      "Dec 14 10:15:01 prod-web-01 sshd[4120]: Failed password for invalid user admin from 185.220.101.45 port 51234 ssh2"
    ]
  }'
```

**UDP Syslog (`RFC 3164`):**

Send standard syslog messages to UDP port `5514`.

---

## Detection Rules Reference

Rules are defined declaratively in `config/rules/default_rules.yaml`:

| Rule ID | Name | Type | MITRE ATT&CK | Severity |
|---|---|---|---|---|
| `RULE-001` | SSH Brute Force Attempt | Threshold (`5` in `120s`) | `T1110.001` | High |
| `RULE-002` | Brute Force Followed by Successful Login | Sequence / Chain | `T1078` | Critical |
| `RULE-003` | Compromised Login -> Privilege Escalation | Cross-Event Chain | `T1548.003` | Critical |
| `RULE-004` | Web Application Exploit Probe (SQLi/XSS/LFI) | Pattern Match | `T1190` | High |
| `RULE-005` | Web Vulnerability Scanner / 4xx Flood | Threshold (`10` in `60s`) | `T1595.002` | Medium |
| `RULE-006` | Network Port Scan Detected | Unique Field (`10` ports / `60s`) | `T1046` | Medium |
| `RULE-007` | Suspicious PowerShell Encoded Execution | Single Event Match | `T1059.001` | High |
| `RULE-008` | Windows Security Audit Log Cleared | Single Event Match | `T1070.001` | Critical |
| `RULE-009` | Web Exploit Followed by Suspicious Outbound C2 | Cross-Source Chain | `T1071.001` | Critical |
| `RULE-010` | Rogue Local Account Creation | Single Event Match | `T1136.001` | High |

---

## Running Tests

```bash
pytest -v
```

---

## Screenshots & Demo

> Run `python run.py --seed-sample` and visit `http://127.0.0.1:8080` to explore the live SOC dashboard, triage alerts, inspect raw vs. normalized logs, and trigger simulated attacks.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
