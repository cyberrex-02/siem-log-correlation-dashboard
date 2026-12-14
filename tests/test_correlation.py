"""Unit tests for stateful SIEM correlation rules."""

from pathlib import Path

from siem.correlation import CorrelationEngine
from siem.parsers import parse_log_line


RULES_PATH = Path(__file__).resolve().parent.parent / "config" / "rules" / "default_rules.yaml"


def test_ssh_brute_force_and_compromise_sequence():
    engine = CorrelationEngine.from_yaml(RULES_PATH)

    # 4 failed attempts should not trigger RULE-001 (threshold 5)
    for idx in range(4):
        ev = parse_log_line(
            f"Dec 14 08:10:0{idx} prod-bastion-01 sshd[320{idx}]: Failed password for admin from 185.220.101.45 port 5400{idx} ssh2"
        )
        assert ev is not None
        assert engine.process_event(ev) == []

    # 5th failed attempt triggers RULE-001
    ev5 = parse_log_line(
        "Dec 14 08:10:05 prod-bastion-01 sshd[3205]: Failed password for admin from 185.220.101.45 port 54005 ssh2"
    )
    alerts5 = engine.process_event(ev5)
    assert any(a.rule_id == "RULE-001" for a in alerts5)

    # Successful login from same IP triggers RULE-002 (Brute force -> success)
    ev_ok = parse_log_line(
        "Dec 14 08:10:20 prod-bastion-01 sshd[3209]: Accepted password for deploy from 185.220.101.45 port 54012 ssh2"
    )
    alerts_ok = engine.process_event(ev_ok)
    rule2 = [a for a in alerts_ok if a.rule_id == "RULE-002"]
    assert len(rule2) == 1
    assert rule2[0].severity == "critical"
    assert len(rule2[0].event_ids) == 6

    # Suspicious sudo on same host triggers RULE-003
    ev_sudo = parse_log_line(
        "Dec 14 08:10:35 prod-bastion-01 sudo: deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash"
    )
    alerts_sudo = engine.process_event(ev_sudo)
    assert any(a.rule_id == "RULE-003" for a in alerts_sudo)


def test_cross_source_web_exploit_to_c2():
    engine = CorrelationEngine.from_yaml(RULES_PATH)

    web_ev = parse_log_line(
        '45.155.205.91 - - [14/Dec/2026:08:12:15 +0000] "GET /api/v1/users?id=1%20UNION%20SELECT%201,2 HTTP/1.1" 500 1024 "-" "sqlmap/1.8"'
    )
    assert web_ev is not None
    web_alerts = engine.process_event(web_ev)
    assert any(a.rule_id == "RULE-004" for a in web_alerts)

    fw_ev = parse_log_line(
        "Dec 14 08:12:40 web-gateway-01 kernel: [UFW ALLOW] IN= OUT=eth0 SRC=10.0.2.15 DST=198.51.100.77 PROTO=TCP SPT=49822 DPT=4444"
    )
    assert fw_ev is not None
    fw_alerts = engine.process_event(fw_ev)
    cross = [a for a in fw_alerts if a.rule_id == "RULE-009"]
    assert len(cross) == 1
    assert "web_access" in cross[0].source_summary
    assert "firewall" in cross[0].source_summary


def test_port_scan_distinct_ports_and_cooldown_dedup():
    engine = CorrelationEngine.from_yaml(RULES_PATH)
    ports = [21, 22, 23, 80, 135, 443, 445, 3306, 3389]
    emitted_ids = []
    for idx, port in enumerate(ports):
        ev = parse_log_line(
            f"Dec 14 08:14:0{idx} fw-edge-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=91.240.118.172 DST=10.0.1.10 PROTO=TCP SPT={41000 + idx} DPT={port}"
        )
        assert ev is not None
        for a in engine.process_event(ev):
            if a.rule_id == "RULE-006":
                emitted_ids.append((a.alert_id, a.hit_count))

    # Port 8 triggers alert #1 (hit_count=1); port 9 updates same alert (hit_count=2)
    assert len(emitted_ids) == 2
    assert emitted_ids[0][0] == emitted_ids[1][0]
    assert emitted_ids[1][1] == 2
