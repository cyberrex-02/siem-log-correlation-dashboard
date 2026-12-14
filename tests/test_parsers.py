"""Unit tests for multi-source log parsers and normalization."""

import json

from siem.parsers import parse_log_line


def test_parse_ssh_failed_and_accepted():
    failed = "Dec 14 08:10:01 prod-bastion-01 sshd[3201]: Failed password for invalid user root from 185.220.101.45 port 54001 ssh2"
    ev_fail = parse_log_line(failed)
    assert ev_fail is not None
    assert ev_fail.source == "linux_auth"
    assert ev_fail.event_type == "ssh_failed_login"
    assert ev_fail.outcome == "failure"
    assert ev_fail.src_ip == "185.220.101.45"
    assert ev_fail.user == "root"
    assert "invalid_user" in ev_fail.tags

    accepted = "<38>Dec 14 08:10:42 prod-bastion-01 sshd[3209]: Accepted password for deploy from 185.220.101.45 port 54012 ssh2"
    ev_ok = parse_log_line(accepted)
    assert ev_ok is not None
    assert ev_ok.event_type == "ssh_successful_login"
    assert ev_ok.outcome == "success"
    assert ev_ok.user == "deploy"


def test_parse_sudo_and_useradd():
    sudo_line = "Dec 14 08:11:03 prod-bastion-01 sudo: deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash"
    ev_sudo = parse_log_line(sudo_line)
    assert ev_sudo is not None
    assert ev_sudo.event_type == "sudo_command"
    assert ev_sudo.severity == "high"
    assert "suspicious_command" in ev_sudo.tags

    useradd_line = "Dec 14 08:11:25 prod-bastion-01 useradd[3240]: new user: name=svc_backup, UID=1099, GID=1099"
    ev_ua = parse_log_line(useradd_line)
    assert ev_ua is not None
    assert ev_ua.event_type == "local_user_created"
    assert ev_ua.user == "svc_backup"


def test_parse_nginx_sqli_and_lfi():
    sqli = '45.155.205.91 - - [14/Dec/2026:08:12:15 +0000] "GET /api/v1/users?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 500 1024 "-" "sqlmap/1.8"'
    ev = parse_log_line(sqli)
    assert ev is not None
    assert ev.source == "web_access"
    assert ev.event_type == "web_exploit_probe"
    assert ev.severity == "high"
    assert "sqli" in ev.tags
    assert "scanner_ua" in ev.tags

    lfi = '45.155.205.91 - - [14/Dec/2026:08:12:20 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 288 "-" "curl/8.4.0"'
    ev_lfi = parse_log_line(lfi)
    assert ev_lfi is not None
    assert "lfi" in ev_lfi.tags


def test_parse_ufw_firewall_outbound_c2():
    fw = "Dec 14 08:12:30 web-gateway-01 kernel: [UFW ALLOW] IN= OUT=eth0 SRC=10.0.2.15 DST=198.51.100.77 PROTO=TCP SPT=49822 DPT=4444"
    ev = parse_log_line(fw)
    assert ev is not None
    assert ev.source == "firewall"
    assert ev.dst_port == 4444
    assert ev.severity == "high"
    assert "outbound_external" in ev.tags
    assert "suspicious_c2_port" in ev.tags


def test_parse_windows_security_events():
    ps_event = json.dumps(
        {
            "EventID": 4688,
            "UtcTime": "2026-12-14T08:15:18Z",
            "Computer": "WIN-DC01.corp.local",
            "TargetUserName": "svc_build",
            "NewProcessName": "powershell.exe",
            "CommandLine": "powershell.exe -NoP -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
        }
    )
    ev = parse_log_line(ps_event)
    assert ev is not None
    assert ev.source == "windows_security"
    assert ev.event_type == "suspicious_powershell_execution"
    assert ev.severity == "high"

    clear_event = json.dumps(
        {
            "EventID": 1102,
            "UtcTime": "2026-12-14T08:15:49Z",
            "Computer": "WIN-DC01.corp.local",
            "TargetUserName": "svc_build",
        }
    )
    ev_clear = parse_log_line(clear_event)
    assert ev_clear is not None
    assert ev_clear.event_type == "audit_log_cleared"
    assert ev_clear.severity == "critical"
