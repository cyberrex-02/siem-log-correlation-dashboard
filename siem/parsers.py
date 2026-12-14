"""Multi-source log parsers and ECS-inspired normalizer."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any
from urllib.parse import unquote

from siem.models import NormalizedEvent, Severity, parse_timestamp, utc_now_iso

# --- Compiled Regex Patterns ---

SYSLOG_PREFIX_RE = re.compile(
    r"^(?:<\d{1,3}>)?"
    r"(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

SSH_FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:(?P<invalid>invalid\s+user)\s+)?(?P<user>\S+)\s+from\s+(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<src_port>\d+)"
)
SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<src_port>\d+)"
)
SSH_INVALID_USER_RE = re.compile(
    r"Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(?P<src_port>\d+))?"
)
SUDO_RE = re.compile(
    r"(?P<user>\S+)\s*:\s*(?:TTY=\S+\s*;\s*)?PWD=(?P<pwd>[^;]+)\s*;\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
USERADD_RE = re.compile(
    r"new\s+user:\s+name=(?P<user>[^,\s]+),\s*UID=(?P<uid>\d+)"
)

NGINX_COMBINED_RE = re.compile(
    r'^(?P<src_ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/\S+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

UFW_RE = re.compile(
    r"\[UFW\s+(?P<action>BLOCK|ALLOW|AUDIT)\].*?"
    r"SRC=(?P<src_ip>\S+)\s+DST=(?P<dst_ip>\S+).*?"
    r"PROTO=(?P<proto>\S+)"
    r"(?:.*?SPT=(?P<src_port>\d+))?"
    r"(?:.*?DPT=(?P<dst_port>\d+))?"
)

# Web attack signature patterns (evaluated on URL-decoded path + query)
SQLI_PATTERNS = re.compile(
    r"(?i)(?:\bunion\b\s+\bselect\b|\bor\b\s+1\s*=\s*1\b|'\s*or\s*'1'\s*=\s*'1|\bsleep\s*\(|\bbenchmark\s*\(|information_schema|--\s*$|;\s*drop\s+table)"
)
XSS_PATTERNS = re.compile(
    r"(?i)(?:<script\b|javascript:|onerror\s*=|onload\s*=|<svg\b[^>]*onload|<img\b[^>]*onerror)"
)
LFI_PATTERNS = re.compile(
    r"(?i)(?:\.\./\.\./|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|\.\.%2f\.\.%2f)"
)
CMDI_PATTERNS = re.compile(
    r"(?i)(?:;\s*(?:cat|id|whoami|uname|wget|curl)\b|\$\([^)]+\)|`[^`]+`|\|\s*(?:nc|bash|sh)\b)"
)
SCANNER_UA_PATTERNS = re.compile(
    r"(?i)(?:sqlmap|nikto|nuclei|nmap|masscan|gobuster|dirbuster|ffuf|wfuzz|zgrab|wpscan|acunetix)"
)

ENCODED_PS_RE = re.compile(
    r"(?i)(?:powershell(?:\.exe)?\s+.*?(?:-enc|-encodedcommand|-e)\s+[A-Za-z0-9+/=]{16,}|invoke-expression|\biex\s*\(|frombase64string)"
)


def _parse_syslog_ts(raw_ts: str) -> str:
    """Parse syslog timestamp (RFC3164 or ISO8601) into UTC ISO-8601."""
    raw_ts = raw_ts.strip()
    if "T" in raw_ts:
        return parse_timestamp(raw_ts).strftime("%Y-%m-%dT%H:%M:%SZ")
    now = datetime.now(timezone.utc)
    try:
        parsed = datetime.strptime(f"{now.year} {raw_ts}", "%Y %b %d %H:%M:%S")
        return parsed.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return utc_now_iso()


def _parse_clf_ts(raw_ts: str) -> str:
    """Parse Common/Combined Log Format timestamp like 14/Dec/2026:10:15:01 +0000."""
    try:
        dt = datetime.strptime(raw_ts.strip(), "%d/%b/%Y:%H:%M:%S %z")
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        try:
            dt = datetime.strptime(raw_ts.strip(), "%d/%b/%Y:%H:%M:%S")
            return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            return utc_now_iso()


def _safe_int(val: Any) -> int | None:
    if val is None or val == "-":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def parse_auth_log(raw_line: str) -> NormalizedEvent | None:
    """Parse Linux auth/syslog messages (sshd, sudo, useradd, etc.)."""
    match = SYSLOG_PREFIX_RE.match(raw_line.strip())
    if not match:
        return None

    ts = _parse_syslog_ts(match.group("ts"))
    host = match.group("host")
    proc = match.group("proc").lower()
    msg = match.group("msg").strip()

    if "ufw" in msg.lower():
        return None

    if proc.endswith("sshd") or "sshd" in proc:
        if m := SSH_FAILED_RE.search(msg):
            tags = ["ssh", "authentication", "auth_failure"]
            if m.group("invalid"):
                tags.append("invalid_user")
            return NormalizedEvent(
                timestamp=ts,
                source="linux_auth",
                event_type="ssh_failed_login",
                category="authentication",
                action="ssh_login",
                outcome="failure",
                severity=Severity.MEDIUM.value,
                host=host,
                src_ip=m.group("src_ip"),
                src_port=_safe_int(m.group("src_port")),
                dst_port=22,
                user=m.group("user"),
                process="sshd",
                message=msg,
                raw_log=raw_line,
                tags=tags,
                metadata={"auth_method": m.group("method")},
            )
        if m := SSH_ACCEPTED_RE.search(msg):
            return NormalizedEvent(
                timestamp=ts,
                source="linux_auth",
                event_type="ssh_successful_login",
                category="authentication",
                action="ssh_login",
                outcome="success",
                severity=Severity.INFO.value,
                host=host,
                src_ip=m.group("src_ip"),
                src_port=_safe_int(m.group("src_port")),
                dst_port=22,
                user=m.group("user"),
                process="sshd",
                message=msg,
                raw_log=raw_line,
                tags=["ssh", "authentication", "auth_success"],
                metadata={"auth_method": m.group("method")},
            )
        if m := SSH_INVALID_USER_RE.search(msg):
            return NormalizedEvent(
                timestamp=ts,
                source="linux_auth",
                event_type="ssh_invalid_user",
                category="authentication",
                action="ssh_login",
                outcome="failure",
                severity=Severity.MEDIUM.value,
                host=host,
                src_ip=m.group("src_ip"),
                src_port=_safe_int(m.group("src_port")),
                dst_port=22,
                user=m.group("user"),
                process="sshd",
                message=msg,
                raw_log=raw_line,
                tags=["ssh", "authentication", "invalid_user"],
            )

    if proc == "sudo":
        if m := SUDO_RE.search(msg):
            cmd = m.group("cmd").strip()
            target_user = m.group("target_user").strip()
            suspicious_cmds = ("/bin/bash", "/bin/sh", "chmod +s", "useradd", "visudo", "passwd", "nc ", "python", "curl ")
            is_suspicious = any(token in cmd.lower() for token in suspicious_cmds)
            return NormalizedEvent(
                timestamp=ts,
                source="linux_auth",
                event_type="sudo_command",
                category="privilege_escalation",
                action="sudo_exec",
                outcome="success",
                severity=Severity.HIGH.value if is_suspicious else Severity.LOW.value,
                host=host,
                user=m.group("user"),
                process="sudo",
                command_line=cmd,
                message=msg,
                raw_log=raw_line,
                tags=["sudo", "privilege_escalation"] + (["suspicious_command"] if is_suspicious else []),
                metadata={"target_user": target_user, "pwd": m.group("pwd").strip()},
            )

    if proc == "useradd":
        if m := USERADD_RE.search(msg):
            return NormalizedEvent(
                timestamp=ts,
                source="linux_auth",
                event_type="local_user_created",
                category="persistence",
                action="user_create",
                outcome="success",
                severity=Severity.HIGH.value,
                host=host,
                user=m.group("user"),
                process="useradd",
                message=msg,
                raw_log=raw_line,
                tags=["useradd", "persistence", "account_creation"],
                metadata={"uid": m.group("uid")},
            )

    # Generic syslog line fallback when prefix matched
    return NormalizedEvent(
        timestamp=ts,
        source="linux_auth" if proc in {"sshd", "sudo", "su", "pam", "passwd", "useradd"} else "syslog",
        event_type="syslog_event",
        category="system",
        action=proc,
        outcome="unknown",
        severity=Severity.INFO.value,
        host=host,
        process=proc,
        message=msg,
        raw_log=raw_line,
        tags=["syslog", proc],
    )


def parse_web_log(raw_line: str, default_host: str = "web-gateway-01") -> NormalizedEvent | None:
    """Parse Nginx/Apache combined access log lines and tag exploit probes."""
    match = NGINX_COMBINED_RE.match(raw_line.strip())
    if not match:
        return None

    ts = _parse_clf_ts(match.group("ts"))
    src_ip = match.group("src_ip")
    user = None if match.group("user") == "-" else match.group("user")
    method = match.group("method")
    path = match.group("path")
    status = int(match.group("status"))
    bytes_sent = _safe_int(match.group("bytes")) or 0
    ua = match.group("ua") or ""
    referer = match.group("referer") or ""

    decoded_path = unquote(path)
    tags = ["web", "http"]
    attack_types: list[str] = []

    if SQLI_PATTERNS.search(decoded_path):
        attack_types.append("sqli")
    if XSS_PATTERNS.search(decoded_path):
        attack_types.append("xss")
    if LFI_PATTERNS.search(decoded_path):
        attack_types.append("lfi")
    if CMDI_PATTERNS.search(decoded_path):
        attack_types.append("cmdi")
    if SCANNER_UA_PATTERNS.search(ua):
        attack_types.append("scanner_ua")

    if attack_types:
        tags.extend(["web_attack", *attack_types])
        event_type = "web_exploit_probe"
        severity = Severity.HIGH.value
    elif status >= 500:
        event_type = "web_server_error"
        severity = Severity.MEDIUM.value
        tags.append("http_5xx")
    elif status in {401, 403, 404}:
        event_type = "web_client_error"
        severity = Severity.LOW.value
        tags.append("http_4xx")
    else:
        event_type = "web_access"
        severity = Severity.INFO.value

    outcome = "failure" if status >= 400 else "success"

    return NormalizedEvent(
        timestamp=ts,
        source="web_access",
        event_type=event_type,
        category="web",
        action=f"http_{method.lower()}",
        outcome=outcome,
        severity=severity,
        host=default_host,
        src_ip=src_ip,
        dst_port=443,
        user=user,
        http_method=method,
        http_path=path,
        http_status=status,
        user_agent=ua,
        message=f"{method} {path} -> HTTP {status}",
        raw_log=raw_line,
        tags=tags,
        metadata={
            "bytes_sent": bytes_sent,
            "referer": referer,
            "attack_types": attack_types,
        },
    )


def parse_firewall_log(raw_line: str) -> NormalizedEvent | None:
    """Parse UFW / iptables kernel log lines."""
    match = UFW_RE.search(raw_line)
    if not match:
        return None

    prefix = SYSLOG_PREFIX_RE.match(raw_line.strip())
    ts = _parse_syslog_ts(prefix.group("ts")) if prefix else utc_now_iso()
    host = prefix.group("host") if prefix else "fw-edge-01"

    fw_action = match.group("action").upper()
    src_ip = match.group("src_ip")
    dst_ip = match.group("dst_ip")
    proto = match.group("proto").upper()
    src_port = _safe_int(match.group("src_port"))
    dst_port = _safe_int(match.group("dst_port"))

    is_blocked = fw_action in {"BLOCK", "DROP", "DENY"}
    high_risk_ports = {22, 23, 445, 1433, 3306, 3389, 4444, 5985, 6379, 8443, 9001}
    is_outbound = src_ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2")) and not dst_ip.startswith(("10.", "192.168.", "172.16.", "127."))

    tags = ["firewall", proto.lower(), fw_action.lower()]
    if is_outbound:
        tags.append("outbound_external")
    if dst_port in high_risk_ports:
        tags.append("sensitive_port")

    severity = Severity.LOW.value if is_blocked else Severity.INFO.value
    if is_outbound and dst_port in {4444, 1337, 8443, 9001, 5555}:
        severity = Severity.HIGH.value
        tags.append("suspicious_c2_port")

    return NormalizedEvent(
        timestamp=ts,
        source="firewall",
        event_type="firewall_connection",
        category="network",
        action="block" if is_blocked else "allow",
        outcome="blocked" if is_blocked else "allowed",
        severity=severity,
        host=host,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        message=f"UFW {fw_action} {proto} {src_ip}:{src_port or '*'} -> {dst_ip}:{dst_port or '*'}",
        raw_log=raw_line,
        tags=tags,
        metadata={"protocol": proto, "direction": "outbound" if is_outbound else "inbound"},
    )


def parse_json_log(raw_line: str, source_hint: str | None = None) -> NormalizedEvent | None:
    """Parse JSON-formatted logs (Windows Security/Sysmon, JSON Firewall, or ECS JSON)."""
    text = raw_line.strip()
    if not text.startswith("{"):
        return None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None

    # Windows Security / Sysmon JSON event
    event_id = payload.get("EventID") or payload.get("event_id")
    if event_id is not None or source_hint == "windows" or payload.get("Channel") in {"Security", "Microsoft-Windows-Sysmon/Operational"}:
        return _normalize_windows_json(payload, raw_line)

    # JSON Firewall log
    if payload.get("source") == "firewall" or ("src_ip" in payload and "dst_port" in payload and "action" in payload):
        ts = parse_timestamp(payload.get("timestamp")).strftime("%Y-%m-%dT%H:%M:%SZ")
        action = str(payload.get("action", "allow")).lower()
        dst_port = _safe_int(payload.get("dst_port"))
        dst_ip = payload.get("dst_ip")
        src_ip = payload.get("src_ip")
        is_outbound = bool(
            src_ip
            and dst_ip
            and str(src_ip).startswith(("10.", "192.168.", "172.16."))
            and not str(dst_ip).startswith(("10.", "192.168.", "172.16.", "127."))
        )
        tags = ["firewall", action]
        if is_outbound:
            tags.append("outbound_external")
        if dst_port in {4444, 1337, 8443, 9001, 5555}:
            tags.append("suspicious_c2_port")
        severity = payload.get("severity") or (
            Severity.HIGH.value if "suspicious_c2_port" in tags else Severity.LOW.value
        )
        return NormalizedEvent(
            timestamp=ts,
            source="firewall",
            event_type=payload.get("event_type", "firewall_connection"),
            category="network",
            action=action,
            outcome="blocked" if action in {"block", "drop", "deny"} else "allowed",
            severity=Severity.from_value(severity).value,
            host=str(payload.get("host", "fw-edge-01")),
            src_ip=src_ip,
            src_port=_safe_int(payload.get("src_port")),
            dst_ip=dst_ip,
            dst_port=dst_port,
            message=str(payload.get("message") or f"FW {action.upper()} {src_ip} -> {dst_ip}:{dst_port}"),
            raw_log=raw_line,
            tags=tags,
            metadata={"protocol": payload.get("protocol", "TCP"), "direction": "outbound" if is_outbound else "inbound"},
        )

    # Generic structured JSON log
    ts = parse_timestamp(payload.get("timestamp") or payload.get("@timestamp")).strftime("%Y-%m-%dT%H:%M:%SZ")
    return NormalizedEvent(
        timestamp=ts,
        source=str(payload.get("source") or source_hint or "json_generic"),
        event_type=str(payload.get("event_type") or "generic_event"),
        category=str(payload.get("category") or "application"),
        action=str(payload.get("action") or "log"),
        outcome=str(payload.get("outcome") or "unknown"),
        severity=Severity.from_value(payload.get("severity")).value,
        host=str(payload.get("host") or "unknown"),
        src_ip=payload.get("src_ip"),
        src_port=_safe_int(payload.get("src_port")),
        dst_ip=payload.get("dst_ip"),
        dst_port=_safe_int(payload.get("dst_port")),
        user=payload.get("user"),
        process=payload.get("process"),
        command_line=payload.get("command_line"),
        message=str(payload.get("message") or text[:200]),
        raw_log=raw_line,
        tags=list(payload.get("tags", [])) if isinstance(payload.get("tags"), list) else [],
        metadata={k: v for k, v in payload.items() if k not in {"raw_log", "message"}},
    )


def _normalize_windows_json(payload: dict[str, Any], raw_line: str) -> NormalizedEvent:
    """Normalize Windows Security / Sysmon JSON event payloads."""
    event_id = int(payload.get("EventID") or payload.get("event_id") or 0)
    ts = parse_timestamp(payload.get("UtcTime") or payload.get("timestamp") or payload.get("TimeCreated")).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    host = str(payload.get("Computer") or payload.get("host") or "win-endpoint")
    user = payload.get("TargetUserName") or payload.get("User") or payload.get("user")
    src_ip = payload.get("IpAddress") or payload.get("SourceIp") or payload.get("src_ip")
    process = payload.get("NewProcessName") or payload.get("Image") or payload.get("process")
    cmd = payload.get("CommandLine") or payload.get("command_line") or ""

    tags = ["windows", f"event_id_{event_id}"]
    category = "system"
    event_type = f"windows_event_{event_id}"
    action = "windows_audit"
    outcome = "success"
    severity = Severity.INFO.value
    message = payload.get("Message") or f"Windows EventID {event_id}"

    if event_id == 4624:
        category = "authentication"
        event_type = "windows_logon_success"
        action = "logon"
        outcome = "success"
        logon_type = payload.get("LogonType")
        if str(logon_type) in {"10", "3"}:
            tags.append("remote_logon")
        message = f"Successful Windows logon (Type {logon_type or '?'}) for {user or 'unknown'} from {src_ip or 'local'}"
    elif event_id == 4625:
        category = "authentication"
        event_type = "windows_logon_failure"
        action = "logon"
        outcome = "failure"
        severity = Severity.MEDIUM.value
        tags.append("auth_failure")
        message = f"Failed Windows logon for {user or 'unknown'} from {src_ip or 'local'}"
    elif event_id in {4688, 1}:
        category = "process"
        event_type = "process_creation"
        action = "process_start"
        if cmd and ENCODED_PS_RE.search(cmd):
            severity = Severity.HIGH.value
            tags.extend(["powershell", "encoded_command", "suspicious_execution"])
            event_type = "suspicious_powershell_execution"
        elif process and any(p in str(process).lower() for p in ("powershell", "cmd.exe", "certutil", "mshta", "rundll32")):
            severity = Severity.LOW.value
            tags.append("lolbin_or_shell")
        message = f"Process started: {process or 'unknown'} | {cmd[:140]}".strip()
    elif event_id == 4720:
        category = "persistence"
        event_type = "local_user_created"
        action = "user_create"
        severity = Severity.HIGH.value
        tags.extend(["persistence", "account_creation"])
        message = f"Windows local user account created: {user or 'unknown'}"
    elif event_id == 1102:
        category = "defense_evasion"
        event_type = "audit_log_cleared"
        action = "clear_log"
        severity = Severity.CRITICAL.value
        tags.extend(["defense_evasion", "log_tampering"])
        message = f"Windows Security audit log cleared by {user or 'unknown'}"

    return NormalizedEvent(
        timestamp=ts,
        source="windows_security",
        event_type=event_type,
        category=category,
        action=action,
        outcome=outcome,
        severity=severity,
        host=host,
        src_ip=None if src_ip in {"-", "", None} else str(src_ip),
        src_port=_safe_int(payload.get("IpPort") or payload.get("SourcePort")),
        dst_ip=payload.get("DestinationIp"),
        dst_port=_safe_int(payload.get("DestinationPort")),
        user=None if user in {"-", "", None} else str(user),
        process=str(process) if process else None,
        command_line=cmd or None,
        message=message,
        raw_log=raw_line,
        tags=tags,
        metadata={"event_id": event_id, **{k: v for k, v in payload.items() if k not in {"CommandLine"}}},
    )


def parse_log_line(raw_line: str, source_hint: str | None = None) -> NormalizedEvent | None:
    """Parse a single raw log line into a NormalizedEvent using source hint or auto-detection."""
    if not raw_line or not raw_line.strip():
        return None
    line = raw_line.strip()
    hint = (source_hint or "").strip().lower()

    if hint in {"json", "windows", "windows_security", "sysmon"} or line.startswith("{"):
        if ev := parse_json_log(line, source_hint=hint or None):
            return ev

    if hint in {"firewall", "ufw", "iptables"} or "[UFW " in line:
        if ev := parse_firewall_log(line):
            return ev

    if hint in {"web", "nginx", "apache", "web_access"}:
        if ev := parse_web_log(line):
            return ev

    if hint in {"auth", "linux_auth", "ssh", "syslog"}:
        if ev := parse_auth_log(line):
            return ev

    # Auto-detect pipeline
    for parser in (parse_firewall_log, parse_web_log, parse_auth_log):
        if ev := parser(line):
            return ev

    # Raw fallback so every ingested line is visible
    return NormalizedEvent(
        timestamp=utc_now_iso(),
        source=hint or "raw_syslog",
        event_type="unparsed_log",
        category="system",
        action="log",
        outcome="unknown",
        severity=Severity.INFO.value,
        host="unknown",
        message=line[:300],
        raw_log=line,
        tags=["unparsed"],
    )
