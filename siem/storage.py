"""Thread-safe SQLite storage and SOC analytics queries."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any

from siem.models import Alert, AlertStatus, NormalizedEvent


class SIEMStorage:
    """Persistent SQLite storage for normalized events and correlated alerts."""

    def __init__(self, db_path: str | Path = "data/siem.db") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    category TEXT NOT NULL,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    host TEXT NOT NULL,
                    src_ip TEXT,
                    src_port INTEGER,
                    dst_ip TEXT,
                    dst_port INTEGER,
                    user TEXT,
                    process TEXT,
                    command_line TEXT,
                    http_method TEXT,
                    http_path TEXT,
                    http_status INTEGER,
                    user_agent TEXT,
                    message TEXT NOT NULL,
                    raw_log TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);")

            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    description TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    mitre_tactic TEXT NOT NULL,
                    mitre_technique TEXT NOT NULL,
                    source_summary TEXT NOT NULL,
                    src_ip TEXT,
                    host TEXT,
                    user TEXT,
                    status TEXT NOT NULL,
                    event_ids_json TEXT NOT NULL,
                    hit_count INTEGER NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    analyst_notes TEXT NOT NULL,
                    tags_json TEXT NOT NULL
                );
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen DESC);")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def clear_all(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM events;")
            self._conn.execute("DELETE FROM alerts;")
            self._conn.commit()

    def insert_event(self, event: NormalizedEvent) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO events (
                    event_id, timestamp, source, event_type, category, action, outcome,
                    severity, host, src_ip, src_port, dst_ip, dst_port, user, process,
                    command_line, http_method, http_path, http_status, user_agent,
                    message, raw_log, tags_json, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    event.event_id,
                    event.timestamp,
                    event.source,
                    event.event_type,
                    event.category,
                    event.action,
                    event.outcome,
                    event.severity,
                    event.host,
                    event.src_ip,
                    event.src_port,
                    event.dst_ip,
                    event.dst_port,
                    event.user,
                    event.process,
                    event.command_line,
                    event.http_method,
                    event.http_path,
                    event.http_status,
                    event.user_agent,
                    event.message,
                    event.raw_log,
                    json.dumps(event.tags),
                    json.dumps(event.metadata),
                ),
            )
            self._conn.commit()

    def upsert_alert(self, alert: Alert) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO alerts (
                    alert_id, rule_id, rule_name, description, severity, mitre_tactic,
                    mitre_technique, source_summary, src_ip, host, user, status,
                    event_ids_json, hit_count, first_seen, last_seen, analyst_notes, tags_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    source_summary = excluded.source_summary,
                    event_ids_json = excluded.event_ids_json,
                    hit_count = excluded.hit_count,
                    last_seen = excluded.last_seen;
                """,
                (
                    alert.alert_id,
                    alert.rule_id,
                    alert.rule_name,
                    alert.description,
                    alert.severity,
                    alert.mitre_tactic,
                    alert.mitre_technique,
                    alert.source_summary,
                    alert.src_ip,
                    alert.host,
                    alert.user,
                    alert.status,
                    json.dumps(alert.event_ids),
                    alert.hit_count,
                    alert.first_seen,
                    alert.last_seen,
                    alert.analyst_notes,
                    json.dumps(alert.tags),
                ),
            )
            self._conn.commit()

    def update_alert(
        self, alert_id: str, status: str | None = None, analyst_notes: str | None = None
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE alert_id = ?;", (alert_id,)).fetchone()
            if row is None:
                return None

            new_status = row["status"]
            if status is not None:
                valid = {s.value for s in AlertStatus}
                candidate = status.strip().upper()
                if candidate not in valid:
                    raise ValueError(f"Invalid alert status: {status}")
                new_status = candidate

            new_notes = row["analyst_notes"] if analyst_notes is None else str(analyst_notes)

            self._conn.execute(
                "UPDATE alerts SET status = ?, analyst_notes = ? WHERE alert_id = ?;",
                (new_status, new_notes, alert_id),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM alerts WHERE alert_id = ?;", (alert_id,)).fetchone()
            return self._row_to_alert_dict(updated)

    def get_alert_with_evidence(self, alert_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE alert_id = ?;", (alert_id,)).fetchone()
            if row is None:
                return None
            alert_dict = self._row_to_alert_dict(row)
            event_ids = alert_dict["event_ids"]
            evidence: list[dict[str, Any]] = []
            if event_ids:
                placeholders = ",".join("?" for _ in event_ids)
                ev_rows = self._conn.execute(
                    f"SELECT * FROM events WHERE event_id IN ({placeholders}) ORDER BY timestamp ASC;",
                    event_ids,
                ).fetchall()
                evidence = [self._row_to_event_dict(r) for r in ev_rows]
            alert_dict["evidence_events"] = evidence
            return alert_dict

    def query_events(
        self,
        source: str | None = None,
        severity: str | None = None,
        src_ip: str | None = None,
        host: str | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if source:
            clauses.append("source = ?")
            params.append(source)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        if host:
            clauses.append("host = ?")
            params.append(host)
        if search:
            clauses.append("(message LIKE ? OR raw_log LIKE ? OR user LIKE ? OR src_ip LIKE ? OR event_type LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            total = self._conn.execute(f"SELECT COUNT(*) FROM events {where_sql};", params).fetchone()[0]
            rows = self._conn.execute(
                f"SELECT * FROM events {where_sql} ORDER BY timestamp DESC LIMIT ? OFFSET ?;",
                [*params, limit, offset],
            ).fetchall()
        return {"total": total, "items": [self._row_to_event_dict(r) for r in rows]}

    def query_alerts(
        self,
        status: str | None = None,
        severity: str | None = None,
        rule_id: str | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status.upper())
        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if rule_id:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if search:
            clauses.append("(rule_name LIKE ? OR description LIKE ? OR src_ip LIKE ? OR host LIKE ? OR mitre_technique LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            total = self._conn.execute(f"SELECT COUNT(*) FROM alerts {where_sql};", params).fetchone()[0]
            rows = self._conn.execute(
                f"""
                SELECT * FROM alerts {where_sql}
                ORDER BY
                    CASE severity
                        WHEN 'critical' THEN 1
                        WHEN 'high' THEN 2
                        WHEN 'medium' THEN 3
                        WHEN 'low' THEN 4
                        ELSE 5
                    END ASC,
                    last_seen DESC
                LIMIT ? OFFSET ?;
                """,
                [*params, limit, offset],
            ).fetchall()
        return {"total": total, "items": [self._row_to_alert_dict(r) for r in rows]}

    def get_dashboard_stats(self) -> dict[str, Any]:
        """Compute SOC KPIs, distributions, top entities, timeline, and MITRE coverage."""
        with self._lock:
            total_events = self._conn.execute("SELECT COUNT(*) FROM events;").fetchone()[0]
            total_alerts = self._conn.execute("SELECT COUNT(*) FROM alerts;").fetchone()[0]
            open_alerts = self._conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status IN ('OPEN', 'INVESTIGATING');"
            ).fetchone()[0]

            ev_by_source = {
                r["source"]: r["cnt"]
                for r in self._conn.execute(
                    "SELECT source, COUNT(*) AS cnt FROM events GROUP BY source ORDER BY cnt DESC;"
                ).fetchall()
            }
            ev_by_sev = {
                r["severity"]: r["cnt"]
                for r in self._conn.execute(
                    "SELECT severity, COUNT(*) AS cnt FROM events GROUP BY severity;"
                ).fetchall()
            }
            alerts_by_sev = {
                r["severity"]: r["cnt"]
                for r in self._conn.execute(
                    "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity;"
                ).fetchall()
            }
            alerts_by_status = {
                r["status"]: r["cnt"]
                for r in self._conn.execute(
                    "SELECT status, COUNT(*) AS cnt FROM alerts GROUP BY status;"
                ).fetchall()
            }

            top_ips = [
                {"ip": r["src_ip"], "events": r["cnt"], "failures": r["failures"]}
                for r in self._conn.execute(
                    """
                    SELECT src_ip,
                           COUNT(*) AS cnt,
                           SUM(CASE WHEN outcome IN ('failure', 'blocked') OR severity IN ('high', 'critical') THEN 1 ELSE 0 END) AS failures
                    FROM events
                    WHERE src_ip IS NOT NULL AND src_ip != ''
                    GROUP BY src_ip
                    ORDER BY failures DESC, cnt DESC
                    LIMIT 8;
                    """
                ).fetchall()
            ]

            top_hosts = [
                {"host": r["host"], "events": r["cnt"], "high_sev": r["high_sev"]}
                for r in self._conn.execute(
                    """
                    SELECT host,
                           COUNT(*) AS cnt,
                           SUM(CASE WHEN severity IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_sev
                    FROM events
                    WHERE host IS NOT NULL AND host != 'unknown'
                    GROUP BY host
                    ORDER BY high_sev DESC, cnt DESC
                    LIMIT 8;
                    """
                ).fetchall()
            ]

            # Timeline bucketed by HH:MM (last 20 active minute buckets)
            timeline_rows = self._conn.execute(
                """
                SELECT substr(timestamp, 1, 16) AS bucket,
                       COUNT(*) AS total,
                       SUM(CASE WHEN severity IN ('high', 'critical') THEN 1 ELSE 0 END) AS elevated
                FROM events
                GROUP BY bucket
                ORDER BY bucket DESC
                LIMIT 20;
                """
            ).fetchall()
            timeline = [
                {"bucket": r["bucket"].replace("T", " "), "total": r["total"], "elevated": r["elevated"]}
                for r in reversed(timeline_rows)
            ]

            # MITRE ATT&CK coverage from triggered alerts
            mitre_rows = self._conn.execute(
                "SELECT mitre_tactic, mitre_technique, severity, hit_count FROM alerts;"
            ).fetchall()
            tactic_counts: Counter[str] = Counter()
            techniques: dict[str, dict[str, Any]] = {}
            for r in mitre_rows:
                tactic = r["mitre_tactic"]
                tech = r["mitre_technique"]
                tactic_counts[tactic] += 1
                if tech not in techniques:
                    techniques[tech] = {
                        "technique": tech,
                        "tactic": tactic,
                        "alerts": 0,
                        "hits": 0,
                        "max_severity": r["severity"],
                    }
                techniques[tech]["alerts"] += 1
                techniques[tech]["hits"] += r["hit_count"]

        return {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "critical_alerts": alerts_by_sev.get("critical", 0),
            "high_alerts": alerts_by_sev.get("high", 0),
            "monitored_sources": len(ev_by_source),
            "events_by_source": ev_by_source,
            "events_by_severity": ev_by_sev,
            "alerts_by_severity": alerts_by_sev,
            "alerts_by_status": alerts_by_status,
            "top_attacker_ips": top_ips,
            "top_targeted_hosts": top_hosts,
            "timeline": timeline,
            "mitre_tactics": dict(tactic_counts),
            "mitre_techniques": list(techniques.values()),
        }

    @staticmethod
    def _row_to_event_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "event_id": row["event_id"],
            "timestamp": row["timestamp"],
            "source": row["source"],
            "event_type": row["event_type"],
            "category": row["category"],
            "action": row["action"],
            "outcome": row["outcome"],
            "severity": row["severity"],
            "host": row["host"],
            "src_ip": row["src_ip"],
            "src_port": row["src_port"],
            "dst_ip": row["dst_ip"],
            "dst_port": row["dst_port"],
            "user": row["user"],
            "process": row["process"],
            "command_line": row["command_line"],
            "http_method": row["http_method"],
            "http_path": row["http_path"],
            "http_status": row["http_status"],
            "user_agent": row["user_agent"],
            "message": row["message"],
            "raw_log": row["raw_log"],
            "tags": json.loads(row["tags_json"]),
            "metadata": json.loads(row["metadata_json"]),
        }

    @staticmethod
    def _row_to_alert_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "alert_id": row["alert_id"],
            "rule_id": row["rule_id"],
            "rule_name": row["rule_name"],
            "description": row["description"],
            "severity": row["severity"],
            "mitre_tactic": row["mitre_tactic"],
            "mitre_technique": row["mitre_technique"],
            "source_summary": row["source_summary"],
            "src_ip": row["src_ip"],
            "host": row["host"],
            "user": row["user"],
            "status": row["status"],
            "event_ids": json.loads(row["event_ids_json"]),
            "hit_count": row["hit_count"],
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "analyst_notes": row["analyst_notes"],
            "tags": json.loads(row["tags_json"]),
        }
