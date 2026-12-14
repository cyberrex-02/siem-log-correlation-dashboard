"""Stateful log correlation engine with YAML detection rules."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
import re
from typing import Any

import yaml

from siem.models import Alert, NormalizedEvent, parse_timestamp


@dataclass(slots=True)
class CorrelationRule:
    """Declarative SIEM detection rule."""

    id: str
    name: str
    description: str
    type: str  # "single" | "threshold" | "sequence"
    severity: str
    mitre_tactic: str
    mitre_technique: str
    window_seconds: int = 120
    cooldown_seconds: int = 180
    threshold: int = 1
    distinct_field: str | None = None
    group_by: list[str] = field(default_factory=lambda: ["src_ip"])
    match: dict[str, Any] = field(default_factory=dict)
    stages: list[dict[str, Any]] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "type": self.type,
            "severity": self.severity,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "window_seconds": self.window_seconds,
            "cooldown_seconds": self.cooldown_seconds,
            "threshold": self.threshold,
            "distinct_field": self.distinct_field,
            "group_by": self.group_by,
            "tags": self.tags,
            "enabled": self.enabled,
        }


def load_rules_from_yaml(path: str | Path) -> list[CorrelationRule]:
    """Load correlation rules from a YAML file."""
    rule_path = Path(path)
    with rule_path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}

    raw_rules = data.get("rules", []) if isinstance(data, dict) else data
    rules: list[CorrelationRule] = []
    for item in raw_rules:
        if not isinstance(item, dict) or not item.get("enabled", True):
            continue
        rules.append(
            CorrelationRule(
                id=str(item["id"]),
                name=str(item["name"]),
                description=str(item.get("description", "")),
                type=str(item.get("type", "single")).lower(),
                severity=str(item.get("severity", "medium")).lower(),
                mitre_tactic=str(item.get("mitre_tactic", "Unknown")),
                mitre_technique=str(item.get("mitre_technique", "Unknown")),
                window_seconds=int(item.get("window_seconds", 120)),
                cooldown_seconds=int(item.get("cooldown_seconds", 180)),
                threshold=int(item.get("threshold", 1)),
                distinct_field=item.get("distinct_field"),
                group_by=list(item.get("group_by", ["src_ip"])),
                match=dict(item.get("match", {})),
                stages=list(item.get("stages", [])),
                tags=list(item.get("tags", [])),
                enabled=bool(item.get("enabled", True)),
            )
        )
    return rules


def event_matches(event: NormalizedEvent, criteria: dict[str, Any]) -> bool:
    """Check whether a NormalizedEvent satisfies a rule's match dictionary."""
    if not criteria:
        return True

    for key, expected in criteria.items():
        if key == "tags_contains_all":
            if not all(tag in event.tags for tag in expected):
                return False
        elif key == "tags_contains_any":
            if not any(tag in event.tags for tag in expected):
                return False
        elif key.endswith("_in"):
            field_name = key[:-3]
            val = getattr(event, field_name, None)
            if val not in expected:
                return False
        elif key.endswith("_regex"):
            field_name = key[:-6]
            val = getattr(event, field_name, None)
            if val is None or not re.search(str(expected), str(val)):
                return False
        else:
            val = getattr(event, key, None)
            if val != expected:
                return False
    return True


def _build_group_key(event: NormalizedEvent, group_by: list[str]) -> str | None:
    """Compute a grouping key from event attributes; returns None if all key fields are missing."""
    parts: list[str] = []
    has_value = False
    for field_name in group_by:
        val = getattr(event, field_name, None)
        if val not in (None, "", "unknown"):
            has_value = True
            parts.append(f"{field_name}={val}")
        else:
            parts.append(f"{field_name}=_")
    if not has_value and group_by:
        return None
    return "|".join(parts)


class CorrelationEngine:
    """Stateful sliding-window and multi-stage correlation engine."""

    def __init__(self, rules: list[CorrelationRule] | None = None) -> None:
        self.rules: list[CorrelationRule] = rules or []
        # (rule_id, group_key) -> deque[(datetime, NormalizedEvent)]
        self._windows: dict[tuple[str, str], deque[tuple[datetime, NormalizedEvent]]] = defaultdict(deque)
        # (rule_id, group_key, stage_idx) -> deque[(datetime, NormalizedEvent)]
        self._stage_windows: dict[tuple[str, str, int], deque[tuple[datetime, NormalizedEvent]]] = defaultdict(deque)
        # (rule_id, group_key) -> (last_alert_dt, Alert)
        self._active_alerts: dict[tuple[str, str], tuple[datetime, Alert]] = {}

    @classmethod
    def from_yaml(cls, path: str | Path) -> "CorrelationEngine":
        """Create a CorrelationEngine loaded from a YAML rule file."""
        return cls(rules=load_rules_from_yaml(path))

    def process_event(self, event: NormalizedEvent) -> list[Alert]:
        """Evaluate all enabled rules against an incoming event."""
        event_dt = parse_timestamp(event.timestamp)
        emitted: list[Alert] = []

        for rule in self.rules:
            if not rule.enabled:
                continue

            if rule.type == "single":
                if alert := self._eval_single(rule, event, event_dt):
                    emitted.append(alert)
            elif rule.type == "threshold":
                if alert := self._eval_threshold(rule, event, event_dt):
                    emitted.append(alert)
            elif rule.type == "sequence":
                if alert := self._eval_sequence(rule, event, event_dt):
                    emitted.append(alert)

        return emitted

    def _emit_with_cooldown(
        self,
        rule: CorrelationRule,
        group_key: str,
        event_dt: datetime,
        evidence_events: list[NormalizedEvent],
        trigger_event: NormalizedEvent,
    ) -> Alert:
        """Create a new alert or update an active alert within the cooldown window."""
        cache_key = (rule.id, group_key)
        existing = self._active_alerts.get(cache_key)
        sources = sorted({ev.source for ev in evidence_events})
        event_ids = list(dict.fromkeys(ev.event_id for ev in evidence_events))

        if existing is not None:
            last_dt, prev_alert = existing
            if (event_dt - last_dt).total_seconds() <= rule.cooldown_seconds:
                prev_alert.hit_count += 1
                prev_alert.last_seen = trigger_event.timestamp
                for eid in event_ids:
                    if eid not in prev_alert.event_ids:
                        prev_alert.event_ids.append(eid)
                prev_alert.source_summary = " + ".join(
                    sorted(set(prev_alert.source_summary.split(" + ")) | set(sources))
                )
                self._active_alerts[cache_key] = (event_dt, prev_alert)
                return prev_alert

        src_ip = next((ev.src_ip for ev in evidence_events if ev.src_ip), trigger_event.src_ip)
        host = next((ev.host for ev in reversed(evidence_events) if ev.host and ev.host != "unknown"), trigger_event.host)
        user = next((ev.user for ev in reversed(evidence_events) if ev.user), trigger_event.user)

        alert = Alert(
            rule_id=rule.id,
            rule_name=rule.name,
            description=rule.description,
            severity=rule.severity,
            mitre_tactic=rule.mitre_tactic,
            mitre_technique=rule.mitre_technique,
            source_summary=" + ".join(sources) if sources else trigger_event.source,
            src_ip=src_ip,
            host=host,
            user=user,
            event_ids=event_ids,
            hit_count=1,
            first_seen=evidence_events[0].timestamp if evidence_events else trigger_event.timestamp,
            last_seen=trigger_event.timestamp,
            tags=list(rule.tags),
        )
        self._active_alerts[cache_key] = (event_dt, alert)
        return alert

    def _eval_single(
        self, rule: CorrelationRule, event: NormalizedEvent, event_dt: datetime
    ) -> Alert | None:
        if not event_matches(event, rule.match):
            return None
        group_key = _build_group_key(event, rule.group_by) or event.event_id
        return self._emit_with_cooldown(rule, group_key, event_dt, [event], event)

    def _eval_threshold(
        self, rule: CorrelationRule, event: NormalizedEvent, event_dt: datetime
    ) -> Alert | None:
        if not event_matches(event, rule.match):
            return None

        group_key = _build_group_key(event, rule.group_by)
        if group_key is None:
            return None

        win_key = (rule.id, group_key)
        window = self._windows[win_key]
        cutoff = event_dt - timedelta(seconds=rule.window_seconds)
        while window and window[0][0] < cutoff:
            window.popleft()

        window.append((event_dt, event))

        if rule.distinct_field:
            distinct_vals = {
                getattr(ev, rule.distinct_field, None)
                for _, ev in window
                if getattr(ev, rule.distinct_field, None) is not None
            }
            metric = len(distinct_vals)
        else:
            metric = len(window)

        if metric < rule.threshold:
            return None

        evidence = [ev for _, ev in window]
        return self._emit_with_cooldown(rule, group_key, event_dt, evidence, event)

    def _eval_sequence(
        self, rule: CorrelationRule, event: NormalizedEvent, event_dt: datetime
    ) -> Alert | None:
        if len(rule.stages) < 2:
            return None

        group_key = _build_group_key(event, rule.group_by)
        if group_key is None:
            return None

        cutoff = event_dt - timedelta(seconds=rule.window_seconds)

        # Prune old events in all stages for this rule + group
        for idx in range(len(rule.stages)):
            dq = self._stage_windows[(rule.id, group_key, idx)]
            while dq and dq[0][0] < cutoff:
                dq.popleft()

        # Record event in matching stage(s)
        matched_last_stage = False
        for idx, stage in enumerate(rule.stages):
            if event_matches(event, stage.get("match", {})):
                self._stage_windows[(rule.id, group_key, idx)].append((event_dt, event))
                if idx == len(rule.stages) - 1:
                    matched_last_stage = True

        if not matched_last_stage:
            return None

        # Verify ordered progression across stages within the sliding window
        evidence: list[NormalizedEvent] = []
        prev_stage_earliest: datetime | None = None

        for idx, stage in enumerate(rule.stages):
            min_count = int(stage.get("min_count", 1))
            dq = self._stage_windows[(rule.id, group_key, idx)]
            eligible = [
                (ts, ev)
                for ts, ev in dq
                if prev_stage_earliest is None or ts >= prev_stage_earliest
            ]
            if len(eligible) < min_count:
                return None
            prev_stage_earliest = eligible[0][0]
            evidence.extend(ev for _, ev in eligible)

        return self._emit_with_cooldown(rule, group_key, event_dt, evidence, event)
