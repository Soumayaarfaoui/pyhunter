from datetime import datetime

from pyhunter import __version__
from pyhunter.reporting.mitre import actions_for, technique_info

# Higher number = more serious. Used to sort the report.
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _event_to_dict(event):
    """Turn one Event into plain data (text and numbers only) so it can be saved as JSON."""
    return {
        "timestamp": event.timestamp.isoformat(),
        "source": event.source,
        "event_type": event.event_type,
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "dst_port": event.dst_port,
        "user": event.user,
        "extra": dict(event.extra),
    }


def build_report(alerts, events=(), inputs=None, now=None, max_evidence=10):
    """Build ONE plain dictionary that holds the whole report.

    The JSON file and the HTML page are both made from this same dictionary,
    so they can never disagree with each other.
    """
    now = now or datetime.now()

    # IDs follow the TIMELINE (PH-001 is the first thing that happened) ...
    in_time_order = sorted(alerts, key=lambda a: a.first_seen)
    ids = {id(alert): f"PH-{i:03d}" for i, alert in enumerate(in_time_order, start=1)}

    # ... but the alert LIST is sorted by seriousness (most serious first, then by time)
    by_severity = sorted(alerts, key=lambda a: (-SEVERITY_ORDER.get(a.severity, 0), a.first_seen))

    alert_dicts = []
    for alert in by_severity:
        alert_dicts.append({
            "id": ids[id(alert)],
            "rule": alert.rule_name,
            "severity": alert.severity,
            "mitre": technique_info(alert.mitre_id),
            "src_ip": alert.src_ip,
            "first_seen": alert.first_seen.isoformat(),
            "last_seen": alert.last_seen.isoformat(),
            "count": alert.count,
            "reputation": alert.reputation or {"status": "not_checked"},
            "recommended_actions": actions_for(alert.rule_name),
            "evidence_total": len(alert.evidence),
            "evidence": [_event_to_dict(e) for e in alert.evidence[:max_evidence]],  # a sample only
        })

    severity_counts = {level: 0 for level in ("critical", "high", "medium", "low")}
    for alert in alerts:
        if alert.severity in severity_counts:
            severity_counts[alert.severity] += 1

    # The attack story in time order, and the ATT&CK tactics it went through (no repeats)
    timeline, tactics = [], []
    for alert in in_time_order:
        info = technique_info(alert.mitre_id)
        timeline.append({"time": alert.first_seen.isoformat(), "id": ids[id(alert)],
                         "rule": alert.rule_name, "severity": alert.severity, "src_ip": alert.src_ip})
        if info["tactic"] not in tactics:
            tactics.append(info["tactic"])

    highest = by_severity[0].severity if by_severity else "none"

    return {
        "tool": "PyHunter",
        "version": __version__,
        "generated_at": now.isoformat(timespec="seconds"),
        "inputs": inputs or {},
        "summary": {
            "events_analyzed": len(events),
            "alerts": len(alerts),
            "highest_severity": highest,
            "by_severity": severity_counts,
            "source_ips": sorted({a.src_ip for a in alerts}),
            "tactics": tactics,
        },
        "timeline": timeline,
        "alerts": alert_dicts,
    }