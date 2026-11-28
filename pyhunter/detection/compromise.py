from collections import defaultdict
from datetime import timedelta

from pyhunter.models import Alert


def detect_compromise(events, rule):
    """Alert when an IP fails many logins and THEN logs in successfully (probable break-in)."""
    window = timedelta(seconds=rule.window_seconds)
    success_type = rule.params.get("success_event_type", "auth_success")

    # Step 1: separate failures and successes, grouped by source IP
    failures_by_ip = defaultdict(list)
    successes_by_ip = defaultdict(list)
    for e in events:
        key = getattr(e, rule.group_by)
        if not key:
            continue
        if e.event_type == rule.event_type:
            failures_by_ip[key].append(e)
        elif e.event_type == success_type:
            successes_by_ip[key].append(e)

    alerts = []
    for ip, successes in successes_by_ip.items():
        failures = failures_by_ip.get(ip, [])      # an IP with no failures cannot match
        for success in sorted(successes, key=lambda e: e.timestamp):
            # Failures that happened BEFORE this success, inside the window
            before = [f for f in failures
                      if timedelta(0) <= success.timestamp - f.timestamp <= window]
            if len(before) >= rule.threshold:
                before.sort(key=lambda e: e.timestamp)
                evidence = before + [success]      # the failures AND the successful login
                alerts.append(Alert(
                    rule_name=rule.name,
                    severity=rule.severity,
                    mitre_id=rule.mitre,
                    src_ip=ip,
                    first_seen=evidence[0].timestamp,
                    last_seen=success.timestamp,
                    count=len(before),
                    evidence=evidence,
                ))
                break                              # one alert per IP is enough
    return alerts