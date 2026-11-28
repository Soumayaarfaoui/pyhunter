from collections import Counter, defaultdict, deque
from datetime import timedelta

from pyhunter.models import Alert


def detect_portscan(events, rule):
    """Return one Alert per source IP that touched many DIFFERENT ports inside the window."""
    window = timedelta(seconds=rule.window_seconds)

    # Step 1: keep only SYN events that have a port, and group them by source IP
    by_source = defaultdict(list)
    for e in events:
        if e.event_type == rule.event_type and e.dst_port is not None:
            key = getattr(e, rule.group_by)   # the YAML rule says which field to group by
            if key:
                by_source[key].append(e)

    alerts = []
    for source, group in by_source.items():
        group.sort(key=lambda e: e.timestamp)   # oldest first: the window needs time order
        recent = deque()                        # the Events inside the current window
        ports = Counter()                       # port -> how many times it is inside the window
        best, best_distinct = [], 0             # the busiest window we have seen so far

        for e in group:
            recent.append(e)                    # a new Event enters on the right
            ports[e.dst_port] += 1

            # Old Events leave on the left once they are older than the window
            while e.timestamp - recent[0].timestamp > window:
                old = recent.popleft()
                ports[old.dst_port] -= 1
                if ports[old.dst_port] == 0:    # no longer in the window at all
                    del ports[old.dst_port]     # so it stops counting as a distinct port

            # len(ports) = number of DIFFERENT ports in the window right now
            if len(ports) > best_distinct:
                best_distinct = len(ports)
                best = list(recent)             # copy it: this becomes the Alert's evidence

        if best_distinct >= rule.threshold:     # enough different ports = a scan
            alerts.append(Alert(
                rule_name=rule.name,
                severity=rule.severity,
                mitre_id=rule.mitre,
                src_ip=source,
                first_seen=best[0].timestamp,
                last_seen=best[-1].timestamp,
                count=best_distinct,
                evidence=best,
            ))
    return alerts