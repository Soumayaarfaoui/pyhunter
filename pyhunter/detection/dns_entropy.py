import math
from collections import Counter, defaultdict, deque
from datetime import timedelta

from pyhunter.models import Alert


def shannon_entropy(text):
    """Score how unpredictable a text is. 0 = totally predictable, higher = more random."""
    if not text:
        return 0.0
    counts = Counter(text)    # how many times each character appears, e.g. 'google' -> g:2 o:2 l:1 e:1
    total = len(text)
    # Formula: -sum( p * log2(p) ) where p = how often a character appears (as a fraction)
    entropy = -sum((n / total) * math.log2(n / total) for n in counts.values())
    return max(0.0, entropy)               # max() avoids printing -0.0 for a text like 'aaaa'


def longest_label(domain):
    """Return the longest part of a domain name, ignoring the last part (.com, .net, ...).

    'update.microsoft.com'       -> 'microsoft'
    'x8f2kq9zpl3m1a0b.xyz'       -> 'x8f2kq9zpl3m1a0b'
    'aGVsbG8gd29ybGQ.evil.com'   -> 'agvsbg8gd29ybgq'   (random sub-domain used for tunneling)
    """
    labels = domain.lower().rstrip(".").split(".")
    if len(labels) > 1:
        labels = labels[:-1]               # drop the TLD (.com, .net, ...)
    return max(labels, key=len)            # keep the longest remaining part


def is_suspicious(domain, min_length, entropy_threshold):
    """A domain is suspicious if its longest label is long enough AND random enough."""
    label = longest_label(domain)
    return len(label) >= min_length and shannon_entropy(label) >= entropy_threshold


def detect_dns_entropy(events, rule):
    """Return one Alert per host that asks for many DIFFERENT random-looking domains in the window."""
    window = timedelta(seconds=rule.window_seconds)
    # Settings that are specific to this rule come from the YAML file (with safe defaults)
    entropy_threshold = float(rule.params.get("entropy_threshold", 3.0))
    min_length = int(rule.params.get("min_length", 12))

    # Step 1: keep only DNS queries that look random, grouped by the host that asked
    by_source = defaultdict(list)
    for e in events:
        if e.event_type != rule.event_type:
            continue
        domain = e.extra.get("query", "")
        if domain and is_suspicious(domain, min_length, entropy_threshold):
            # store the score inside the Event so the report can show it later
            e.extra["entropy"] = round(shannon_entropy(longest_label(domain)), 2)
            key = getattr(e, rule.group_by)
            if key:
                by_source[key].append(e)

    alerts = []
    for source, group in by_source.items():
        group.sort(key=lambda e: e.timestamp)   # oldest first: the window needs time order
        recent = deque()                        # the suspicious queries inside the window
        domains = Counter()                     # domain -> how many times it is inside the window
        best, best_distinct = [], 0             # the busiest window we have seen so far

        for e in group:
            name = e.extra["query"].lower()
            recent.append(e)
            domains[name] += 1

            # Old queries leave the window (same idea as the port-scan detector)
            while e.timestamp - recent[0].timestamp > window:
                old = recent.popleft()
                domains[old.extra["query"].lower()] -= 1
                if domains[old.extra["query"].lower()] == 0:
                    del domains[old.extra["query"].lower()]

            # len(domains) = number of DIFFERENT suspicious domains in the window right now
            if len(domains) > best_distinct:
                best_distinct = len(domains)
                best = list(recent)

        if best_distinct >= rule.threshold:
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