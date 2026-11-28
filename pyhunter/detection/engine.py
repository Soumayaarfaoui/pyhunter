from pathlib import Path

from pyhunter.detection.bruteforce import detect_bruteforce
from pyhunter.detection.compromise import detect_compromise
from pyhunter.detection.dns_entropy import detect_dns_entropy
from pyhunter.detection.portscan import detect_portscan
from pyhunter.detection.rules import load_rule
from pyhunter.ingestion.authlog_reader import parse_file
from pyhunter.ingestion.pcap_reader import read_pcap

# The "phone book" of detectors: the 'detector:' line in a YAML rule is looked up here.
# To add a new detector later: write the function, then add ONE line below.
DETECTORS = {
    "bruteforce": detect_bruteforce,
    "portscan": detect_portscan,
    "dns_entropy": detect_dns_entropy,
    "compromise": detect_compromise,
}


def load_rules(folder):
    """Load every .yml rule file from a folder, in alphabetical order."""
    paths = sorted(Path(folder).glob("*.yml"))
    if not paths:
        raise ValueError(f"No .yml rule files found in {folder}")
    return [load_rule(str(p)) for p in paths]


def run_rules(events, rules):
    """Run each rule with its detector and return all Alerts, oldest first."""
    alerts = []
    for rule in rules:
        name = rule.params.get("detector")
        if name is None:
            raise ValueError(f"Rule '{rule.name}' has no 'detector:' line")
        detector = DETECTORS.get(name)
        if detector is None:
            known = ", ".join(sorted(DETECTORS))
            raise ValueError(f"Rule '{rule.name}' uses unknown detector '{name}'. Known: {known}")
        alerts.extend(detector(events, rule))   # run it and collect its Alerts
    alerts.sort(key=lambda a: a.first_seen)     # timeline order (the sort is stable)
    return alerts


def load_events(pcap=None, authlog=None):
    """Read the evidence files that were given and merge all Events into one list."""
    events = []
    if pcap:
        events.extend(read_pcap(pcap))
    if authlog:
        events.extend(parse_file(authlog))
    return events


def analyze(rules_dir="rules", pcap=None, authlog=None):
    """The whole pipeline in one call: evidence in, (events, alerts) out."""
    events = load_events(pcap, authlog)
    rules = load_rules(rules_dir)
    return events, run_rules(events, rules)