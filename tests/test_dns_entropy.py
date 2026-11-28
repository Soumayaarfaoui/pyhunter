from datetime import datetime, timedelta
from pathlib import Path

import pytest

from pyhunter.detection.dns_entropy import detect_dns_entropy, longest_label, shannon_entropy
from pyhunter.detection.rules import load_rule
from pyhunter.ingestion.pcap_reader import read_pcap
from pyhunter.models import Event

START = datetime(2026, 11, 20, 10, 0, 0)
RULE_PATH = "rules/dns_entropy.yml"

# Fixed random-looking domains (no real randomness in tests, so results never change)
RANDOM_DOMAINS = [
    "x8f2kq9zpl3m1a0b.com", "q7w3e9r2t5y8u1i4.net", "m4n6b8v1c3x5z7a9.xyz",
    "p0o9i8u7y6t5r4e3.com", "l2k3j4h5g6f7d8s9.net", "z1x2c3v4b5n6m7q8.xyz",
]
NORMAL_DOMAINS = ["google.com", "www.google.com", "archive.ubuntu.com",
                  "github.com", "update.microsoft.com", "cdn.jsdelivr.net"]
# Random sub-domains of ONE domain: a typical DNS-tunneling pattern
TUNNEL_DOMAINS = [label + ".evil.com" for label in
                  ["aGVsbG8gd29ybGQ", "Zm9vYmFyYmF6cXV4", "dGhpc2lzYXRlc3Q",
                   "bWFsd2FyZWRhdGE", "c2VjcmV0ZGF0YTEy", "ZXhmaWx0cmF0aW9u"]]


def make_queries(src, domains, step):
    """Make one DNS query Event per domain, 'step' seconds apart, all from the same host."""
    return [
        Event(START + timedelta(seconds=i * step), "pcap", "dns_query",
              src_ip=src, dst_ip="192.168.56.1", dst_port=53, extra={"query": d})
        for i, d in enumerate(domains)
    ]


# ---------- the entropy formula ----------
def test_entropy_of_repeated_letter_is_zero():
    assert shannon_entropy("aaaa") == 0.0          # totally predictable


def test_entropy_of_two_balanced_letters_is_one():
    assert shannon_entropy("abab") == 1.0          # one bit of surprise per character


def test_random_text_scores_higher_than_a_real_word():
    assert shannon_entropy("x8f2kq9zpl3m1a0b") > shannon_entropy("google")


def test_longest_label_ignores_the_tld():
    assert longest_label("update.microsoft.com") == "microsoft"
    assert longest_label("x8f2kq9zpl3m1a0b.xyz") == "x8f2kq9zpl3m1a0b"


# ---------- the rule file ----------
def test_extra_yaml_keys_go_to_params():
    rule = load_rule(RULE_PATH)
    assert rule.params["entropy_threshold"] == 3.0
    assert rule.params["min_length"] == 12


# ---------- the detector ----------
def test_burst_of_random_domains_triggers_alert():
    alerts = detect_dns_entropy(make_queries("192.168.56.20", RANDOM_DOMAINS, 5), load_rule(RULE_PATH))
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_name == "dns_high_entropy"
    assert a.mitre_id == "T1071.004"
    assert a.severity == "medium"
    assert a.src_ip == "192.168.56.20"
    assert a.count == 6
    assert "entropy" in a.evidence[0].extra         # the score is saved for the report


def test_normal_domains_do_not_trigger():
    alerts = detect_dns_entropy(make_queries("192.168.56.20", NORMAL_DOMAINS * 3, 2), load_rule(RULE_PATH))
    assert alerts == []


def test_same_random_domain_repeated_is_not_enough():
    # one random-looking name asked 20 times is ONE domain, not many
    alerts = detect_dns_entropy(make_queries("192.168.56.20", [RANDOM_DOMAINS[0]] * 20, 1), load_rule(RULE_PATH))
    assert alerts == []


def test_slow_random_queries_do_not_trigger():
    # one random domain every 60 s: the 120 s window never holds 5 of them
    alerts = detect_dns_entropy(make_queries("192.168.56.20", RANDOM_DOMAINS, 60), load_rule(RULE_PATH))
    assert alerts == []


def test_random_subdomains_of_one_domain_trigger():
    alerts = detect_dns_entropy(make_queries("192.168.56.20", TUNNEL_DOMAINS, 3), load_rule(RULE_PATH))
    assert len(alerts) == 1
    assert alerts[0].count == 6


def test_each_host_is_counted_separately():
    events = (make_queries("192.168.56.20", RANDOM_DOMAINS, 5)
              + make_queries("192.168.56.30", NORMAL_DOMAINS, 5))
    alerts = detect_dns_entropy(events, load_rule(RULE_PATH))
    assert [a.src_ip for a in alerts] == ["192.168.56.20"]


# Runs only if you already generated the demo data (otherwise it is skipped, not failed)
@pytest.mark.skipif(not Path("samples/demo/attack.pcap").exists(), reason="demo data not generated")
def test_demo_pcap_finds_the_victim_only():
    alerts = detect_dns_entropy(read_pcap("samples/demo/attack.pcap"), load_rule(RULE_PATH))
    assert len(alerts) == 1
    assert alerts[0].src_ip == "192.168.56.20"
    assert alerts[0].count == 12