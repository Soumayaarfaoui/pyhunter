from datetime import datetime, timedelta
from pathlib import Path

import pytest

from pyhunter.detection.portscan import detect_portscan
from pyhunter.detection.rules import load_rule
from pyhunter.ingestion.pcap_reader import read_pcap
from pyhunter.models import Event

START = datetime(2026, 11, 20, 10, 0, 0)
RULE_PATH = "rules/portscan.yml"


def make_syns(src, ports, step):
    """Make one SYN Event per port, 'step' seconds apart, all from the same source IP."""
    return [
        Event(START + timedelta(seconds=i * step), "pcap", "tcp_syn",
              src_ip=src, dst_ip="192.168.56.20", dst_port=p)
        for i, p in enumerate(ports)
    ]


def test_fast_scan_triggers_alert():
    # 30 different ports, 0.1 s apart = 3 seconds: clearly a scan
    alerts = detect_portscan(make_syns("10.0.0.9", range(1, 31), 0.1), load_rule(RULE_PATH))
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_name == "port_scan"
    assert a.mitre_id == "T1046"
    assert a.severity == "medium"
    assert a.count == 30


def test_repeated_same_port_is_not_a_scan():
    # 50 connections to ONE port is normal use of a service, not a scan
    alerts = detect_portscan(make_syns("10.0.0.9", [22] * 50, 0.1), load_rule(RULE_PATH))
    assert alerts == []


def test_few_ports_are_normal():
    # SSH, web and HTTPS in 3 seconds: normal browsing
    alerts = detect_portscan(make_syns("10.0.0.9", [22, 80, 443], 1), load_rule(RULE_PATH))
    assert alerts == []


def test_slow_scan_stays_under_threshold():
    # 1 port every 5 s: the 10 s window never holds more than 3 distinct ports
    alerts = detect_portscan(make_syns("10.0.0.9", range(1, 31), 5), load_rule(RULE_PATH))
    assert alerts == []


def test_each_ip_is_counted_separately():
    events = make_syns("10.0.0.9", range(1, 31), 0.1) + make_syns("10.0.0.5", [22, 80, 443], 1)
    alerts = detect_portscan(events, load_rule(RULE_PATH))
    assert [a.src_ip for a in alerts] == ["10.0.0.9"]   # only the scanner is reported


# Runs only if you already generated the demo data (otherwise it is skipped, not failed)
@pytest.mark.skipif(not Path("samples/demo/attack.pcap").exists(), reason="demo data not generated")
def test_demo_pcap_finds_the_attacker_only():
    alerts = detect_portscan(read_pcap("samples/demo/attack.pcap"), load_rule(RULE_PATH))
    assert len(alerts) == 1
    assert alerts[0].src_ip == "192.168.56.10"
    assert alerts[0].count == 100