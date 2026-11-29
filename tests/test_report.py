import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from pyhunter.detection.engine import analyze, load_rules
from pyhunter.enrichment.virustotal import VirusTotalClient, enrich_alerts
from pyhunter.models import Alert, Event
from pyhunter.reporting.json_report import write_json
from pyhunter.reporting.mitre import ACTIONS, MITRE, actions_for, technique_info
from pyhunter.reporting.report_data import build_report

T0 = datetime(2026, 11, 20, 10, 0, 0)
NOW = datetime(2026, 11, 28, 12, 0, 0)


def make_alert(rule, severity, mitre, minutes, count=5, evidence=None, ip="10.0.0.9"):
    start = T0 + timedelta(minutes=minutes)
    return Alert(rule, severity, mitre, ip, start, start + timedelta(seconds=30), count,
                 evidence=evidence or [])


# ---------- MITRE knowledge ----------
def test_known_technique_has_name_tactic_and_link():
    info = technique_info("T1110")
    assert info["name"] == "Brute Force"
    assert info["tactic"] == "Credential Access"
    assert info["url"] == "https://attack.mitre.org/techniques/T1110/"


def test_sub_technique_link_uses_a_slash():
    assert technique_info("T1071.004")["url"] == "https://attack.mitre.org/techniques/T1071/004/"


def test_unknown_technique_has_a_safe_fallback():
    info = technique_info("T9999")
    assert info["name"] == "Unknown technique" and info["tactic"] == "Unknown"


def test_unknown_rule_gets_generic_actions():
    assert len(actions_for("some_new_rule")) == 1


def test_every_shipped_rule_is_fully_documented():
    # A new rule file must come with a MITRE entry and recommended actions, or this test fails
    for rule in load_rules("rules"):
        assert rule.mitre in MITRE, f"{rule.name}: {rule.mitre} is missing from MITRE"
        assert rule.name in ACTIONS, f"{rule.name} has no recommended actions"


# ---------- the report dictionary ----------
def test_report_has_the_expected_structure():
    report = build_report([make_alert("port_scan", "medium", "T1046", 0)], events=[1, 2, 3],
                          inputs={"pcap": "a.pcap"}, now=NOW)
    assert report["tool"] == "PyHunter"
    assert report["generated_at"] == "2026-11-28T12:00:00"
    assert report["inputs"] == {"pcap": "a.pcap"}
    assert report["summary"]["events_analyzed"] == 3
    assert report["summary"]["alerts"] == 1
    alert = report["alerts"][0]
    assert alert["mitre"]["name"] == "Network Service Discovery"
    assert alert["recommended_actions"] == ACTIONS["port_scan"]


def test_alerts_are_sorted_by_severity_but_ids_follow_time():
    alerts = [make_alert("port_scan", "medium", "T1046", 0),
              make_alert("ssh_bruteforce", "high", "T1110", 2),
              make_alert("ssh_bruteforce_success", "critical", "T1110", 3)]
    report = build_report(alerts, now=NOW)
    assert [a["severity"] for a in report["alerts"]] == ["critical", "high", "medium"]
    assert [a["id"] for a in report["alerts"]] == ["PH-003", "PH-002", "PH-001"]
    assert [t["id"] for t in report["timeline"]] == ["PH-001", "PH-002", "PH-003"]
    assert report["summary"]["highest_severity"] == "critical"
    assert report["summary"]["by_severity"] == {"critical": 1, "high": 1, "medium": 1, "low": 0}


def test_tactics_follow_the_attack_in_time_order_without_repeats():
    alerts = [make_alert("port_scan", "medium", "T1046", 0),
              make_alert("ssh_bruteforce", "high", "T1110", 2),
              make_alert("ssh_bruteforce_success", "critical", "T1110", 3),
              make_alert("dns_high_entropy", "medium", "T1071.004", 6)]
    assert build_report(alerts, now=NOW)["summary"]["tactics"] == [
        "Discovery", "Credential Access", "Command and Control"]


def test_evidence_is_only_a_sample_but_the_total_is_kept():
    events = [Event(T0 + timedelta(seconds=i), "pcap", "tcp_syn", src_ip="10.0.0.9", dst_port=i)
              for i in range(100)]
    report = build_report([make_alert("port_scan", "medium", "T1046", 0, evidence=events)], now=NOW)
    alert = report["alerts"][0]
    assert alert["evidence_total"] == 100
    assert len(alert["evidence"]) == 10
    assert alert["evidence"][0]["event_type"] == "tcp_syn"


def test_alert_that_was_never_enriched_says_not_checked():
    report = build_report([make_alert("port_scan", "medium", "T1046", 0)], now=NOW)
    assert report["alerts"][0]["reputation"] == {"status": "not_checked"}


def test_empty_report_is_valid():
    report = build_report([], now=NOW)
    assert report["summary"]["alerts"] == 0
    assert report["summary"]["highest_severity"] == "none"
    assert report["alerts"] == [] and report["timeline"] == []


# ---------- the JSON file ----------
def test_json_file_is_valid_and_matches_the_report(tmp_path):
    report = build_report([make_alert("port_scan", "medium", "T1046", 0)], now=NOW)
    path = write_json(report, tmp_path / "out" / "report.json")     # the folder does not exist yet
    assert path.exists()
    assert json.loads(path.read_text(encoding="utf-8")) == report


# ---------- the whole demo ----------
@pytest.mark.skipif(not Path("samples/demo/attack.pcap").exists(), reason="demo data not generated")
def test_demo_report_tells_the_whole_story(tmp_path):
    events, alerts = analyze("rules", pcap="samples/demo/attack.pcap", authlog="samples/demo/auth_attack.log")
    enrich_alerts(alerts, VirusTotalClient(offline=True, cache_path=str(tmp_path / "vt.json")))
    report = build_report(alerts, events, now=NOW)
    s = report["summary"]
    assert s["events_analyzed"] == 173 and s["alerts"] == 4
    assert s["highest_severity"] == "critical"
    assert s["by_severity"] == {"critical": 1, "high": 1, "medium": 2, "low": 0}
    assert s["source_ips"] == ["192.168.56.10", "192.168.56.20"]
    assert s["tactics"] == ["Discovery", "Credential Access", "Command and Control"]
    assert [a["id"] for a in report["alerts"]] == ["PH-003", "PH-002", "PH-001", "PH-004"]
    assert {a["reputation"]["status"] for a in report["alerts"]} == {"private"}