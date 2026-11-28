from pathlib import Path

import pytest

from pyhunter.detection.engine import analyze, load_rules, run_rules

PCAP = "samples/demo/attack.pcap"
AUTHLOG = "samples/demo/auth_attack.log"
demo_exists = Path(PCAP).exists() and Path(AUTHLOG).exists()


def test_load_rules_reads_every_yml_file():
    rules = load_rules("rules")
    names = {r.name for r in rules}
    assert {"ssh_bruteforce", "port_scan", "dns_high_entropy", "ssh_bruteforce_success"} <= names


def test_empty_folder_raises(tmp_path):
    with pytest.raises(ValueError):
        load_rules(str(tmp_path))


def test_unknown_detector_raises(tmp_path):
    (tmp_path / "bad.yml").write_text(
        "name: bad\ndetector: magic\nevent_type: x\ngroup_by: src_ip\n"
        "threshold: 1\nwindow_seconds: 1\nseverity: low\nmitre: T0000\n")
    with pytest.raises(ValueError):
        run_rules([], load_rules(str(tmp_path)))


def test_rule_without_detector_line_raises(tmp_path):
    (tmp_path / "bad.yml").write_text(
        "name: bad\nevent_type: x\ngroup_by: src_ip\n"
        "threshold: 1\nwindow_seconds: 1\nseverity: low\nmitre: T0000\n")
    with pytest.raises(ValueError):
        run_rules([], load_rules(str(tmp_path)))


def test_no_evidence_means_no_alerts():
    events, alerts = analyze("rules")      # no files given
    assert events == [] and alerts == []


@pytest.mark.skipif(not demo_exists, reason="demo data not generated")
def test_full_demo_analysis_finds_the_whole_attack_story():
    events, alerts = analyze("rules", pcap=PCAP, authlog=AUTHLOG)
    # the story, in time order: scan, brute force, break-in, then strange DNS
    assert [a.rule_name for a in alerts] == [
        "port_scan", "ssh_bruteforce", "ssh_bruteforce_success", "dns_high_entropy"]
    assert [a.severity for a in alerts] == ["medium", "high", "critical", "medium"]
    assert [a.count for a in alerts] == [100, 50, 50, 12]
    # the attacker is behind the first three, the infected victim behind the DNS alert
    assert [a.src_ip for a in alerts] == [
        "192.168.56.10", "192.168.56.10", "192.168.56.10", "192.168.56.20"]


@pytest.mark.skipif(not demo_exists, reason="demo data not generated")
def test_normal_user_never_gets_an_alert():
    _, alerts = analyze("rules", pcap=PCAP, authlog=AUTHLOG)
    assert "192.168.56.30" not in {a.src_ip for a in alerts}