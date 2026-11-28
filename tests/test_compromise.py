from datetime import datetime, timedelta

from pyhunter.detection.compromise import detect_compromise
from pyhunter.detection.rules import load_rule
from pyhunter.models import Event

START = datetime(2026, 11, 20, 10, 2, 0)
RULE_PATH = "rules/ssh_compromise.yml"


def make_logins(ip, failures, success_after, step=1):
    """'failures' failed logins, 'step' s apart, then one success 'success_after' s after the last one."""
    events = [Event(START + timedelta(seconds=i * step), "auth.log", "auth_failure",
                    src_ip=ip, dst_port=22, user="root") for i in range(failures)]
    last = START + timedelta(seconds=(failures - 1) * step)
    events.append(Event(last + timedelta(seconds=success_after), "auth.log", "auth_success",
                        src_ip=ip, dst_port=22, user="root"))
    return events


def test_failures_then_success_is_critical():
    alerts = detect_compromise(make_logins("10.0.0.9", 20, 3), load_rule(RULE_PATH))
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_name == "ssh_bruteforce_success"
    assert a.severity == "critical"
    assert a.count == 20
    assert a.evidence[-1].event_type == "auth_success"   # the successful login is part of the proof
    assert len(a.evidence) == 21


def test_success_without_failures_is_ignored():
    events = [Event(START, "auth.log", "auth_success", src_ip="10.0.0.5", user="alice")]
    assert detect_compromise(events, load_rule(RULE_PATH)) == []


def test_one_typo_then_success_is_normal():
    # a user mistypes once then logs in: this is life, not an attack
    assert detect_compromise(make_logins("10.0.0.5", 1, 10), load_rule(RULE_PATH)) == []


def test_success_long_after_failures_is_ignored():
    # success 1 hour after the burst is outside the 5-minute window
    assert detect_compromise(make_logins("10.0.0.9", 20, 3600), load_rule(RULE_PATH)) == []


def test_success_from_another_ip_is_ignored():
    events = make_logins("10.0.0.9", 20, 3)[:-1]          # only the failures from .9
    events.append(Event(START + timedelta(seconds=30), "auth.log", "auth_success",
                        src_ip="10.0.0.77", user="root"))  # a different IP logs in
    assert detect_compromise(events, load_rule(RULE_PATH)) == []