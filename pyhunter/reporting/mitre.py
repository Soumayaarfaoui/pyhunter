"""Knowledge tables: what each MITRE ATT&CK technique means, and what an analyst should do."""

# MITRE ATT&CK techniques used by PyHunter (names and tactics checked on attack.mitre.org)
MITRE = {
    "T1110": {"name": "Brute Force", "tactic": "Credential Access"},
    "T1046": {"name": "Network Service Discovery", "tactic": "Discovery"},
    "T1071.004": {"name": "Application Layer Protocol: DNS", "tactic": "Command and Control"},
}

# Recommended first actions, written per RULE (two rules can share one technique but need
# different advice: a failed brute force and a successful one are not the same emergency).
ACTIONS = {
    "ssh_bruteforce": [
        "Block the source IP at the firewall, or enable an automatic ban tool such as fail2ban.",
        "Search the authentication log for any successful login from this IP.",
        "Disable SSH password login and use key-based authentication.",
        "Enforce account lockout and multi-factor authentication where possible.",
    ],
    "port_scan": [
        "Block or rate-limit the source IP.",
        "Check which of the scanned ports answered: those are the exposed services.",
        "Close or firewall every port that does not need to be reachable.",
        "Watch for follow-up attacks (login attempts) from the same IP.",
    ],
    "ssh_bruteforce_success": [
        "Treat the host as COMPROMISED: isolate it from the network now.",
        "Reset the passwords and keys of the accounts used, and look for new accounts, SSH keys and scheduled jobs.",
        "Review everything that happened on the host after the successful login.",
        "Block the source IP and disable SSH password login.",
    ],
    "dns_high_entropy": [
        "Find the process on the host that is making these DNS queries.",
        "Block the suspicious domains at the DNS resolver or firewall.",
        "Scan the host for malware and persistence; isolate it if the activity is confirmed.",
        "Check whether the names follow a known domain-generation pattern.",
    ],
}

DEFAULT_ACTIONS = ["Investigate the evidence, confirm whether the activity is expected, and escalate if not."]


def technique_info(technique_id):
    """Return id, name, tactic and link for a technique. Unknown ids get a safe fallback."""
    info = MITRE.get(technique_id, {"name": "Unknown technique", "tactic": "Unknown"})
    path = technique_id.replace(".", "/")                      # T1071.004 -> T1071/004
    return {"id": technique_id, "name": info["name"], "tactic": info["tactic"],
            "url": f"https://attack.mitre.org/techniques/{path}/"}


def actions_for(rule_name):
    """Recommended actions for a rule (a generic one if the rule is not in the table)."""
    return ACTIONS.get(rule_name, DEFAULT_ACTIONS)