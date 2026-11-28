from dataclasses import dataclass, field
import yaml

# Fields EVERY rule must have
REQUIRED = ["name", "event_type", "group_by", "threshold",
            "window_seconds", "severity", "mitre"]
# Fields the Rule object knows about; any other key in the YAML goes into 'params'
KNOWN = REQUIRED + ["description"]


@dataclass
class Rule:
    name: str
    event_type: str
    group_by: str
    threshold: int
    window_seconds: int
    severity: str
    mitre: str
    description: str = ""
    # Extra settings that only some rules need (for example entropy_threshold for DNS)
    params: dict = field(default_factory=dict)


def load_rule(path):
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)

    if not isinstance(data, dict):
        raise ValueError(f"Rule file {path} is empty or not valid YAML")

    missing = [key for key in REQUIRED if key not in data]
    if missing:
        raise ValueError(f"Rule file {path} is missing: {', '.join(missing)}")

    # Every key we do not know goes into 'params' (a small dictionary)
    params = {key: value for key, value in data.items() if key not in KNOWN}

    return Rule(
        name=data["name"],
        event_type=data["event_type"],
        group_by=data["group_by"],
        threshold=int(data["threshold"]),
        window_seconds=int(data["window_seconds"]),
        severity=data["severity"],
        mitre=data["mitre"],
        description=data.get("description", ""),
        params=params,
    )