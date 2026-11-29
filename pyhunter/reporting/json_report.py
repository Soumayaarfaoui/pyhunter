import json
from pathlib import Path


def write_json(report, path):
    """Save the report dictionary as a readable JSON file and return its path."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)      # create the folder if it does not exist
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)   # indent=2 makes it easy to read
    return path