from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

TEMPLATE_DIR = Path(__file__).parent / "templates"


def _clock(iso_text):
    """'2026-11-20T10:02:14' -> '10:02:14'."""
    return datetime.fromisoformat(iso_text).strftime("%H:%M:%S")


def _day(iso_text):
    """'2026-11-20T10:02:14' -> '20 Nov 2026'."""
    return datetime.fromisoformat(iso_text).strftime("%d %b %Y")


def _duration(first_iso, last_iso):
    """Human duration between two ISO times: '52 s', '4 min 10 s'."""
    seconds = int((datetime.fromisoformat(last_iso) - datetime.fromisoformat(first_iso)).total_seconds())
    if seconds < 60:
        return f"{seconds} s"
    minutes, rest = divmod(seconds, 60)
    return f"{minutes} min {rest} s" if rest else f"{minutes} min"


def describe_reputation(rep):
    """Turn a VirusTotal record into one honest sentence for the report."""
    status = rep.get("status", "not_checked")
    if status == "ok":
        text = (f"{rep.get('malicious', 0)} malicious and {rep.get('suspicious', 0)} suspicious "
                f"verdicts out of {sum(rep.get(k, 0) for k in ('malicious', 'suspicious', 'harmless', 'undetected'))} engines")
        extra = [x for x in (rep.get("country"), rep.get("as_owner")) if x]
        return text + (f" ({', '.join(extra)})" if extra else "")
    messages = {
        "private": "Private lab address: VirusTotal cannot know it, so it was not queried.",
        "offline_no_data": "Offline mode: no cached answer for this IP.",
        "no_api_key": "No VirusTotal API key was set, so this IP was not checked.",
        "not_found": "VirusTotal has never seen this IP.",
        "rate_limited": "VirusTotal rate limit reached: not checked.",
        "error": "The VirusTotal lookup failed (network or service error).",
        "invalid": "Not a valid IP address.",
        "not_checked": "Reputation was not checked.",
    }
    return messages.get(status, f"Unknown status: {status}")


def _reputation_tone(rep):
    """Colour hint for the template: 'bad', 'good' or 'neutral'."""
    if rep.get("status") != "ok":
        return "neutral"
    return "bad" if rep.get("malicious", 0) + rep.get("suspicious", 0) > 0 else "good"


def _extra_text(extra):
    """{'src_port': 51022} -> 'src_port=51022' (empty string if nothing)."""
    return ", ".join(f"{k}={v}" for k, v in (extra or {}).items())


def render_html(report):
    """Turn the report dictionary (from build_report) into one self-contained HTML string."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "j2"]),   # evidence comes from logs: never trust it
        trim_blocks=True, lstrip_blocks=True,
    )
    env.filters.update({
        "clock": _clock, "day": _day, "reputation_text": describe_reputation,
        "reputation_tone": _reputation_tone, "extra_text": _extra_text,
    })
    env.globals["duration"] = _duration
    return env.get_template("report.html.j2").render(r=report)


def write_html(report, path):
    """Save the HTML report and return its path."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(report), encoding="utf-8")
    return path