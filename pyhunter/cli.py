"""PyHunter command-line interface: evidence in, reports out, in one command."""
import argparse
import sys
from pathlib import Path

from pyhunter.detection.engine import analyze
from pyhunter.enrichment.virustotal import client_from_environment, enrich_alerts
from pyhunter.reporting.html_report import write_html
from pyhunter.reporting.json_report import write_json
from pyhunter.reporting.report_data import build_report


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="pyhunter",
        description="Detect attacks in PCAP and auth.log evidence, then write a JSON and HTML report.")
    p.add_argument("--pcap", help="Path to a .pcap file (network capture)")
    p.add_argument("--authlog", help="Path to an auth.log file (SSH login history)")
    p.add_argument("--rules", default="rules", help="Folder of .yml detection rules (default: rules)")
    p.add_argument("--out", default="reports/report",
                   help="Output path WITHOUT extension; produces <out>.json and <out>.html")
    p.add_argument("--offline", action="store_true",
                   help="Never contact VirusTotal; use the local cache only")
    p.add_argument("--cache", default="cache/vt_cache.json", help="VirusTotal cache file path")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    if not args.pcap and not args.authlog:
        print("error: give at least one of --pcap or --authlog", file=sys.stderr)
        return 2

    print(f"[1/4] Reading evidence and running {args.rules}/ rules ...")
    events, alerts = analyze(args.rules, pcap=args.pcap, authlog=args.authlog)
    print(f"      {len(events)} events analyzed, {len(alerts)} alert(s) found")

    print(f"[2/4] Checking IP reputation ({'offline' if args.offline else 'online'} mode) ...")
    client = client_from_environment(offline=args.offline, cache_path=args.cache)
    enrich_alerts(alerts, client)

    print("[3/4] Building the report ...")
    inputs = {"pcap": args.pcap, "authlog": args.authlog, "rules_dir": args.rules}
    report = build_report(alerts, events, inputs=inputs)

    print("[4/4] Writing files ...")
    json_path = write_json(report, Path(args.out).with_suffix(".json"))
    html_path = write_html(report, Path(args.out).with_suffix(".html"))
    print(f"      {json_path}")
    print(f"      {html_path}")

    print(f"\nResult: {report['summary']['alerts']} alert(s), "
          f"highest severity: {report['summary']['highest_severity'].upper()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())