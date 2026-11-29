import json
from pathlib import Path

import pytest

from pyhunter.cli import main

PCAP = "samples/demo/attack.pcap"
AUTHLOG = "samples/demo/auth_attack.log"
demo_exists = Path(PCAP).exists() and Path(AUTHLOG).exists()


def test_no_evidence_given_is_an_error(capsys):
    assert main([]) == 2
    assert "error" in capsys.readouterr().err


@pytest.mark.skipif(not demo_exists, reason="demo data not generated")
def test_cli_writes_both_report_files(tmp_path, capsys):
    out = tmp_path / "report"
    rc = main(["--pcap", PCAP, "--authlog", AUTHLOG, "--offline",
              "--out", str(out), "--cache", str(tmp_path / "vt.json")])
    assert rc == 0
    assert out.with_suffix(".json").exists()
    assert out.with_suffix(".html").exists()
    data = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))
    assert data["summary"]["alerts"] == 4
    assert "CRITICAL" in capsys.readouterr().out