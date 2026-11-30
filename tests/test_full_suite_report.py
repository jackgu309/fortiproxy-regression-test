"""Ticket 10: the HTML report carries triage evidence for every case."""

import os
import subprocess
import sys
from pathlib import Path

from fortiproxy_regression import suite


def test_html_report_shows_scenario_issuer_block_and_policyid_reasons(tmp_path):
    repo_root = Path(__file__).resolve().parents[1]
    report = tmp_path / "report.html"
    env = dict(os.environ)
    env.pop("FRT_SPLUNK_ENABLED", None)
    env.pop("FRT_CONCURRENCY", None)

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-o",
            "addopts=",
            "--html",
            str(report),
            "--self-contained-html",
            "tests/test_full_suite_integration.py",
        ],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    html = report.read_text(encoding="utf-8")
    for scenario_id in suite.scenario_ids():
        assert scenario_id in html
    assert "case-12-banned-file-block-app" in html
    assert "shghuiyu04:7777" in html
    assert "Observed certificate issuer:" in html
    assert "Morgan Stanley Prod COD S2 SSL Inspection CA 01" in html
    assert "Blocked Response evidence:" in html
    assert "Fortinet" in html
    assert "Skipped Policy ID reason:" in html
    assert "Policy ID assertion skipped" in html
