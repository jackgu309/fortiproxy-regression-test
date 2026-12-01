"""Report contract: generated reports use the checked-in beautified theme."""

from pathlib import Path


def test_offline_and_live_runs_apply_the_report_theme():
    root = Path(__file__).resolve().parents[1]
    ini = (root / "pytest.ini").read_text(encoding="utf-8")
    script = (root / "run-live-tests.ps1").read_text(encoding="utf-8")
    theme = (root / "report-theme.css").read_text(encoding="utf-8")

    assert "--css=report-theme.css" in ini
    assert "--css=report-theme.css" in script
    assert "REPORT THEME" in theme
    assert "--accent: #ff6a4d" in theme
