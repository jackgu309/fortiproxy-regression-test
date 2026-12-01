"""Report contract: generated reports use the checked-in beautified theme."""

from pathlib import Path


def test_live_run_applies_the_self_contained_report_theme():
    root = Path(__file__).resolve().parents[1]
    ini = (root / "pytest.ini").read_text(encoding="utf-8")
    script = (root / "run-live-tests.ps1").read_text(encoding="utf-8")
    theme = (root / "report-theme.css").read_text(encoding="utf-8")

    assert "--css=report-theme.css" not in ini
    assert "--css=report-theme.css" in script
    assert "REPORT THEME" in theme
    assert "--accent: #ff6a4d" in theme
    assert "@import url('https://fonts.googleapis.com/css2?family=Archivo" in theme
