"""Ticket 10: short usage guide for local and internal-host runs."""

from pathlib import Path


def test_usage_guide_explains_install_local_and_internal_windows_host():
    root = Path(__file__).resolve().parents[1]
    guide = (root / "README.md").read_text(encoding="utf-8")
    requirements = (root / "requirements.txt").read_text(encoding="utf-8")

    assert "pip install -r requirements.txt" in guide
    assert "python -m pytest" in guide
    assert "-m live" in guide
    assert "Windows" in guide
    assert "FRT_SPLUNK_ENABLED" in guide
    assert "FRT_CONCURRENCY" in guide
    assert "report.html" in guide
    for package in (
        "pytest==",
        "pytest-html==",
        "requests==",
        "beautifulsoup4==",
        "cryptography==",
        "requests-negotiate-sspi==",
    ):
        assert package in requirements
