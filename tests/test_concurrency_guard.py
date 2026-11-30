"""Ticket 10: sequential by default, guarded when Splunk correlation is on."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from fortiproxy_regression import settings


def test_default_run_is_sequential_without_splunk():
    run = settings.run_settings({})

    assert run.concurrency == 1
    assert run.splunk.enabled is False


def test_concurrency_above_one_is_rejected_when_splunk_is_enabled():
    run = settings.run_settings(
        {
            settings.SPLUNK_ENABLED_ENV: "1",
            settings.RUN_ID_ENV: "run-42",
            settings.CONCURRENCY_ENV: "2",
        }
    )

    with pytest.raises(settings.ConcurrencyGuardError) as error:
        settings.validate_run(run)

    assert "concurrency" in str(error.value)
    assert "Splunk" in str(error.value)


def test_pytest_rejects_guarded_run_before_collecting_tests():
    repo_root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(dir=repo_root) as probe_dir:
        probe = Path(probe_dir) / "test_probe.py"
        probe.write_text("def test_never_runs():\n    assert True\n", encoding="utf-8")
        env = dict(os.environ)
        env.update(
            {
                settings.SPLUNK_ENABLED_ENV: "1",
                settings.RUN_ID_ENV: "run-42",
                settings.CONCURRENCY_ENV: "2",
            }
        )
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-o",
                "addopts=",
                str(probe),
            ],
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "concurrency" in output
    assert "Splunk" in output
    assert "test_never_runs" not in output
