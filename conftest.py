"""Pytest wiring: evidence in the terminal and the HTML report."""

from html import escape

import pytest
from pytest_html import extras

from fortiproxy_regression import settings
from fortiproxy_regression.checks import check_policyid_case

EVIDENCE_BY_NODEID = {}


def pytest_configure(config):
    """Reject untrustworthy run settings before tests are collected."""
    try:
        settings.validate_run(settings.run_settings())
    except settings.ConcurrencyGuardError as error:
        raise pytest.UsageError(str(error)) from error


@pytest.fixture
def record_evidence(request):
    """Attach case evidence to the current test's report."""

    def _record(evidence):
        request.node._frt_evidence = evidence
        EVIDENCE_BY_NODEID[request.node.nodeid] = evidence

    return _record


@pytest.fixture
def assert_policyid(record_evidence):
    """Assert the case's Policy ID, or skip with manual lookup details."""

    def _assert(evidence, **kwargs):
        result = check_policyid_case(evidence, **kwargs)
        record_evidence(evidence)
        if result.status == "skipped":
            pytest.skip(result.reason)
        assert result.status == "passed", result.reason
        return result

    return _assert


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if call.when != "call":
        return
    evidence = getattr(item, "_frt_evidence", None)
    if evidence is not None:
        report.extras = list(getattr(report, "extras", [])) + [
            extras.html(
                f"<pre>Evidence: {escape(evidence.format_text())}</pre>"
            )
        ]


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    if not EVIDENCE_BY_NODEID:
        return
    terminalreporter.write_sep("-", "FortiProxy evidence")
    for nodeid, evidence in EVIDENCE_BY_NODEID.items():
        terminalreporter.write_line(f"{nodeid}: {evidence.format_text()}")
