"""Pytest wiring: evidence in the terminal and the HTML report."""

from html import escape

import pytest
from pytest_html import extras

from fortiproxy_regression import settings, suite
from fortiproxy_regression.checks import check_policyid_case, is_blocked_response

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
        record_evidence(evidence)
        result = check_policyid_case(evidence, **kwargs)
        if result.status == "skipped":
            pytest.skip(result.reason)
        assert result.status == "passed", result.reason
        return result

    return _assert


def _evidence_report_html(evidence):
    """Render the triage fields that must be visible in the HTML report."""
    verification = evidence.policyid_verification
    skipped_reason = (
        verification.reason
        if verification is not None and verification.status == "skipped"
        else "none"
    )
    blocked_details = (
        f"detected={is_blocked_response(evidence)} "
        f"status={evidence.status_code} "
        f"headers={evidence.headers!r} "
        f"body_excerpt={evidence.body_excerpt!r}"
    )
    return (
        "<pre>"
        f"Evidence: {escape(evidence.format_text())}\n"
        f"Observed certificate issuer: {escape(str(evidence.certificate_issuer))}\n"
        f"Blocked Response evidence: {escape(blocked_details)}\n"
        f"Skipped Policy ID reason: {escape(skipped_reason)}"
        "</pre>"
    )


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if call.when != "call":
        return
    evidence = getattr(item, "_frt_evidence", None)
    if evidence is not None:
        report.extras = list(getattr(report, "extras", [])) + [
            extras.html(_evidence_report_html(evidence))
        ]


def pytest_html_results_summary(prefix, summary, postfix, session):
    """Show the requirement mapping and evidence guide in the HTML report."""
    rows = "".join(
        "<tr>"
        f"<td>{escape(requirement)}</td>"
        f"<td>{escape(case)}</td>"
        f"<td>{escape(coverage)}</td>"
        "</tr>"
        for requirement, case, coverage in suite.REQUIREMENT_COVERAGE_ROWS
    )
    prefix.append(
        "<h2>Requirement coverage</h2>"
        '<table id="frt-requirement-coverage">'
        "<thead><tr><th>Original requirement</th><th>Implemented case</th>"
        "<th>Coverage</th></tr></thead>"
        f"<tbody>{rows}</tbody>"
        "</table>"
    )

    field_rows = "".join(
        "<tr>"
        f"<td>{escape(field)}</td>"
        f"<td>{escape(explanation)}</td>"
        "</tr>"
        for field, explanation in suite.EVIDENCE_FIELD_GUIDE_ROWS
    )
    prefix.append(
        "<h2>Evidence field guide</h2>"
        '<table id="frt-field-guide">'
        "<thead><tr><th>Field</th><th>Meaning</th></tr></thead>"
        f"<tbody>{field_rows}</tbody>"
        "</table>"
    )


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    if not EVIDENCE_BY_NODEID:
        return
    terminalreporter.write_sep("-", "FortiProxy evidence")
    for nodeid, evidence in EVIDENCE_BY_NODEID.items():
        terminalreporter.write_line(f"{nodeid}: {evidence.format_text()}")
