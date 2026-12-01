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


def _append_summary_table(prefix, title, table_id, headers, rows):
    """Append one HTML table to the report summary prefix."""
    rendered_rows = "".join(
        "<tr>" + "".join(f"<td>{escape(value)}</td>" for value in row) + "</tr>"
        for row in rows
    )
    rendered_headers = "".join(f"<th>{escape(header)}</th>" for header in headers)
    prefix.append(
        f"<h2>{escape(title)}</h2>"
        f'<table id="{escape(table_id)}">'
        f"<thead><tr>{rendered_headers}</tr></thead>"
        f"<tbody>{rendered_rows}</tbody>"
        "</table>"
    )


def pytest_html_results_summary(prefix, summary, postfix, session):
    """Show the requirement mapping and evidence guide in the HTML report."""
    _append_summary_table(
        prefix,
        "Requirement coverage",
        "frt-requirement-coverage",
        ("Original requirement", "Implemented case", "Coverage"),
        suite.REQUIREMENT_COVERAGE_ROWS,
    )
    _append_summary_table(
        prefix,
        "Evidence field guide",
        "frt-field-guide",
        ("Field", "Meaning"),
        suite.EVIDENCE_FIELD_GUIDE_ROWS,
    )


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    if not EVIDENCE_BY_NODEID:
        return
    terminalreporter.write_sep("-", "FortiProxy evidence")
    for nodeid, evidence in EVIDENCE_BY_NODEID.items():
        terminalreporter.write_line(f"{nodeid}: {evidence.format_text()}")
