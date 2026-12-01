"""Report contract: the HTML report shows the requirement-to-case mapping."""

import conftest
from fortiproxy_regression import suite

EXPECTED_ROWS = (
    (
        "User Proxy SSL interception（9999/9090）",
        "case-01-ssl-interception-non-auth (9090) + case-02-ssl-interception-auth (9999)",
        "4 nodes × 2 ports",
    ),
    (
        "App Proxy SSL interception（8888/8080/7777）",
        "case-ssl-interception-app",
        "4 nodes × 3 ports",
    ),
    (
        "User Proxy bypass",
        "case-04-ssl-interception-bypass",
        "4 nodes × 2 ports",
    ),
    (
        "Good category",
        "case-04-category-filtering-good",
        "8 endpoints",
    ),
    (
        "Bad category",
        "case-05-category-filtering-bad",
        "8 endpoints",
    ),
    (
        "Allowlist user / app",
        "case-06-customized-allowlist-user / case-06-customized-allowlist-app",
        "8 + 12 endpoints",
    ),
    (
        "Blocklist user",
        "case-07-customized-blocklist-user",
        "8 endpoints",
    ),
    (
        "Blocklist app",
        "case-08-customized-blocklist-app",
        "12 endpoints",
    ),
    (
        "Banned exe block user",
        "case-09-banned-file-block",
        "8 endpoints",
    ),
    (
        "MSI exception",
        "case-10-banned-file-exception",
        "8 endpoints",
    ),
    (
        "PDF download",
        "case-11-not-banned-file",
        "8 endpoints",
    ),
    (
        "Banned file block app",
        "case-12-banned-file-block-app",
        "12 endpoints",
    ),
)


def test_report_summary_contains_requirement_coverage_mapping():
    prefix, summary, postfix = [], [], []

    conftest.pytest_html_results_summary(prefix, summary, postfix, None)

    assert len(suite.REQUIREMENT_COVERAGE_ROWS) == len(EXPECTED_ROWS)

    rendered = "".join(prefix + summary + postfix)
    for requirement, case, coverage in EXPECTED_ROWS:
        assert requirement in rendered
        assert case in rendered
        assert coverage in rendered
