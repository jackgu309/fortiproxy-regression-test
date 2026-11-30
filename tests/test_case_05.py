"""Case 05: Blocked Response detection on bad-category pan.baidu.com."""

import pytest

from fortiproxy_regression import settings
from fortiproxy_regression.checks import check_bad_category_case
from fortiproxy_regression.evidence import Evidence
from fortiproxy_regression.executor import execute_case

CASE = settings.CASES[settings.CASE_05_CATEGORY_FILTERING_BAD]


def test_offline_blocked_response_accepts_configured_keyword_in_body(
    record_evidence,
):
    keyword = settings.BLOCKED_RESPONSE_KEYWORDS[0]

    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=200,
            headers={"content-type": "text/html"},
            body_excerpt=f"<html>{keyword}</html>",
            final_url=case.target_url,
        )

    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        collector=_collect,
    )
    record_evidence(evidence)

    check_bad_category_case(evidence)


def test_offline_blocked_response_accepts_configured_keyword_in_header(
    record_evidence,
):
    keyword = settings.BLOCKED_RESPONSE_KEYWORDS[0]

    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=200,
            headers={"x-block-reason": keyword},
            body_excerpt="<html>ordinary content</html>",
            final_url=case.target_url,
        )

    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        collector=_collect,
    )
    record_evidence(evidence)

    check_bad_category_case(evidence)


def test_offline_blocked_response_accepts_configured_status_code(record_evidence):
    status_code = next(iter(settings.BLOCKED_RESPONSE_STATUS_CODES))

    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=status_code,
            headers={"content-type": "text/html"},
            body_excerpt="<html>ordinary content</html>",
            final_url=case.target_url,
        )

    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        collector=_collect,
    )
    record_evidence(evidence)

    check_bad_category_case(evidence)


@pytest.mark.parametrize(
    "error",
    [
        "connection reset by peer",
        "HTTPSConnectionPool(host='pan.baidu.com', port=443): Read timed out.",
        "Temporary failure in name resolution: pan.baidu.com",
    ],
)
def test_offline_connection_failure_never_counts_as_block(record_evidence, error):
    status_code = next(iter(settings.BLOCKED_RESPONSE_STATUS_CODES))
    keyword = settings.BLOCKED_RESPONSE_KEYWORDS[0]

    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=status_code,
            headers={"x-block-reason": keyword},
            body_excerpt=f"<html>{keyword}</html>",
            final_url=case.target_url,
            error=error,
        )

    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        collector=_collect,
    )
    record_evidence(evidence)

    with pytest.raises(AssertionError) as error_info:
        check_bad_category_case(evidence)

    assert error in str(error_info.value)


def test_offline_evidence_report_includes_headers_and_body_excerpt(record_evidence):
    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=200,
            headers={"x-block-reason": "Fortinet block page"},
            body_excerpt="<html>block page excerpt</html>",
            final_url=case.target_url,
        )

    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        collector=_collect,
    )
    record_evidence(evidence)

    summary = evidence.format_text()
    assert "x-block-reason" in summary
    assert "Fortinet block page" in summary
    assert "block page excerpt" in summary


def test_offline_ordinary_success_is_not_a_blocked_response(record_evidence):
    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=200,
            headers={"content-type": "text/html"},
            body_excerpt="<html>ordinary content</html>",
            final_url=case.target_url,
        )

    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        collector=_collect,
    )
    record_evidence(evidence)

    with pytest.raises(AssertionError) as error_info:
        check_bad_category_case(evidence)

    assert "no Blocked Response" in str(error_info.value)


@pytest.mark.live
def test_bad_category_block_live(record_evidence):
    """End-to-end case; requires an internal Windows host with proxy access."""
    evidence = execute_case(CASE.case_id, CASE.node, CASE.port)
    record_evidence(evidence)

    check_bad_category_case(evidence)
