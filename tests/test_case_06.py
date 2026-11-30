"""Cases 04-08: Category-based and Customized Category Filtering matrix."""

from datetime import datetime, timedelta, timezone

import pytest

from fortiproxy_regression import checks, settings
from fortiproxy_regression.evidence import Evidence
from fortiproxy_regression.executor import execute_case
from fortiproxy_regression.policyid import FakePolicyIdAdapter, TimeWindow


USER_PROXY_NODES = ("shghuiyu01", "shghuiyu02", "bjvhuiyu01", "bjvhuiyu02")
USER_PROXY_PORTS = (9090, 9999)
APP_PROXY_NODES = ("shghuiyu03", "shghuiyu04", "bjvhuiyu03", "bjvhuiyu04")
APP_PROXY_PORTS = (8080, 8888, 7777)
FILTERING_CASE_IDS = (
    settings.CASE_04_CATEGORY_FILTERING_GOOD,
    settings.CASE_05_CATEGORY_FILTERING_BAD,
    settings.CASE_06_CUSTOMIZED_ALLOWLIST_USER,
    settings.CASE_06_CUSTOMIZED_ALLOWLIST_APP,
    settings.CASE_07_CUSTOMIZED_BLOCKLIST_USER,
    settings.CASE_08_CUSTOMIZED_BLOCKLIST_APP,
)
ALLOWED_FILTERING_CASE_IDS = frozenset(
    {
        settings.CASE_04_CATEGORY_FILTERING_GOOD,
        settings.CASE_06_CUSTOMIZED_ALLOWLIST_USER,
        settings.CASE_06_CUSTOMIZED_ALLOWLIST_APP,
    }
)
FILTERING_TARGETS = tuple(
    (case_id, target.node, target.port)
    for case_id in FILTERING_CASE_IDS
    for target in settings.CASE_TARGETS_BY_ID[case_id]
)
ENABLED_SPLUNK = settings.SplunkSettings(
    enabled=True, time_window_minutes=5, run_id="run-42"
)
LOOKUP_START = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
LOOKUP_WINDOW = TimeWindow(
    start=LOOKUP_START, end=LOOKUP_START + timedelta(minutes=5)
)


def _target(case_id, node, port):
    return next(
        target
        for target in settings.CASE_TARGETS_BY_ID[case_id]
        if (target.node, target.port) == (node, port)
    )


def _evidence(case_id, node, port, **overrides):
    target = _target(case_id, node, port)
    values = {
        "case_id": case_id,
        "node": node,
        "port": port,
        "target_url": target.target_url,
        "status_code": 200,
        "headers": {"content-type": "text/html"},
        "body_excerpt": "<html>ordinary content</html>",
        "final_url": target.target_url,
    }
    values.update(overrides)
    return Evidence(**values)


def test_good_category_case_covers_every_user_proxy_node_and_port():
    case_id = getattr(settings, "CASE_04_CATEGORY_FILTERING_GOOD", None)
    assert case_id == "case-04-category-filtering-good"

    targets = settings.CASE_TARGETS_BY_ID[case_id]

    assert {
        (target.node, target.port) for target in targets
    } == {(node, port) for node in USER_PROXY_NODES for port in USER_PROXY_PORTS}
    assert {target.target_url for target in targets} == {"https://www.baidu.com"}


def test_executor_selects_good_category_target_for_another_node_and_port():
    case_id = settings.CASE_04_CATEGORY_FILTERING_GOOD
    target = next(
        item
        for item in settings.CASE_TARGETS_BY_ID[case_id]
        if (item.node, item.port) == ("bjvhuiyu02", 9999)
    )
    seen = []

    def _collect(case):
        seen.append(case)
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=200,
        )

    evidence = execute_case(
        case_id,
        target.node,
        target.port,
        collector=_collect,
        splunk=settings.SplunkSettings(enabled=False),
    )

    assert seen[0].proxy_host == "bjvhuiyu02.test.com.cn"
    assert seen[0].auth_mode == settings.AUTH_MODE_NEGOTIATE
    assert (evidence.node, evidence.port) == ("bjvhuiyu02", 9999)


def test_offline_good_category_accepts_http_success(record_evidence):
    evidence = _evidence(
        settings.CASE_04_CATEGORY_FILTERING_GOOD, "shghuiyu02", 9090
    )
    record_evidence(evidence)

    checks.check_allowed_filtering_case(evidence)


def test_offline_good_category_rejects_connection_failure(record_evidence):
    evidence = _evidence(
        settings.CASE_04_CATEGORY_FILTERING_GOOD,
        "shghuiyu02",
        9090,
        status_code=200,
        error="connection reset by peer",
    )
    record_evidence(evidence)

    with pytest.raises(AssertionError, match="connection reset by peer"):
        checks.check_allowed_filtering_case(evidence)


def test_good_category_records_expected_policyid(assert_policyid):
    evidence = execute_case(
        settings.CASE_04_CATEGORY_FILTERING_GOOD,
        "shghuiyu02",
        9090,
        collector=lambda case: _evidence(case.case_id, case.node, case.port),
        splunk=ENABLED_SPLUNK,
    )

    result = assert_policyid(
        evidence,
        adapter=FakePolicyIdAdapter({evidence.query_marker: ["29"]}),
        splunk=ENABLED_SPLUNK,
        time_window=LOOKUP_WINDOW,
    )

    assert result.status == "passed"
    assert "policyid=29" in evidence.format_text()


def test_user_allowlist_case_covers_every_user_proxy_node_and_port():
    case_id = getattr(settings, "CASE_06_CUSTOMIZED_ALLOWLIST_USER", None)
    assert case_id == "case-06-customized-allowlist-user"

    targets = settings.CASE_TARGETS_BY_ID[case_id]

    assert {
        (target.node, target.port) for target in targets
    } == {(node, port) for node in USER_PROXY_NODES for port in USER_PROXY_PORTS}
    assert {target.target_url for target in targets} == {"https://www.real.com"}


def test_app_allowlist_case_covers_every_app_proxy_node_and_port():
    case_id = getattr(settings, "CASE_06_CUSTOMIZED_ALLOWLIST_APP", None)
    assert case_id == "case-06-customized-allowlist-app"

    targets = settings.CASE_TARGETS_BY_ID[case_id]

    assert {
        (target.node, target.port) for target in targets
    } == {(node, port) for node in APP_PROXY_NODES for port in APP_PROXY_PORTS}
    assert {target.target_url for target in targets} == {
        "https://www.foxitsoftware.cn"
    }
    assert all(
        target.auth_mode == settings.AUTH_MODE_NEGOTIATE
        for target in targets
        if target.port == 8888
    )
    assert all(
        target.auth_mode is None
        for target in targets
        if target.port in (8080, 7777)
    )


def test_user_blocklist_case_covers_every_user_proxy_node_and_port():
    case_id = getattr(settings, "CASE_07_CUSTOMIZED_BLOCKLIST_USER", None)
    assert case_id == "case-07-customized-blocklist-user"

    targets = settings.CASE_TARGETS_BY_ID[case_id]

    assert {
        (target.node, target.port) for target in targets
    } == {(node, port) for node in USER_PROXY_NODES for port in USER_PROXY_PORTS}
    assert {target.target_url for target in targets} == {"https://www.zhihu.com"}


def test_app_blocklist_case_covers_every_app_proxy_node_and_port():
    case_id = getattr(settings, "CASE_08_CUSTOMIZED_BLOCKLIST_APP", None)
    assert case_id == "case-08-customized-blocklist-app"

    targets = settings.CASE_TARGETS_BY_ID[case_id]

    assert {
        (target.node, target.port) for target in targets
    } == {(node, port) for node in APP_PROXY_NODES for port in APP_PROXY_PORTS}
    assert {target.target_url for target in targets} == {
        "https://www.msftconnecttests.com"
    }


def test_offline_customized_allowlist_accepts_http_success(record_evidence):
    evidence = _evidence(settings.CASE_06_CUSTOMIZED_ALLOWLIST_USER, "bjvhuiyu02", 9999)
    record_evidence(evidence)

    checks.check_allowed_filtering_case(evidence)


def test_offline_bad_category_blocked_path(record_evidence):
    evidence = _evidence(
        settings.CASE_05_CATEGORY_FILTERING_BAD,
        "bjvhuiyu02",
        9090,
        status_code=next(iter(settings.BLOCKED_RESPONSE_STATUS_CODES)),
    )
    record_evidence(evidence)

    checks.check_blocked_filtering_case(evidence)


def test_offline_customized_blocklist_accepts_blocked_response(record_evidence):
    keyword = settings.BLOCKED_RESPONSE_KEYWORDS[0]
    evidence = _evidence(
        settings.CASE_07_CUSTOMIZED_BLOCKLIST_USER,
        "bjvhuiyu01",
        9999,
        status_code=200,
        body_excerpt=f"<html>{keyword}</html>",
    )
    record_evidence(evidence)

    checks.check_blocked_filtering_case(evidence)


def test_offline_customized_blocklist_rejects_connection_failure(record_evidence):
    keyword = settings.BLOCKED_RESPONSE_KEYWORDS[0]
    evidence = _evidence(
        settings.CASE_08_CUSTOMIZED_BLOCKLIST_APP,
        "shghuiyu04",
        7777,
        status_code=403,
        body_excerpt=f"<html>{keyword}</html>",
        error="connection reset by peer",
    )
    record_evidence(evidence)

    with pytest.raises(AssertionError, match="connection reset by peer"):
        checks.check_blocked_filtering_case(evidence)


@pytest.mark.parametrize(
    ("case_id", "policyid"),
    [
        (settings.CASE_06_CUSTOMIZED_ALLOWLIST_USER, "129"),
        (settings.CASE_06_CUSTOMIZED_ALLOWLIST_APP, "16"),
        (settings.CASE_07_CUSTOMIZED_BLOCKLIST_USER, "26"),
        (settings.CASE_08_CUSTOMIZED_BLOCKLIST_APP, "299"),
    ],
)
def test_customized_filtering_records_expected_policyid(
    assert_policyid, case_id, policyid
):
    target = settings.CASES[case_id]
    evidence = execute_case(
        case_id,
        target.node,
        target.port,
        collector=lambda case: _evidence(case.case_id, case.node, case.port),
        splunk=ENABLED_SPLUNK,
    )

    result = assert_policyid(
        evidence,
        adapter=FakePolicyIdAdapter({evidence.query_marker: [policyid]}),
        splunk=ENABLED_SPLUNK,
        time_window=LOOKUP_WINDOW,
    )

    assert result.status == "passed"
    assert f"policyid={policyid}" in evidence.format_text()


@pytest.mark.parametrize(("case_id", "node", "port"), FILTERING_TARGETS)
def test_offline_every_filtering_target_matches_its_rule(
    record_evidence, case_id, node, port
):
    def _collect(case):
        if case_id in ALLOWED_FILTERING_CASE_IDS:
            return _evidence(case.case_id, case.node, case.port)
        keyword = settings.BLOCKED_RESPONSE_KEYWORDS[0]
        return _evidence(
            case.case_id,
            case.node,
            case.port,
            body_excerpt=f"<html>{keyword}</html>",
            status_code=200,
        )

    evidence = execute_case(
        case_id,
        node,
        port,
        collector=_collect,
        splunk=settings.SplunkSettings(enabled=False),
    )
    record_evidence(evidence)

    if case_id in ALLOWED_FILTERING_CASE_IDS:
        checks.check_allowed_filtering_case(evidence)
    else:
        checks.check_blocked_filtering_case(evidence)

    assert (evidence.node, evidence.port) == (node, port)


@pytest.mark.live
@pytest.mark.parametrize(("case_id", "node", "port"), FILTERING_TARGETS)
def test_filtering_matrix_live(record_evidence, assert_policyid, case_id, node, port):
    """End-to-end case; requires an internal Windows host with proxy access."""
    evidence = execute_case(case_id, node, port)
    record_evidence(evidence)

    if case_id in ALLOWED_FILTERING_CASE_IDS:
        checks.check_allowed_filtering_case(evidence)
    else:
        checks.check_blocked_filtering_case(evidence)

    if case_id in settings.EXPECTED_POLICYID_BY_CASE:
        assert_policyid(evidence)
