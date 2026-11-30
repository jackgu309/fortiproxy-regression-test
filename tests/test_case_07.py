"""Case 07: Policy ID verification through the Splunk adapter contract."""

from datetime import datetime, timedelta, timezone

import pytest

from fortiproxy_regression import settings
from fortiproxy_regression.evidence import Evidence
from fortiproxy_regression.executor import execute_case
from fortiproxy_regression.policyid import (
    FakePolicyIdAdapter,
    TimeWindow,
    append_query_marker,
    make_query_marker,
    verify_policyid,
)

CASE = settings.CASES[settings.CASE_01_SSL_INTERCEPTION_NON_AUTH]
WINDOW = TimeWindow(
    start=datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc),
    end=datetime(2026, 11, 30, 10, 5, tzinfo=timezone.utc),
)


def fake_collector(case):
    """Fabricate evidence without touching the network."""
    return Evidence(
        case_id=case.case_id,
        node=case.node,
        port=case.port,
        target_url=case.target_url,
        status_code=200,
    )


def test_query_marker_is_unique_per_run_and_case():
    assert make_query_marker("run-42", CASE.case_id) == (
        "frt=run-42-case-01-ssl-interception-non-auth"
    )


def test_append_query_marker_adds_frt_query_parameter():
    marker = make_query_marker("run-42", CASE.case_id)

    assert append_query_marker(CASE.target_url, marker) == (
        "https://www.baidu.com?frt=run-42-case-01-ssl-interception-non-auth"
    )


def test_enabled_splunk_appends_marker_to_executed_target():
    splunk = settings.SplunkSettings(
        enabled=True, time_window_minutes=5, run_id="run-42"
    )

    evidence = execute_case(
        CASE.case_id, CASE.node, CASE.port,
        collector=fake_collector, splunk=splunk,
    )

    assert evidence.target_url == (
        "https://www.baidu.com?frt=run-42-case-01-ssl-interception-non-auth"
    )
    assert evidence.query_marker == (
        "frt=run-42-case-01-ssl-interception-non-auth"
    )


def test_disabled_splunk_leaves_executed_target_untouched():
    splunk = settings.SplunkSettings(
        enabled=False, time_window_minutes=5, run_id="run-42"
    )

    evidence = execute_case(
        CASE.case_id, CASE.node, CASE.port,
        collector=fake_collector, splunk=splunk,
    )

    assert evidence.target_url == CASE.target_url
    assert evidence.query_marker is None


def test_fake_adapter_accepts_expected_policyid_for_its_marker():
    marker = make_query_marker("run-42", CASE.case_id)
    adapter = FakePolicyIdAdapter({marker: ["29"]})

    result = verify_policyid(
        target_url=append_query_marker(CASE.target_url, marker),
        expected_policyid="29",
        time_window=WINDOW,
        marker=marker,
        enabled=True,
        adapter=adapter,
    )

    assert result.status == "passed"


def test_missing_expected_policyid_is_reported_with_query_context():
    marker = make_query_marker("run-42", CASE.case_id)
    adapter = FakePolicyIdAdapter({marker: ["272"]})

    result = verify_policyid(
        target_url=append_query_marker(CASE.target_url, marker),
        expected_policyid="29",
        time_window=WINDOW,
        marker=marker,
        enabled=True,
        adapter=adapter,
    )

    assert result.status == "failed"
    assert "29" in result.reason
    assert marker in result.reason
    assert WINDOW.format_text() in result.reason


def test_absent_splunk_settings_produce_manual_lookup_context():
    result = verify_policyid(
        target_url=CASE.target_url,
        expected_policyid="29",
        time_window=WINDOW,
        enabled=False,
        adapter=FakePolicyIdAdapter(),
    )

    assert result.status == "skipped"
    assert WINDOW.format_text() in result.reason
    assert CASE.target_url in result.reason
    assert "29" in result.reason


def test_splunk_settings_are_absent_without_environment_configuration():
    splunk = settings.splunk_settings({})

    assert splunk == settings.SplunkSettings(
        enabled=False, time_window_minutes=5, run_id=""
    )


def test_splunk_settings_enable_verification_from_environment():
    splunk = settings.splunk_settings(
        {
            settings.SPLUNK_ENABLED_ENV: "1",
            settings.SPLUNK_TIME_WINDOW_MINUTES_ENV: "7",
            settings.RUN_ID_ENV: "run-42",
        }
    )

    assert splunk == settings.SplunkSettings(
        enabled=True, time_window_minutes=7, run_id="run-42"
    )


def test_time_window_is_bounded_by_configured_minutes():
    start = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)

    window = settings.time_window_for(
        start, splunk=settings.SplunkSettings(enabled=True, time_window_minutes=7)
    )

    assert window.start == start
    assert window.end - start == timedelta(minutes=7)


def test_case_01_expected_policyid_comes_from_requirement_document():
    assert settings.EXPECTED_POLICYID_BY_CASE[CASE.case_id] == "29"


def test_case_with_splunk_enabled_asserts_expected_policyid(
    record_evidence, assert_policyid
):
    splunk = settings.SplunkSettings(
        enabled=True, time_window_minutes=5, run_id="run-42"
    )
    evidence = execute_case(
        CASE.case_id, CASE.node, CASE.port,
        collector=fake_collector, splunk=splunk,
    )

    result = assert_policyid(
        evidence,
        adapter=FakePolicyIdAdapter({evidence.query_marker: ["29"]}),
        splunk=splunk,
        time_window=WINDOW,
    )

    assert result.status == "passed"
    assert "policyid=29" in evidence.format_text()


def test_case_with_missing_policyid_fails_with_evidence(
    record_evidence, assert_policyid
):
    splunk = settings.SplunkSettings(
        enabled=True, time_window_minutes=5, run_id="run-42"
    )
    evidence = execute_case(
        CASE.case_id, CASE.node, CASE.port,
        collector=fake_collector, splunk=splunk,
    )

    with pytest.raises(AssertionError) as error:
        assert_policyid(
            evidence,
            adapter=FakePolicyIdAdapter({evidence.query_marker: ["272"]}),
            splunk=splunk,
            time_window=WINDOW,
        )

    assert "29" in str(error.value)
    assert "policyid=29" in evidence.format_text()


def test_case_without_splunk_skips_with_manual_lookup_details(
    record_evidence, assert_policyid
):
    splunk = settings.SplunkSettings(enabled=False)
    evidence = execute_case(
        CASE.case_id, CASE.node, CASE.port,
        collector=fake_collector, splunk=splunk,
    )

    with pytest.raises(pytest.skip.Exception) as skipped:
        assert_policyid(
            evidence,
            adapter=FakePolicyIdAdapter(),
            splunk=splunk,
            time_window=WINDOW,
        )

    message = str(skipped.value)
    assert WINDOW.format_text() in message
    assert CASE.target_url in message
    assert "29" in message
    assert "policyid=29" in evidence.format_text()


def test_real_adapter_reports_missing_usage_example(monkeypatch):
    from fortiproxy_regression.splunk_adapter import (
        SplunkAdapterUnavailableError,
        query_policyid,
    )

    monkeypatch.setenv(settings.SPLUNK_ENABLED_ENV, "1")

    with pytest.raises(SplunkAdapterUnavailableError) as error:
        query_policyid("frt=run-42-case-01-ssl-interception-non-auth", "29", WINDOW)

    assert "query-from-splunk" in str(error.value)
    assert "usage example" in str(error.value)


def test_real_adapter_refuses_call_when_splunk_settings_absent(monkeypatch):
    from fortiproxy_regression.splunk_adapter import (
        SplunkAdapterUnavailableError,
        query_policyid,
    )

    monkeypatch.delenv(settings.SPLUNK_ENABLED_ENV, raising=False)

    with pytest.raises(SplunkAdapterUnavailableError) as error:
        query_policyid("frt=run-42-case-01-ssl-interception-non-auth", "29", WINDOW)

    assert "disabled" in str(error.value)


def test_enabled_splunk_without_explicit_run_id_gets_one_unique_run_id(
    monkeypatch,
):
    monkeypatch.setenv(settings.SPLUNK_ENABLED_ENV, "1")
    monkeypatch.delenv(settings.RUN_ID_ENV, raising=False)

    first = settings.splunk_settings()
    second = settings.splunk_settings()

    assert first.run_id
    assert first.run_id == second.run_id


def test_executor_records_request_time_for_the_lookup_window():
    splunk = settings.SplunkSettings(
        enabled=True, time_window_minutes=5, run_id="run-42"
    )

    evidence = execute_case(
        CASE.case_id, CASE.node, CASE.port,
        collector=fake_collector, splunk=splunk,
    )

    assert evidence.requested_at is not None


def test_case_uses_request_time_as_start_of_the_lookup_window(assert_policyid):
    splunk = settings.SplunkSettings(
        enabled=True, time_window_minutes=5, run_id="run-42"
    )
    evidence = execute_case(
        CASE.case_id, CASE.node, CASE.port,
        collector=fake_collector, splunk=splunk,
    )

    class RecordingAdapter:
        def __init__(self):
            self.window = None

        def __call__(self, marker, policyid, time_window):
            self.window = time_window
            return ["29"]

    adapter = RecordingAdapter()
    assert_policyid(evidence, adapter=adapter, splunk=splunk)

    assert adapter.window.start == evidence.requested_at


@pytest.mark.live
def test_policyid_verification_live(record_evidence, assert_policyid):
    """Requires internal proxy access; Splunk settings decide skip or assert."""
    evidence = execute_case(CASE.case_id, CASE.node, CASE.port)

    assert_policyid(evidence)
