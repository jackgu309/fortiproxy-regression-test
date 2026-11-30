"""Ticket 10: one offline suite over all 13 canonical scenarios."""

import socket

import pytest
import requests

from fortiproxy_regression import settings, suite
from fortiproxy_regression.executor import execute_case

OFFLINE_SPLUNK = settings.SplunkSettings(enabled=False, time_window_minutes=5)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """The offline suite must not reach the proxy network."""

    def _fail(*args, **kwargs):
        pytest.fail(f"offline suite attempted network access: {args!r}")

    monkeypatch.setattr(requests, "get", _fail)
    monkeypatch.setattr(socket, "create_connection", _fail)


def test_suite_exposes_13_canonical_scenarios():
    scenario_ids = suite.scenario_ids()

    assert len(scenario_ids) == 13
    assert len(set(scenario_ids)) == 13


def test_suite_matrix_covers_every_documented_case_endpoint():
    targets = list(suite.iter_case_targets())

    expected = {
        (case_id, target.node, target.port)
        for case_id, case_targets in settings.CASE_TARGETS_BY_ID.items()
        for target in case_targets
    }
    assert len(targets) == 120
    assert {(target.case_id, target.node, target.port) for target in targets} == expected
    assert suite.scenario_for_case(
        settings.CASE_01_SSL_INTERCEPTION_NON_AUTH
    ) == suite.scenario_for_case(settings.CASE_02_SSL_INTERCEPTION_AUTH)


def _target_id(target):
    scenario = suite.scenario_for_case(target.case_id)
    return f"{scenario}:{target.node}:{target.port}"


@pytest.mark.parametrize("target", tuple(suite.iter_case_targets()), ids=_target_id)
def test_offline_full_case_matrix(record_evidence, target):
    evidence = execute_case(
        target.case_id,
        target.node,
        target.port,
        collector=suite.offline_collector,
        splunk=OFFLINE_SPLUNK,
    )
    record_evidence(evidence)

    result = suite.check_evidence(evidence, splunk=OFFLINE_SPLUNK)

    assert (evidence.case_id, evidence.node, evidence.port) == (
        target.case_id,
        target.node,
        target.port,
    )
    if result is not None:
        assert result.status == "skipped"
        assert "Policy ID assertion skipped" in result.reason
