"""Case 01: SSL Interception on shghuiyu01's Non-authenticated Proxy Port."""

import pytest

from fortiproxy_regression import settings
from fortiproxy_regression.checks import check_ssl_interception_case
from fortiproxy_regression.evidence import Evidence
from fortiproxy_regression.executor import execute_case

CASE = settings.CASES[settings.CASE_01_SSL_INTERCEPTION_NON_AUTH]


def fake_collector(issuer):
    """Fabricate evidence without touching the network."""

    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=200,
            headers={"content-type": "text/html"},
            body_excerpt="<html>fake evidence</html>",
            final_url=case.target_url,
            certificate_issuer=issuer,
        )

    return _collect


def test_offline_ssl_interception_accepts_assigned_inspection_ca(
    record_evidence,
):
    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        collector=fake_collector(settings.INSPECTION_CA_BY_NODE[CASE.node]),
    )
    record_evidence(evidence)

    check_ssl_interception_case(evidence)


def test_offline_ssl_interception_rejects_wrong_issuer(record_evidence):
    wrong_issuer = "Origin CA (not an Inspection CA)"
    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        collector=fake_collector(wrong_issuer),
    )
    record_evidence(evidence)

    with pytest.raises(AssertionError) as error:
        check_ssl_interception_case(evidence)

    assert evidence.expected_issuer == settings.INSPECTION_CA_BY_NODE[CASE.node]
    assert settings.INSPECTION_CA_BY_NODE[CASE.node] in str(error.value)
    assert wrong_issuer in str(error.value)


@pytest.mark.live
def test_ssl_interception_non_auth_live(record_evidence):
    """End-to-end case; requires an internal Windows host with proxy access."""
    evidence = execute_case(CASE.case_id, CASE.node, CASE.port)
    record_evidence(evidence)

    check_ssl_interception_case(evidence)
