"""Ticket 03: SSL Interception matrix over every documented node and port."""

import pytest

from fortiproxy_regression import settings
from fortiproxy_regression.checks import check_ssl_interception_case
from fortiproxy_regression.evidence import Evidence
from fortiproxy_regression.executor import execute_case

EXPECTED_CA_BY_NODE = {
    "shghuiyu01": "Morgan Stanley Prod COD S2 SSL Inspection CA 01",
    "shghuiyu02": "Morgan Stanley Prod COD S2 SSL Inspection CA 02",
    "bjvhuiyu01": "Morgan Stanley Prod COD S2 SSL Inspection CA 05",
    "bjvhuiyu02": "Morgan Stanley Prod COD S2 SSL Inspection CA 06",
    "shghuiyu03": "Morgan Stanley Prod COD S2 SSL Inspection CA 03",
    "shghuiyu04": "Morgan Stanley Prod COD S2 SSL Inspection CA 04",
    "bjvhuiyu03": "Morgan Stanley Prod COD S2 SSL Inspection CA 07",
    "bjvhuiyu04": "Morgan Stanley Prod COD S2 SSL Inspection CA 08",
}

USER_NON_AUTH_CASE_ID = "case-01-ssl-interception-non-auth"
USER_AUTH_CASE_ID = "case-02-ssl-interception-auth"
APP_CASE_ID = "case-ssl-interception-app"
TARGET_URL = "https://www.baidu.com"

USER_PROXY_TARGETS = tuple(
    (USER_NON_AUTH_CASE_ID, node, 9090, None)
    for node in ("shghuiyu01", "shghuiyu02", "bjvhuiyu01", "bjvhuiyu02")
) + tuple(
    (USER_AUTH_CASE_ID, node, 9999, "negotiate")
    for node in ("shghuiyu01", "shghuiyu02", "bjvhuiyu01", "bjvhuiyu02")
)
APP_PROXY_TARGETS = tuple(
    (APP_CASE_ID, node, port, auth_mode)
    for node in ("shghuiyu03", "shghuiyu04", "bjvhuiyu03", "bjvhuiyu04")
    for port, auth_mode in ((8888, "negotiate"), (8080, None), (7777, None))
)
ALL_TARGETS = USER_PROXY_TARGETS + APP_PROXY_TARGETS
ALL_NODES = tuple(EXPECTED_CA_BY_NODE)


def fake_collector(issuer):
    """Fabricate evidence through the executor seam without network access."""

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
            auth_mode=case.auth_mode,
            certificate_issuer=issuer,
        )

    return _collect


def test_offline_wrong_inspection_ca_fails_on_second_user_node(record_evidence):
    node = "shghuiyu02"
    wrong_issuer = EXPECTED_CA_BY_NODE["shghuiyu01"]
    evidence = execute_case(
        settings.CASE_01_SSL_INTERCEPTION_NON_AUTH,
        node,
        9090,
        collector=fake_collector(wrong_issuer),
    )
    record_evidence(evidence)

    with pytest.raises(AssertionError) as error:
        check_ssl_interception_case(evidence)

    assert EXPECTED_CA_BY_NODE[node] in str(error.value)
    assert wrong_issuer in str(error.value)


def target_id(target):
    case_id, node, port, _ = target
    return f"{node}:{port}:{case_id}"


WRONG_CA_TARGETS = tuple(
    next(target for target in ALL_TARGETS if target[1] == node)
    for node in ALL_NODES
)


def test_settings_exposes_all_documented_matrix_targets():
    actual = set(settings.SSL_INTERCEPTION_CASE_TARGETS)
    expected = {(case_id, node, port) for case_id, node, port, _ in ALL_TARGETS}

    assert actual == expected


@pytest.mark.parametrize(
    ("case_id", "node", "port", "auth_mode"),
    ALL_TARGETS,
    ids=[target_id(target) for target in ALL_TARGETS],
)
def test_offline_matrix_accepts_only_each_nodes_inspection_ca(
    record_evidence, case_id, node, port, auth_mode
):
    expected_issuer = EXPECTED_CA_BY_NODE[node]
    evidence = execute_case(
        case_id, node, port, collector=fake_collector(expected_issuer)
    )
    record_evidence(evidence)

    assert evidence.case_id == case_id
    assert (evidence.node, evidence.port) == (node, port)
    assert evidence.target_url == TARGET_URL
    assert evidence.auth_mode == auth_mode
    assert evidence.certificate_issuer == expected_issuer
    assert evidence.expected_issuer == expected_issuer
    check_ssl_interception_case(evidence)

    evidence_text = evidence.format_text()
    assert f"node={node}" in evidence_text
    assert f"port={port}" in evidence_text
    assert f"target={TARGET_URL}" in evidence_text
    assert f"issuer={expected_issuer!r}" in evidence_text


@pytest.mark.parametrize(
    ("case_id", "node", "port", "auth_mode"),
    WRONG_CA_TARGETS,
    ids=[target_id(target) for target in WRONG_CA_TARGETS],
)
def test_offline_matrix_rejects_another_nodes_inspection_ca(
    record_evidence, case_id, node, port, auth_mode
):
    wrong_issuer = EXPECTED_CA_BY_NODE[
        "shghuiyu02" if node == "shghuiyu01" else "shghuiyu01"
    ]
    evidence = execute_case(
        case_id, node, port, collector=fake_collector(wrong_issuer)
    )
    record_evidence(evidence)

    with pytest.raises(AssertionError) as error:
        check_ssl_interception_case(evidence)

    assert EXPECTED_CA_BY_NODE[node] in str(error.value)
    assert wrong_issuer in str(error.value)


@pytest.mark.live
@pytest.mark.parametrize(
    ("case_id", "node", "port", "auth_mode"),
    ALL_TARGETS,
    ids=[target_id(target) for target in ALL_TARGETS],
)
def test_ssl_interception_matrix_live(record_evidence, case_id, node, port, auth_mode):
    """End-to-end cases; require an internal Windows host with proxy access."""
    evidence = execute_case(case_id, node, port)
    record_evidence(evidence)

    assert evidence.target_url == TARGET_URL
    check_ssl_interception_case(evidence)
