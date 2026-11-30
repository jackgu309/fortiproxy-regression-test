"""Case 04: SSL Interception Bypass on User Proxy ports."""

import pytest

from fortiproxy_regression import checks, settings, transport
from fortiproxy_regression.auth import ProxyAuthenticator, ProxyResponse
from fortiproxy_regression.evidence import Evidence
from fortiproxy_regression.executor import execute_case
from fortiproxy_regression.transport import collect_evidence

CASE_ID = "case-04-ssl-interception-bypass"
SHAREPOINT_URL = (
    "https://morganstanleychina.sharepoint.cn/sites/howto/SitePages/"
    "COD%20Migration/Welcome-to-COD.aspx"
)
USER_PROXY_NODES = (
    "shghuiyu01",
    "shghuiyu02",
    "bjvhuiyu01",
    "bjvhuiyu02",
)
ORIGIN_ISSUER = "DigiCert Basic OV G2 TLS CN RSA4096 SHA256 2022 CA1"


def test_bypass_case_defines_sharepoint_target_on_both_user_proxy_ports_for_four_nodes():
    targets = settings.CASE_TARGETS_BY_ID[CASE_ID]

    assert len(targets) == 8
    assert {(target.node, target.port) for target in targets} == {
        (node, port)
        for node in USER_PROXY_NODES
        for port in (
            settings.USER_PROXY_AUTH_PORT,
            settings.USER_PROXY_NON_AUTH_PORT,
        )
    }
    assert all(target.target_url == SHAREPOINT_URL for target in targets)
    assert all(
        target.auth_mode == settings.AUTH_MODE_NEGOTIATE
        for target in targets
        if target.port == settings.USER_PROXY_AUTH_PORT
    )
    assert all(
        target.auth_mode is None
        for target in targets
        if target.port == settings.USER_PROXY_NON_AUTH_PORT
    )
    assert settings.EXPECTED_POLICYID_BY_CASE[CASE_ID] == "272"
    assert all(target.expected_policyid == "272" for target in targets)


@pytest.mark.parametrize(
    "target",
    settings.CASE_TARGETS_BY_ID[CASE_ID],
    ids=lambda target: f"{target.node}-{target.port}",
)
def test_offline_bypass_executor_runs_every_defined_target(record_evidence, target):
    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=200,
        )

    evidence = execute_case(
        CASE_ID, target.node, target.port, collector=_collect
    )
    record_evidence(evidence)

    assert (evidence.node, evidence.port) == (target.node, target.port)
    assert evidence.target_url == target.target_url


def test_offline_bypass_accepts_origin_chain_and_records_observed_issuer(
    record_evidence,
):
    target = settings.CASE_TARGETS_BY_ID[CASE_ID][0]
    chain = (ORIGIN_ISSUER, "Baltimore CyberTrust Root")

    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=200,
            final_url=case.target_url,
            auth_mode=case.auth_mode,
            certificate_issuer=ORIGIN_ISSUER,
            certificate_chain_issuers=chain,
        )

    evidence = execute_case(CASE_ID, target.node, target.port, collector=_collect)
    record_evidence(evidence)

    checks.check_ssl_interception_bypass_case(evidence)
    assert evidence.certificate_issuer == ORIGIN_ISSUER
    assert ORIGIN_ISSUER in evidence.format_text()
    assert "Baltimore CyberTrust Root" in evidence.format_text()
    assert evidence.expected_issuer is None


@pytest.mark.parametrize(
    "inspection_ca", sorted(settings.INSPECTION_CA_BY_NODE.values())
)
@pytest.mark.parametrize("position", ("leaf", "intermediate", "root"))
def test_offline_bypass_fails_when_any_inspection_ca_is_in_chain(
    record_evidence, inspection_ca, position
):
    target = settings.CASE_TARGETS_BY_ID[CASE_ID][0]
    chain = [ORIGIN_ISSUER, "Intermediate CA", "Root CA"]
    chain[("leaf", "intermediate", "root").index(position)] = inspection_ca

    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=200,
            final_url=case.target_url,
            auth_mode=case.auth_mode,
            certificate_issuer=chain[0],
            certificate_chain_issuers=tuple(chain),
        )

    evidence = execute_case(CASE_ID, target.node, target.port, collector=_collect)
    record_evidence(evidence)

    with pytest.raises(AssertionError) as error:
        checks.check_ssl_interception_bypass_case(evidence)

    assert inspection_ca in str(error.value)
    assert "Inspection CA" in str(error.value)


@pytest.mark.parametrize(
    "rotated_issuer",
    ("DigiCert Basic OV G2 TLS CN RSA4096 SHA256 2023 CA1", "Rotated Origin CA"),
)
def test_offline_bypass_does_not_hard_assert_the_observed_issuer(
    record_evidence, rotated_issuer
):
    target = settings.CASE_TARGETS_BY_ID[CASE_ID][1]

    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=200,
            final_url=case.target_url,
            certificate_issuer=rotated_issuer,
            certificate_chain_issuers=(rotated_issuer, "Some Origin Root"),
        )

    evidence = execute_case(CASE_ID, target.node, target.port, collector=_collect)
    record_evidence(evidence)

    checks.check_ssl_interception_bypass_case(evidence)
    assert rotated_issuer in evidence.format_text()


def test_offline_exchange_supplies_certificate_chain_to_evidence(record_evidence):
    target = settings.CASE_TARGETS_BY_ID[CASE_ID][0]
    chain = (ORIGIN_ISSUER, "Some Origin Root")

    class ChainExchange:
        def request(self, case, authorization):
            assert authorization.startswith("Negotiate ")
            return ProxyResponse(
                status_code=200,
                headers={"content-type": "text/html"},
                body="<html>fake evidence</html>",
                final_url=case.target_url,
                certificate_issuer=ORIGIN_ISSUER,
                certificate_chain_issuers=chain,
            )

    authenticator = ProxyAuthenticator(
        environ={},
        credential_store=lambda case: None,
        token_factory=lambda targetspn: b"offline-token",
    )
    evidence = execute_case(
        CASE_ID,
        target.node,
        target.port,
        exchange=ChainExchange(),
        authenticator=authenticator,
    )
    record_evidence(evidence)

    assert evidence.certificate_chain_issuers == chain
    checks.check_ssl_interception_bypass_case(evidence)


def test_offline_exchange_leaf_only_chain_is_rejected(record_evidence):
    target = settings.CASE_TARGETS_BY_ID[CASE_ID][0]

    class LeafOnlyExchange:
        def request(self, case, authorization):
            return ProxyResponse(
                status_code=200,
                headers={},
                body="",
                final_url=case.target_url,
                certificate_issuer=ORIGIN_ISSUER,
            )

    authenticator = ProxyAuthenticator(
        environ={},
        credential_store=lambda case: None,
        token_factory=lambda targetspn: b"offline-token",
    )
    evidence = execute_case(
        CASE_ID,
        target.node,
        target.port,
        exchange=LeafOnlyExchange(),
        authenticator=authenticator,
    )
    record_evidence(evidence)

    assert evidence.certificate_chain_issuers == ()
    with pytest.raises(AssertionError) as error:
        checks.check_ssl_interception_bypass_case(evidence)
    assert "error" in str(error.value)


def test_offline_non_auth_collector_records_served_issuer_as_chain(
    monkeypatch, record_evidence
):
    target = settings.CASE_TARGETS_BY_ID[CASE_ID][1]

    class FakeResponse:
        status_code = 200
        headers = {"content-type": "text/html"}
        text = "<html>fake evidence</html>"
        url = target.target_url

    monkeypatch.setattr(transport.requests, "get", lambda *args, **kwargs: FakeResponse())
    monkeypatch.setattr(
        transport,
        "fetch_certificate_chain",
        lambda case, proxy_authorization=None: (ORIGIN_ISSUER, "Some Origin Root"),
    )

    evidence = collect_evidence(target)
    record_evidence(evidence)

    assert evidence.certificate_issuer == ORIGIN_ISSUER
    assert evidence.certificate_chain_issuers == (ORIGIN_ISSUER, "Some Origin Root")
    checks.check_ssl_interception_bypass_case(evidence)


@pytest.mark.live
@pytest.mark.parametrize(
    "target",
    settings.CASE_TARGETS_BY_ID[CASE_ID],
    ids=lambda target: f"{target.node}-{target.port}",
)
def test_ssl_interception_bypass_live(record_evidence, target):
    """End-to-end bypass case; requires an internal Windows host with proxy access."""
    evidence = execute_case(CASE_ID, target.node, target.port)
    record_evidence(evidence)

    checks.check_ssl_interception_bypass_case(evidence)
