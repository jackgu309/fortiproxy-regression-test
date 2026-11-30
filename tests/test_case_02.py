"""Case 02: SSL Interception on shghuiyu01's Authenticated Proxy Port."""

import base64
import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

from fortiproxy_regression import settings
from fortiproxy_regression.auth import ProxyAuthenticator, ProxyResponse
from fortiproxy_regression.checks import check_ssl_interception_case
from fortiproxy_regression.evidence import Evidence
from fortiproxy_regression.executor import execute_case
from fortiproxy_regression.transport import (
    AuthenticatedProxyAdapter,
    RequestsProxyExchange,
)

CASE = settings.CASES[settings.CASE_02_SSL_INTERCEPTION_AUTH]
ISSUER = settings.INSPECTION_CA_BY_NODE[settings.SHGHUIYU01]
NEGOTIATE_TOKEN = b"offline-negotiate-token"


class ScriptedProxyExchange:
    """Offline proxy that accepts one Authorization value and challenges otherwise."""

    def __init__(
        self,
        accepted_authorization,
        *,
        issuer=ISSUER,
        challenge='Basic realm="proxy"',
    ):
        self.accepted_authorization = accepted_authorization
        self.issuer = issuer
        self.challenge = challenge
        self.attempts = []

    def request(self, case, authorization):
        self.attempts.append(authorization)
        if authorization == self.accepted_authorization:
            return ProxyResponse(
                status_code=200,
                headers={"content-type": "text/html"},
                body="<html>fake evidence</html>",
                final_url=case.target_url,
                certificate_issuer=self.issuer,
            )
        return ProxyResponse(
            status_code=407,
            headers={"Proxy-Authenticate": self.challenge},
            body="",
            final_url=case.target_url,
        )


def offline_authenticator(environ=None, credential_store=None):
    """Authenticator with no Windows SSPI dependency for offline tests."""
    return ProxyAuthenticator(
        environ={} if environ is None else environ,
        credential_store=credential_store or (lambda case: None),
        token_factory=lambda targetspn: NEGOTIATE_TOKEN,
    )


def test_offline_authenticated_ssl_interception_prefers_negotiate(record_evidence):
    expected = "Negotiate " + base64.b64encode(NEGOTIATE_TOKEN).decode("ascii")
    exchange = ScriptedProxyExchange(expected)

    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        exchange=exchange,
        authenticator=offline_authenticator(),
    )
    record_evidence(evidence)

    assert evidence.auth_mode == settings.AUTH_MODE_NEGOTIATE
    assert exchange.attempts[0] == expected
    check_ssl_interception_case(evidence)


def test_offline_negotiate_falls_back_to_basic_with_environment_credentials(
    record_evidence,
):
    password = "env-only-secret"
    username = "CORP\\regression"
    expected_basic = "Basic " + base64.b64encode(
        f"{username}:{password}".encode("utf-8")
    ).decode("ascii")
    exchange = ScriptedProxyExchange(expected_basic)
    environ = {
        settings.PROXY_USERNAME_ENV: username,
        settings.PROXY_PASSWORD_ENV: password,
    }

    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        exchange=exchange,
        authenticator=offline_authenticator(environ=environ),
    )
    record_evidence(evidence)

    assert exchange.attempts[0].startswith("Negotiate ")
    assert exchange.attempts[1] == expected_basic
    assert evidence.auth_mode == settings.AUTH_MODE_BASIC
    assert password not in evidence.format_text()
    check_ssl_interception_case(evidence)


def test_offline_basic_challenge_without_credentials_fails_safely(record_evidence):
    exchange = ScriptedProxyExchange("Basic never-matched")

    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        exchange=exchange,
        authenticator=offline_authenticator(environ={}),
    )
    record_evidence(evidence)

    assert len(exchange.attempts) == 1
    assert exchange.attempts[0].startswith("Negotiate ")
    assert evidence.auth_mode is None
    assert evidence.status_code is None
    assert settings.PROXY_USERNAME_ENV in evidence.error
    assert settings.PROXY_PASSWORD_ENV in evidence.error

    with pytest.raises(AssertionError) as error:
        check_ssl_interception_case(evidence)
    assert evidence.error in str(error.value)


def _der_certificate(common_name):
    """A real certificate DER so issuer parsing is exercised offline."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


class FakeRequestsResponse:
    status_code = 200
    headers = {"content-type": "text/html"}
    text = "<html>fake live response</html>"
    url = "https://www.baidu.com"

    def __init__(self, certificate_der):
        self.peercert = certificate_der


class RecordingSession:
    def __init__(self, response):
        self.response = response
        self.mounted = {}
        self.calls = []

    def mount(self, prefix, adapter):
        self.mounted[prefix] = adapter

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response


def test_live_exchange_attaches_proxy_authorization_and_reads_issuer():
    der = _der_certificate(ISSUER)
    sessions = []

    def session_factory():
        session = RecordingSession(FakeRequestsResponse(der))
        sessions.append(session)
        return session

    exchange = RequestsProxyExchange(
        session_factory=session_factory,
        challenge_probe=lambda case, authorization: None,
    )
    authorization = "Negotiate offline-token"

    response = exchange.request(CASE, authorization)

    session = sessions[0]
    adapter = session.mounted["https://"]
    assert isinstance(adapter, AuthenticatedProxyAdapter)
    assert adapter.proxy_headers("http://proxy")["Proxy-Authorization"] == authorization
    assert session.calls[0][1]["proxies"]["https"] == (
        f"http://{CASE.proxy_host}:{CASE.port}"
    )
    assert session.calls[0][1]["verify"] is False
    assert response.status_code == 200
    assert response.certificate_issuer == ISSUER


def test_live_exchange_surfaces_basic_challenge_from_connect():
    sessions = []

    def session_factory():
        sessions.append(RecordingSession(FakeRequestsResponse(_der_certificate(ISSUER))))
        return sessions[-1]

    def challenge_probe(case, authorization):
        return 407, {"Proxy-Authenticate": 'Basic realm="proxy"'}

    exchange = RequestsProxyExchange(
        session_factory=session_factory, challenge_probe=challenge_probe
    )

    response = exchange.request(CASE, "Negotiate token")

    assert response.status_code == 407
    assert "basic" in response.headers["Proxy-Authenticate"].lower()
    assert sessions == []


def test_offline_configured_basic_mode_skips_negotiate(record_evidence):
    password = "configured-secret"
    username = "CORP\\configured"
    expected_basic = "Basic " + base64.b64encode(
        f"{username}:{password}".encode("utf-8")
    ).decode("ascii")
    exchange = ScriptedProxyExchange(expected_basic)
    environ = {
        settings.PROXY_AUTH_MODE_ENV: settings.AUTH_MODE_BASIC,
        settings.PROXY_USERNAME_ENV: username,
        settings.PROXY_PASSWORD_ENV: password,
    }

    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        exchange=exchange,
        authenticator=offline_authenticator(environ=environ),
    )
    record_evidence(evidence)

    assert exchange.attempts == [expected_basic]
    assert evidence.auth_mode == settings.AUTH_MODE_BASIC
    assert password not in evidence.format_text()
    check_ssl_interception_case(evidence)


def test_offline_basic_fallback_uses_windows_credential_store(record_evidence):
    password = "store-secret"
    username = "CORP\\from-store"
    expected_basic = "Basic " + base64.b64encode(
        f"{username}:{password}".encode("utf-8")
    ).decode("ascii")
    exchange = ScriptedProxyExchange(expected_basic)

    def credential_store(case):
        assert case is CASE
        return username, password

    evidence = execute_case(
        CASE.case_id,
        CASE.node,
        CASE.port,
        exchange=exchange,
        authenticator=offline_authenticator(
            environ={}, credential_store=credential_store
        ),
    )
    record_evidence(evidence)

    assert exchange.attempts[1] == expected_basic
    assert evidence.auth_mode == settings.AUTH_MODE_BASIC
    assert password not in evidence.format_text()
    check_ssl_interception_case(evidence)


def test_authenticated_case_rejects_evidence_without_auth_mode(record_evidence):
    evidence = Evidence(
        case_id=CASE.case_id,
        node=CASE.node,
        port=CASE.port,
        target_url=CASE.target_url,
        status_code=200,
        final_url=CASE.target_url,
        certificate_issuer=ISSUER,
        expected_issuer=ISSUER,
        expected_auth_mode=settings.AUTH_MODE_NEGOTIATE,
    )
    record_evidence(evidence)

    with pytest.raises(AssertionError, match="auth_mode"):
        check_ssl_interception_case(evidence)


@pytest.mark.live
def test_ssl_interception_authenticated_live(record_evidence):
    """End-to-end case; requires an internal Windows host with proxy access."""
    evidence = execute_case(CASE.case_id, CASE.node, CASE.port)
    record_evidence(evidence)

    check_ssl_interception_case(evidence)
