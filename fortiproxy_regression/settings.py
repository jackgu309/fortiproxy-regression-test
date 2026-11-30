"""Single source of truth for node, port, target and Inspection CA constants."""

from dataclasses import dataclass

CASE_01_SSL_INTERCEPTION_NON_AUTH = "case-01-ssl-interception-non-auth"
CASE_02_SSL_INTERCEPTION_AUTH = "case-02-ssl-interception-auth"

SHGHUIYU01 = "shghuiyu01"
SHGHUIYU01_PROXY_HOST = "shghuiyu01.test.com.cn"
USER_PROXY_NON_AUTH_PORT = 9090
USER_PROXY_AUTH_PORT = 9999
SSL_INTERCEPTION_TARGET_URL = "https://www.baidu.com"

AUTH_MODE_NEGOTIATE = "negotiate"
AUTH_MODE_BASIC = "basic"
PROXY_AUTH_MODE_ENV = "FORTIPROXY_AUTH_MODE"
PROXY_USERNAME_ENV = "FORTIPROXY_PROXY_USERNAME"
PROXY_PASSWORD_ENV = "FORTIPROXY_PROXY_PASSWORD"
PROXY_DOMAIN_ENV = "FORTIPROXY_PROXY_DOMAIN"
CREDENTIAL_TARGET_ENV = "FORTIPROXY_CREDENTIAL_TARGET"

INSPECTION_CA_BY_NODE = {
    SHGHUIYU01: "Morgan Stanley Prod COD S2 SSL Inspection CA 01",
}

REQUEST_TIMEOUT_SECONDS = 20
BODY_EXCERPT_CHARS = 2000


@dataclass(frozen=True)
class CaseTarget:
    """One case's proxy endpoint and target, excluding credentials."""

    case_id: str
    node: str
    proxy_host: str
    port: int
    target_url: str
    auth_mode: str | None = None


SSL_INTERCEPTION_CASE_01 = CaseTarget(
    case_id=CASE_01_SSL_INTERCEPTION_NON_AUTH,
    node=SHGHUIYU01,
    proxy_host=SHGHUIYU01_PROXY_HOST,
    port=USER_PROXY_NON_AUTH_PORT,
    target_url=SSL_INTERCEPTION_TARGET_URL,
)

SSL_INTERCEPTION_CASE_02 = CaseTarget(
    case_id=CASE_02_SSL_INTERCEPTION_AUTH,
    node=SHGHUIYU01,
    proxy_host=SHGHUIYU01_PROXY_HOST,
    port=USER_PROXY_AUTH_PORT,
    target_url=SSL_INTERCEPTION_TARGET_URL,
    auth_mode=AUTH_MODE_NEGOTIATE,
)

CASES = {
    SSL_INTERCEPTION_CASE_01.case_id: SSL_INTERCEPTION_CASE_01,
    SSL_INTERCEPTION_CASE_02.case_id: SSL_INTERCEPTION_CASE_02,
}
