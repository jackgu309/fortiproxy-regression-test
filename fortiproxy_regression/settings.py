"""Single source of truth for node, port, target and Inspection CA constants."""

from dataclasses import dataclass

CASE_01_SSL_INTERCEPTION_NON_AUTH = "case-01-ssl-interception-non-auth"
CASE_05_CATEGORY_FILTERING_BAD = "case-05-category-filtering-bad"

SHGHUIYU01 = "shghuiyu01"
SHGHUIYU01_PROXY_HOST = "shghuiyu01.test.com.cn"
USER_PROXY_NON_AUTH_PORT = 9090
SSL_INTERCEPTION_TARGET_URL = "https://www.baidu.com"
BAD_CATEGORY_TARGET_URL = "https://pan.baidu.com"

BLOCKED_RESPONSE_KEYWORDS = (
    "Fortinet",
    "FortiProxy",
    "Web Filtering",
    "Blocked by",
    "Access Denied",
)
BLOCKED_RESPONSE_STATUS_CODES = frozenset({403})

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


SSL_INTERCEPTION_CASE_01 = CaseTarget(
    case_id=CASE_01_SSL_INTERCEPTION_NON_AUTH,
    node=SHGHUIYU01,
    proxy_host=SHGHUIYU01_PROXY_HOST,
    port=USER_PROXY_NON_AUTH_PORT,
    target_url=SSL_INTERCEPTION_TARGET_URL,
)

BAD_CATEGORY_CASE_05 = CaseTarget(
    case_id=CASE_05_CATEGORY_FILTERING_BAD,
    node=SHGHUIYU01,
    proxy_host=SHGHUIYU01_PROXY_HOST,
    port=USER_PROXY_NON_AUTH_PORT,
    target_url=BAD_CATEGORY_TARGET_URL,
)

CASES = {
    SSL_INTERCEPTION_CASE_01.case_id: SSL_INTERCEPTION_CASE_01,
    BAD_CATEGORY_CASE_05.case_id: BAD_CATEGORY_CASE_05,
}
