"""Single source of truth for node, port, target and Inspection CA constants."""

import os
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from .policyid import TimeWindow

CASE_01_SSL_INTERCEPTION_NON_AUTH = "case-01-ssl-interception-non-auth"
CASE_02_SSL_INTERCEPTION_AUTH = "case-02-ssl-interception-auth"
CASE_04_CATEGORY_FILTERING_GOOD = "case-04-category-filtering-good"
CASE_05_CATEGORY_FILTERING_BAD = "case-05-category-filtering-bad"
CASE_06_CUSTOMIZED_ALLOWLIST_USER = "case-06-customized-allowlist-user"
CASE_06_CUSTOMIZED_ALLOWLIST_APP = "case-06-customized-allowlist-app"
CASE_07_CUSTOMIZED_BLOCKLIST_USER = "case-07-customized-blocklist-user"
CASE_08_CUSTOMIZED_BLOCKLIST_APP = "case-08-customized-blocklist-app"

SHGHUIYU01 = "shghuiyu01"
SHGHUIYU02 = "shghuiyu02"
SHGHUIYU03 = "shghuiyu03"
SHGHUIYU04 = "shghuiyu04"
BJVHUIYU01 = "bjvhuiyu01"
BJVHUIYU02 = "bjvhuiyu02"
BJVHUIYU03 = "bjvhuiyu03"
BJVHUIYU04 = "bjvhuiyu04"
SHGHUIYU01_PROXY_HOST = "shghuiyu01.test.com.cn"
SHGHUIYU02_PROXY_HOST = "shghuiyu02.test.com.cn"
SHGHUIYU03_PROXY_HOST = "shghuiyu03.test.com.cn"
SHGHUIYU04_PROXY_HOST = "shghuiyu04.test.com.cn"
BJVHUIYU01_PROXY_HOST = "bjvhuiyu01.test.com.cn"
BJVHUIYU02_PROXY_HOST = "bjvhuiyu02.test.com.cn"
BJVHUIYU03_PROXY_HOST = "bjvhuiyu03.test.com.cn"
BJVHUIYU04_PROXY_HOST = "bjvhuiyu04.test.com.cn"
USER_PROXY_NODES = (
    SHGHUIYU01,
    SHGHUIYU02,
    BJVHUIYU01,
    BJVHUIYU02,
)
APP_PROXY_NODES = (
    SHGHUIYU03,
    SHGHUIYU04,
    BJVHUIYU03,
    BJVHUIYU04,
)
PROXY_HOST_BY_NODE = {
    SHGHUIYU01: SHGHUIYU01_PROXY_HOST,
    SHGHUIYU02: SHGHUIYU02_PROXY_HOST,
    SHGHUIYU03: SHGHUIYU03_PROXY_HOST,
    SHGHUIYU04: SHGHUIYU04_PROXY_HOST,
    BJVHUIYU01: BJVHUIYU01_PROXY_HOST,
    BJVHUIYU02: BJVHUIYU02_PROXY_HOST,
    BJVHUIYU03: BJVHUIYU03_PROXY_HOST,
    BJVHUIYU04: BJVHUIYU04_PROXY_HOST,
}
USER_PROXY_NON_AUTH_PORT = 9090
USER_PROXY_AUTH_PORT = 9999
USER_PROXY_PORTS = (USER_PROXY_NON_AUTH_PORT, USER_PROXY_AUTH_PORT)
APP_PROXY_NON_AUTH_PORT = 8080
APP_PROXY_AUTH_PORT = 8888
APP_PROXY_WINHTTP_PORT = 7777
APP_PROXY_PORTS = (
    APP_PROXY_NON_AUTH_PORT,
    APP_PROXY_AUTH_PORT,
    APP_PROXY_WINHTTP_PORT,
)
SSL_INTERCEPTION_TARGET_URL = "https://www.baidu.com"
GOOD_CATEGORY_TARGET_URL = "https://www.baidu.com"
BAD_CATEGORY_TARGET_URL = "https://pan.baidu.com"
USER_ALLOWLIST_TARGET_URL = "https://www.real.com"
APP_ALLOWLIST_TARGET_URL = "https://www.foxitsoftware.cn"
USER_BLOCKLIST_TARGET_URL = "https://www.zhihu.com"
APP_BLOCKLIST_TARGET_URL = "https://www.msftconnecttests.com"

BLOCKED_RESPONSE_KEYWORDS = (
    "Fortinet",
    "FortiProxy",
    "Web Filtering",
    "Blocked by",
    "Access Denied",
)
BLOCKED_RESPONSE_STATUS_CODES = frozenset({403})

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
DEFAULT_SPLUNK_TIME_WINDOW_MINUTES = 5
SPLUNK_ENABLED_ENV = "FRT_SPLUNK_ENABLED"
SPLUNK_TIME_WINDOW_MINUTES_ENV = "FRT_SPLUNK_TIME_WINDOW_MINUTES"
RUN_ID_ENV = "FRT_RUN_ID"

# One generated run id per process keeps every case's marker correlated to
# the same run when FRT_RUN_ID is not supplied explicitly.
_GENERATED_RUN_ID = uuid.uuid4().hex


@dataclass(frozen=True)
class SplunkSettings:
    """Whether marker-based Splunk correlation is enabled for a run."""

    enabled: bool
    time_window_minutes: int = DEFAULT_SPLUNK_TIME_WINDOW_MINUTES
    run_id: str = ""


def splunk_settings(env: Mapping[str, str] | None = None) -> SplunkSettings:
    """Read Splunk verification settings from environment variables only."""
    source = os.environ if env is None else env
    enabled = (
        source.get(SPLUNK_ENABLED_ENV, "").strip().lower()
        in {"1", "true", "yes", "on"}
    )
    minutes = int(
        source.get(
            SPLUNK_TIME_WINDOW_MINUTES_ENV, DEFAULT_SPLUNK_TIME_WINDOW_MINUTES
        )
    )
    run_id = source.get(RUN_ID_ENV, "").strip()
    if enabled and not run_id:
        run_id = _GENERATED_RUN_ID
    return SplunkSettings(
        enabled=enabled,
        time_window_minutes=minutes,
        run_id=run_id,
    )


def time_window_for(
    moment: datetime, splunk: SplunkSettings | None = None
) -> TimeWindow:
    """Return the bounded lookup window that follows ``moment``."""
    splunk = splunk or splunk_settings()
    if splunk.time_window_minutes <= 0:
        raise ValueError("Splunk time window must be a positive number of minutes")
    return TimeWindow(
        start=moment,
        end=moment + timedelta(minutes=splunk.time_window_minutes),
    )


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

BAD_CATEGORY_CASE_05 = CaseTarget(
    case_id=CASE_05_CATEGORY_FILTERING_BAD,
    node=SHGHUIYU01,
    proxy_host=SHGHUIYU01_PROXY_HOST,
    port=USER_PROXY_NON_AUTH_PORT,
    target_url=BAD_CATEGORY_TARGET_URL,
)


def _user_proxy_targets(
    case_id: str, target_url: str, *, auth_ports=(USER_PROXY_AUTH_PORT,)
) -> tuple[CaseTarget, ...]:
    """Expand one case across every User Proxy node and port."""
    return tuple(
        CaseTarget(
            case_id=case_id,
            node=node,
            proxy_host=PROXY_HOST_BY_NODE[node],
            port=port,
            target_url=target_url,
            auth_mode=AUTH_MODE_NEGOTIATE if port in auth_ports else None,
        )
        for node in USER_PROXY_NODES
        for port in USER_PROXY_PORTS
    )


def _app_proxy_targets(
    case_id: str, target_url: str, *, auth_ports=(APP_PROXY_AUTH_PORT,)
) -> tuple[CaseTarget, ...]:
    """Expand one case across every App Proxy node and port."""
    return tuple(
        CaseTarget(
            case_id=case_id,
            node=node,
            proxy_host=PROXY_HOST_BY_NODE[node],
            port=port,
            target_url=target_url,
            auth_mode=AUTH_MODE_NEGOTIATE if port in auth_ports else None,
        )
        for node in APP_PROXY_NODES
        for port in APP_PROXY_PORTS
    )


CASE_TARGETS_BY_ID = {
    CASE_01_SSL_INTERCEPTION_NON_AUTH: (SSL_INTERCEPTION_CASE_01,),
    CASE_02_SSL_INTERCEPTION_AUTH: (SSL_INTERCEPTION_CASE_02,),
    CASE_04_CATEGORY_FILTERING_GOOD: _user_proxy_targets(
        CASE_04_CATEGORY_FILTERING_GOOD, GOOD_CATEGORY_TARGET_URL
    ),
    CASE_05_CATEGORY_FILTERING_BAD: _user_proxy_targets(
        CASE_05_CATEGORY_FILTERING_BAD, BAD_CATEGORY_TARGET_URL
    ),
    CASE_06_CUSTOMIZED_ALLOWLIST_USER: _user_proxy_targets(
        CASE_06_CUSTOMIZED_ALLOWLIST_USER, USER_ALLOWLIST_TARGET_URL
    ),
    CASE_06_CUSTOMIZED_ALLOWLIST_APP: _app_proxy_targets(
        CASE_06_CUSTOMIZED_ALLOWLIST_APP, APP_ALLOWLIST_TARGET_URL
    ),
    CASE_07_CUSTOMIZED_BLOCKLIST_USER: _user_proxy_targets(
        CASE_07_CUSTOMIZED_BLOCKLIST_USER, USER_BLOCKLIST_TARGET_URL
    ),
    CASE_08_CUSTOMIZED_BLOCKLIST_APP: _app_proxy_targets(
        CASE_08_CUSTOMIZED_BLOCKLIST_APP, APP_BLOCKLIST_TARGET_URL
    ),
}

CASES = {
    case_id: targets[0] for case_id, targets in CASE_TARGETS_BY_ID.items()
}

# Policy IDs recorded in index fortinet_proxy for the regression cases.
EXPECTED_POLICYID_BY_CASE = {
    CASE_01_SSL_INTERCEPTION_NON_AUTH: "29",
    CASE_04_CATEGORY_FILTERING_GOOD: "29",
    CASE_06_CUSTOMIZED_ALLOWLIST_USER: "129",
    CASE_06_CUSTOMIZED_ALLOWLIST_APP: "16",
    CASE_07_CUSTOMIZED_BLOCKLIST_USER: "26",
    CASE_08_CUSTOMIZED_BLOCKLIST_APP: "299",
}
