"""Single source of truth for node, port, target and Inspection CA constants."""

import os
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from .policyid import TimeWindow

CASE_01_SSL_INTERCEPTION_NON_AUTH = "case-01-ssl-interception-non-auth"
CASE_02_SSL_INTERCEPTION_AUTH = "case-02-ssl-interception-auth"
CASE_SSL_INTERCEPTION_APP = "case-ssl-interception-app"
CASE_05_CATEGORY_FILTERING_BAD = "case-05-category-filtering-bad"

SHGHUIYU01 = "shghuiyu01"
SHGHUIYU01_PROXY_HOST = "shghuiyu01.test.com.cn"
SHGHUIYU02 = "shghuiyu02"
SHGHUIYU02_PROXY_HOST = "shghuiyu02.test.com.cn"
SHGHUIYU03 = "shghuiyu03"
SHGHUIYU03_PROXY_HOST = "shghuiyu03.test.com.cn"
SHGHUIYU04 = "shghuiyu04"
SHGHUIYU04_PROXY_HOST = "shghuiyu04.test.com.cn"
BJVHUIYU01 = "bjvhuiyu01"
BJVHUIYU01_PROXY_HOST = "bjvhuiyu01.test.com.cn"
BJVHUIYU02 = "bjvhuiyu02"
BJVHUIYU02_PROXY_HOST = "bjvhuiyu02.test.com.cn"
BJVHUIYU03 = "bjvhuiyu03"
BJVHUIYU03_PROXY_HOST = "bjvhuiyu03.test.com.cn"
BJVHUIYU04 = "bjvhuiyu04"
BJVHUIYU04_PROXY_HOST = "bjvhuiyu04.test.com.cn"

USER_PROXY_NODES = (SHGHUIYU01, SHGHUIYU02, BJVHUIYU01, BJVHUIYU02)
APP_PROXY_NODES = (SHGHUIYU03, SHGHUIYU04, BJVHUIYU03, BJVHUIYU04)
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
APP_PROXY_NON_AUTH_PORT = 8080
APP_PROXY_AUTH_PORT = 8888
APP_PROXY_WINHTTP_PORT = 7777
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

AUTH_MODE_NEGOTIATE = "negotiate"
AUTH_MODE_BASIC = "basic"
PROXY_AUTH_MODE_ENV = "FORTIPROXY_AUTH_MODE"
PROXY_USERNAME_ENV = "FORTIPROXY_PROXY_USERNAME"
PROXY_PASSWORD_ENV = "FORTIPROXY_PROXY_PASSWORD"
PROXY_DOMAIN_ENV = "FORTIPROXY_PROXY_DOMAIN"
CREDENTIAL_TARGET_ENV = "FORTIPROXY_CREDENTIAL_TARGET"

INSPECTION_CA_BY_NODE = {
    SHGHUIYU01: "Morgan Stanley Prod COD S2 SSL Inspection CA 01",
    SHGHUIYU02: "Morgan Stanley Prod COD S2 SSL Inspection CA 02",
    SHGHUIYU03: "Morgan Stanley Prod COD S2 SSL Inspection CA 03",
    SHGHUIYU04: "Morgan Stanley Prod COD S2 SSL Inspection CA 04",
    BJVHUIYU01: "Morgan Stanley Prod COD S2 SSL Inspection CA 05",
    BJVHUIYU02: "Morgan Stanley Prod COD S2 SSL Inspection CA 06",
    BJVHUIYU03: "Morgan Stanley Prod COD S2 SSL Inspection CA 07",
    BJVHUIYU04: "Morgan Stanley Prod COD S2 SSL Inspection CA 08",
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


def _ssl_interception_target(
    case_id: str, node: str, port: int, auth_mode: str | None = None
) -> CaseTarget:
    return CaseTarget(
        case_id=case_id,
        node=node,
        proxy_host=PROXY_HOST_BY_NODE[node],
        port=port,
        target_url=SSL_INTERCEPTION_TARGET_URL,
        auth_mode=auth_mode,
    )


SSL_INTERCEPTION_NON_AUTH_TARGETS = (SSL_INTERCEPTION_CASE_01,) + tuple(
    _ssl_interception_target(
        CASE_01_SSL_INTERCEPTION_NON_AUTH, node, USER_PROXY_NON_AUTH_PORT
    )
    for node in USER_PROXY_NODES[1:]
)
SSL_INTERCEPTION_AUTH_TARGETS = (SSL_INTERCEPTION_CASE_02,) + tuple(
    _ssl_interception_target(
        CASE_02_SSL_INTERCEPTION_AUTH, node, USER_PROXY_AUTH_PORT, AUTH_MODE_NEGOTIATE
    )
    for node in USER_PROXY_NODES[1:]
)
APP_PROXY_PORT_AUTH_MODES = (
    (APP_PROXY_AUTH_PORT, AUTH_MODE_NEGOTIATE),
    (APP_PROXY_NON_AUTH_PORT, None),
    (APP_PROXY_WINHTTP_PORT, None),
)
SSL_INTERCEPTION_APP_TARGETS = tuple(
    _ssl_interception_target(CASE_SSL_INTERCEPTION_APP, node, port, auth_mode)
    for node in APP_PROXY_NODES
    for port, auth_mode in APP_PROXY_PORT_AUTH_MODES
)

SSL_INTERCEPTION_CASE_TARGETS = {
    (target.case_id, target.node, target.port): target
    for target in (
        SSL_INTERCEPTION_NON_AUTH_TARGETS
        + SSL_INTERCEPTION_AUTH_TARGETS
        + SSL_INTERCEPTION_APP_TARGETS
    )
}

CASES = {
    SSL_INTERCEPTION_CASE_01.case_id: SSL_INTERCEPTION_CASE_01,
    SSL_INTERCEPTION_CASE_02.case_id: SSL_INTERCEPTION_CASE_02,
    CASE_SSL_INTERCEPTION_APP: SSL_INTERCEPTION_APP_TARGETS[0],
    BAD_CATEGORY_CASE_05.case_id: BAD_CATEGORY_CASE_05,
}


def case_target(case_id: str, node: str, port: int) -> CaseTarget:
    """Resolve one case to its explicitly configured (node, port) target."""
    target = SSL_INTERCEPTION_CASE_TARGETS.get((case_id, node, port))
    if target is not None:
        return target
    case = CASES.get(case_id)
    if case is None:
        raise KeyError(f"unknown case id: {case_id}")
    if (node, port) != (case.node, case.port):
        raise ValueError(
            f"case {case_id} has no target ({node}, {port}); "
            f"known target is ({case.node}, {case.port})"
        )
    return case


# Policy IDs recorded in index fortinet_proxy for allowed SSL Interception traffic.
EXPECTED_POLICYID_BY_CASE = {CASE_01_SSL_INTERCEPTION_NON_AUTH: "29"}
