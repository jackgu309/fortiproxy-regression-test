"""Single source of truth for node, port, target and Inspection CA constants."""

import os
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from .policyid import TimeWindow

CASE_01_SSL_INTERCEPTION_NON_AUTH = "case-01-ssl-interception-non-auth"
CASE_02_SSL_INTERCEPTION_AUTH = "case-02-ssl-interception-auth"
CASE_05_CATEGORY_FILTERING_BAD = "case-05-category-filtering-bad"
CASE_09_BANNED_FILE_BLOCK = "case-09-banned-file-block"
CASE_10_BANNED_FILE_EXCEPTION = "case-10-banned-file-exception"
CASE_11_NOT_BANNED_FILE = "case-11-not-banned-file"

SHGHUIYU01 = "shghuiyu01"
SHGHUIYU01_PROXY_HOST = "shghuiyu01.test.com.cn"
USER_PROXY_NON_AUTH_PORT = 9090
USER_PROXY_AUTH_PORT = 9999
SSL_INTERCEPTION_TARGET_URL = "https://www.baidu.com"
BAD_CATEGORY_TARGET_URL = "https://pan.baidu.com"
BANNED_FILE_EXE_URL = (
    "https://file.foxitreader.cn/file/Channel/reader/"
    "foxitxz_GA_NoFinishPage_FoxitInst.exe"
)
BANNED_FILE_EXCEPTION_MSI_URL = (
    "https://demo.passware.com/files/PasswareKitAgent_64bit_Setup.msi"
)
FORTIPROXY_DOCUMENTATION_URL = (
    "https://doc.fortinet.com/document/fortiproxy/7.6.6/"
    "administration-guide/93302/getting-started"
)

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

BANNED_FILE_EXE_CASE = CaseTarget(
    case_id=CASE_09_BANNED_FILE_BLOCK,
    node=SHGHUIYU01,
    proxy_host=SHGHUIYU01_PROXY_HOST,
    port=USER_PROXY_NON_AUTH_PORT,
    target_url=BANNED_FILE_EXE_URL,
)

BANNED_FILE_EXCEPTION_MSI_CASE = CaseTarget(
    case_id=CASE_10_BANNED_FILE_EXCEPTION,
    node=SHGHUIYU01,
    proxy_host=SHGHUIYU01_PROXY_HOST,
    port=USER_PROXY_NON_AUTH_PORT,
    target_url=BANNED_FILE_EXCEPTION_MSI_URL,
)

NOT_BANNED_PDF_CASE = CaseTarget(
    case_id=CASE_11_NOT_BANNED_FILE,
    node=SHGHUIYU01,
    proxy_host=SHGHUIYU01_PROXY_HOST,
    port=USER_PROXY_NON_AUTH_PORT,
    target_url=FORTIPROXY_DOCUMENTATION_URL,
)

DOWNLOAD_CASE_IDS = frozenset(
    {
        CASE_09_BANNED_FILE_BLOCK,
        CASE_10_BANNED_FILE_EXCEPTION,
        CASE_11_NOT_BANNED_FILE,
    }
)

CASES = {
    SSL_INTERCEPTION_CASE_01.case_id: SSL_INTERCEPTION_CASE_01,
    SSL_INTERCEPTION_CASE_02.case_id: SSL_INTERCEPTION_CASE_02,
    BAD_CATEGORY_CASE_05.case_id: BAD_CATEGORY_CASE_05,
    BANNED_FILE_EXE_CASE.case_id: BANNED_FILE_EXE_CASE,
    BANNED_FILE_EXCEPTION_MSI_CASE.case_id: BANNED_FILE_EXCEPTION_MSI_CASE,
    NOT_BANNED_PDF_CASE.case_id: NOT_BANNED_PDF_CASE,
}

# Policy IDs recorded in index fortinet_proxy for allowed SSL Interception traffic.
EXPECTED_POLICYID_BY_CASE = {CASE_01_SSL_INTERCEPTION_NON_AUTH: "29"}
