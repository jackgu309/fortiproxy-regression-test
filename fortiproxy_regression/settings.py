"""Single source of truth for node, port, target and Inspection CA constants."""

import os
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from .policyid import TimeWindow

CASE_01_SSL_INTERCEPTION_NON_AUTH = "case-01-ssl-interception-non-auth"

SHGHUIYU01 = "shghuiyu01"
SHGHUIYU01_PROXY_HOST = "shghuiyu01.test.com.cn"
USER_PROXY_NON_AUTH_PORT = 9090
SSL_INTERCEPTION_TARGET_URL = "https://www.baidu.com"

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


SSL_INTERCEPTION_CASE_01 = CaseTarget(
    case_id=CASE_01_SSL_INTERCEPTION_NON_AUTH,
    node=SHGHUIYU01,
    proxy_host=SHGHUIYU01_PROXY_HOST,
    port=USER_PROXY_NON_AUTH_PORT,
    target_url=SSL_INTERCEPTION_TARGET_URL,
)

CASES = {SSL_INTERCEPTION_CASE_01.case_id: SSL_INTERCEPTION_CASE_01}

# Policy IDs recorded in index fortinet_proxy for allowed SSL Interception traffic.
EXPECTED_POLICYID_BY_CASE = {CASE_01_SSL_INTERCEPTION_NON_AUTH: "29"}
