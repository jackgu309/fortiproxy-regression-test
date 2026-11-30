"""Shared value types for Policy ID verification.

The real adapter lives in :mod:`fortiproxy_regression.splunk_adapter`; this
module holds only contract types, marker helpers and the offline fake.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Protocol
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MARKER_QUERY_KEY = "frt"


class VerificationStatus(str, Enum):
    """Observable outcome of a Policy ID verification."""

    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class TimeWindow:
    """Bounded interval used to correlate a request with a Splunk log line."""

    start: datetime
    end: datetime

    def format_text(self) -> str:
        return f"{_format_time(self.start)}..{_format_time(self.end)}"


@dataclass(frozen=True)
class PolicyIdVerification:
    """Externally observable result of one Policy ID assertion."""

    status: VerificationStatus
    time_window: TimeWindow
    query_url: str
    expected_policyid: str
    marker: str | None
    observed_policyids: tuple[str, ...] = ()
    reason: str = ""

    def format_text(self) -> str:
        return (
            f"policyid={self.expected_policyid} status={self.status.value} "
            f"window={self.time_window.format_text()} url={self.query_url} "
            f"marker={self.marker!r} observed={list(self.observed_policyids)!r} "
            f"reason={self.reason!r}"
        )


class QueryPolicyId(Protocol):
    """The agreed adapter contract; no assumption about Splunk's API."""

    def __call__(
        self, marker: str, policyid: str, time_window: TimeWindow
    ) -> Sequence[str]: ...


class FakePolicyIdAdapter:
    """Offline stand-in for :class:`QueryPolicyId`; never connects to Splunk."""

    def __init__(self, observed_by_marker: Mapping[str, Sequence[str]] | None = None):
        self._observed_by_marker = {
            key: tuple(values)
            for key, values in (observed_by_marker or {}).items()
        }

    def __call__(
        self, marker: str, policyid: str, time_window: TimeWindow
    ) -> Sequence[str]:
        return self._observed_by_marker.get(marker, ())


def make_query_marker(run_id: str, case_id: str) -> str:
    """Return the unique log-correlation marker for one case attempt."""
    return f"{MARKER_QUERY_KEY}={run_id}-{case_id}"


def append_query_marker(target_url: str, marker: str) -> str:
    """Append ``marker`` to a target URL without dropping an existing query."""
    key, separator, value = marker.partition("=")
    if not separator:
        raise ValueError(f"malformed query marker: {marker!r}")
    parts = urlsplit(target_url)
    query = [
        (name, item)
        for name, item in parse_qsl(parts.query, keep_blank_values=True)
        if name != key
    ]
    query.append((key, value))
    return urlunsplit(parts._replace(query=urlencode(query)))


def verify_policyid(
    *,
    target_url: str,
    expected_policyid: str,
    time_window: TimeWindow,
    enabled: bool,
    adapter: QueryPolicyId,
    marker: str | None = None,
) -> PolicyIdVerification:
    """Observe whether the expected Policy ID was found for ``marker``."""
    if not enabled:
        reason = (
            "Splunk settings absent; Policy ID assertion skipped. "
            f"time_window={time_window.format_text()} "
            f"target_url={target_url} expected_policyid={expected_policyid} "
            "can be checked manually on the internal Splunk platform."
        )
        return PolicyIdVerification(
            status=VerificationStatus.SKIPPED,
            time_window=time_window,
            query_url=target_url,
            expected_policyid=expected_policyid,
            marker=marker,
            reason=reason,
        )

    if marker is None:
        raise ValueError("Splunk verification enabled but no query marker is present")
    observed = tuple(
        str(value) for value in adapter(marker, expected_policyid, time_window)
    )
    if expected_policyid in observed:
        status, reason = VerificationStatus.PASSED, ""
    else:
        status = VerificationStatus.FAILED
        reason = (
            f"expected Policy ID {expected_policyid!r} was not observed for "
            f"marker {marker!r} within {time_window.format_text()} "
            f"at {target_url}; observed {list(observed)!r}"
        )
    return PolicyIdVerification(
        status=status,
        time_window=time_window,
        query_url=target_url,
        expected_policyid=expected_policyid,
        marker=marker,
        observed_policyids=observed,
        reason=reason,
    )


def _format_time(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")
