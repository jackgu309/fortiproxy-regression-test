"""The single adapter boundary to the internal ``query-from-splunk`` package.

The package's import path, function signature and return shape are not
available in this environment. This module deliberately does not import it:
guessing an API would create a false binding. Once a usage example is
supplied, bind the real function here and nowhere else.
"""

from collections.abc import Sequence

from . import settings
from .policyid import TimeWindow


class SplunkAdapterUnavailableError(RuntimeError):
    """The real Splunk adapter cannot be used in this environment."""


def query_policyid(
    marker: str, policyid: str, time_window: TimeWindow
) -> Sequence[str]:
    """Return Policy IDs observed for ``marker`` inside ``time_window``.

    This is the agreed ``query_policyid(marker, policyid, time_window)``
    contract and the only place that is allowed to touch ``query-from-splunk``.
    Offline tests use :class:`fortiproxy_regression.policyid.FakePolicyIdAdapter`
    instead of this function.
    """
    if not settings.splunk_settings().enabled:
        raise SplunkAdapterUnavailableError(
            "Splunk verification is disabled; query_policyid must not be called."
        )
    raise SplunkAdapterUnavailableError(
        "The internal query-from-splunk usage example has not been supplied, "
        "so query_policyid is intentionally unbound. Do not guess its import "
        "path, function signature or return shape; bind the real function here "
        "once an example is available."
    )
