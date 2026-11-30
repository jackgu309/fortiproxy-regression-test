"""Configurable adapter boundary to the internal Splunk query package.

The internal package's import path, function signature and return shape are
not available in this environment, so this module never guesses an API. The
real callable can be bound at run time either through
``FRT_SPLUNK_ADAPTER=module:callable`` or with
:func:`register_policyid_adapter`; both use the documented contract
``callable(marker, policyid, time_window) -> sequence[str]``.
"""

import importlib
import os
from collections.abc import Callable, Sequence

from . import settings
from .policyid import TimeWindow

PolicyIdAdapter = Callable[[str, str, TimeWindow], Sequence[str]]

_registered_adapter: PolicyIdAdapter | None = None


class SplunkAdapterUnavailableError(RuntimeError):
    """The real Splunk adapter cannot be used in this environment."""


def register_policyid_adapter(adapter: PolicyIdAdapter) -> None:
    """Register a callable that implements the adapter contract."""
    global _registered_adapter
    if not callable(adapter):
        raise TypeError("Policy ID adapter must be callable")
    _registered_adapter = adapter


def reset_policyid_adapter() -> None:
    """Clear an explicitly registered adapter (mainly for tests)."""
    global _registered_adapter
    _registered_adapter = None


def _adapter_from_spec(spec: str) -> PolicyIdAdapter:
    """Import ``module:callable`` without assuming a Splunk package API."""
    module_name, separator, attribute_path = spec.partition(":")
    if not separator or not module_name.strip() or not attribute_path.strip():
        raise SplunkAdapterUnavailableError(
            f"{settings.SPLUNK_ADAPTER_ENV} must be 'module:callable', got {spec!r}"
        )
    try:
        candidate = importlib.import_module(module_name.strip())
        for attribute in attribute_path.strip().split("."):
            candidate = getattr(candidate, attribute)
    except (ImportError, AttributeError) as error:
        raise SplunkAdapterUnavailableError(
            f"cannot import Splunk adapter {spec!r}: {error}"
        ) from error
    if not callable(candidate):
        raise SplunkAdapterUnavailableError(
            f"Splunk adapter {spec!r} is not callable"
        )
    return candidate


def resolve_policyid_adapter() -> PolicyIdAdapter | None:
    """Return the injected adapter, if one has been configured."""
    if _registered_adapter is not None:
        return _registered_adapter
    spec = os.environ.get(settings.SPLUNK_ADAPTER_ENV, "").strip()
    return _adapter_from_spec(spec) if spec else None


def query_policyid(
    marker: str, policyid: str, time_window: TimeWindow
) -> Sequence[str]:
    """Return Policy IDs observed for ``marker`` inside ``time_window``.

    The callable is supplied by configuration or registration; no internal
    Splunk API is inferred. The return value is coerced to a tuple of strings.
    """
    if not settings.splunk_settings().enabled:
        raise SplunkAdapterUnavailableError(
            "Splunk verification is disabled; query_policyid must not be called."
        )

    adapter = resolve_policyid_adapter()
    if adapter is None:
        raise SplunkAdapterUnavailableError(
            "The internal query-from-splunk usage example has not been supplied, "
            "so query_policyid is intentionally unbound. Bind a callable through "
            f"{settings.SPLUNK_ADAPTER_ENV}=module:callable or "
            "register_policyid_adapter(); do not guess its import path, function "
            "signature or return shape."
        )
    try:
        return tuple(str(value) for value in adapter(marker, policyid, time_window))
    except Exception as error:
        raise SplunkAdapterUnavailableError(
            f"the configured Splunk adapter failed: {error}"
        ) from error
