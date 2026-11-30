"""Primary seam: execute one case for one (node, port) target."""

from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timezone

from . import settings
from .evidence import Evidence
from .policyid import append_query_marker, make_query_marker


def execute_case(
    case_id: str | settings.CaseTarget,
    node: str | None = None,
    port: int | None = None,
    *,
    collector: Callable[[settings.CaseTarget], Evidence] | None = None,
    exchange: object | None = None,
    authenticator: object | None = None,
    splunk: settings.SplunkSettings | None = None,
) -> Evidence:
    """Return evidence for ``case_id`` at ``(node, port)``.

    A :class:`~fortiproxy_regression.settings.CaseTarget` may be supplied in
    place of the three scalar arguments. ``collector`` is injectable so
    offline tests supply fabricated evidence through the same seam as live
    execution. ``exchange`` and ``authenticator`` are the narrow injection
    points for offline proxy-authentication tests.
    """
    case = settings.resolve_case_target(case_id, node, port)
    rule = settings.CASE_RULES_BY_ID[case.case_id]

    if collector is None:
        from .transport import collect_download_evidence, collect_evidence

        def collector(target):
            if rule.collector is settings.CollectorKind.DOWNLOAD:
                return collect_download_evidence(
                    target, exchange=exchange, authenticator=authenticator
                )
            return collect_evidence(
                target, exchange=exchange, authenticator=authenticator
            )

    if splunk is None:
        splunk = settings.splunk_settings()
    marker = None
    if splunk.enabled:
        marker = make_query_marker(splunk.run_id, case.case_id)
        case = replace(case, target_url=append_query_marker(case.target_url, marker))

    requested_at = datetime.now(timezone.utc)
    evidence = collector(case)
    evidence.requested_at = requested_at
    evidence.query_marker = marker
    evidence.expected_auth_mode = case.auth_mode
    evidence.expected_issuer = (
        settings.INSPECTION_CA_BY_NODE.get(case.node)
        if rule.expect_inspection_ca
        else None
    )
    return evidence
