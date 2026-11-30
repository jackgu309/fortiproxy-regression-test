"""Primary seam: execute one case for one (node, port) target."""

from collections.abc import Callable

from . import settings
from .evidence import Evidence


def execute_case(
    case_id: str,
    node: str,
    port: int,
    *,
    collector: Callable[[settings.CaseTarget], Evidence] | None = None,
    exchange: object | None = None,
    authenticator: object | None = None,
) -> Evidence:
    """Return evidence for ``case_id`` at ``(node, port)``.

    ``collector`` is injectable so offline tests supply fabricated evidence
    through the same seam as live execution. ``exchange`` and ``authenticator``
    are the narrow injection points for offline proxy-authentication tests.
    """
    case = settings.CASES.get(case_id)
    if case is None:
        raise KeyError(f"unknown case id: {case_id}")
    if (node, port) != (case.node, case.port):
        raise ValueError(
            f"case {case_id} targets ({case.node}, {case.port}), "
            f"got ({node}, {port})"
        )

    if collector is None:
        from .transport import collect_evidence

        def collector(target):
            return collect_evidence(
                target, exchange=exchange, authenticator=authenticator
            )

    evidence = collector(case)
    evidence.expected_issuer = settings.INSPECTION_CA_BY_NODE.get(case.node)
    return evidence
