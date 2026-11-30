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
) -> Evidence:
    """Return evidence for ``case_id`` at ``(node, port)``.

    ``collector`` is injectable so offline tests supply fabricated evidence
    through the same seam as live execution.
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

        collector = collect_evidence

    evidence = collector(case)
    evidence.expected_issuer = settings.INSPECTION_CA_BY_NODE.get(case.node)
    return evidence
