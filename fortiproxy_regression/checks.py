"""Assertions that consume only the case-executor's evidence."""

from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import settings
from .evidence import MAGIC_PREFIX_BY_TYPE, Evidence
from .policyid import PolicyIdVerification, QueryPolicyId, TimeWindow, verify_policyid


def assert_ssl_interception(evidence: Evidence, expected_issuer: str) -> None:
    """Accept only evidence whose served leaf issuer is the expected CA."""
    if evidence.error:
        raise AssertionError(
            f"SSL Interception on {evidence.node}: expected Inspection CA "
            f"{expected_issuer!r}, but evidence has error {evidence.error!r}. "
            f"Evidence: {evidence.format_text()}"
        )
    if evidence.certificate_issuer != expected_issuer:
        raise AssertionError(
            f"SSL Interception on {evidence.node}: expected Inspection CA "
            f"{expected_issuer!r}, got {evidence.certificate_issuer!r}. "
            f"Evidence: {evidence.format_text()}"
        )


def is_blocked_response(evidence: Evidence) -> bool:
    """Return True when evidence carries a configured block-page signal."""
    if evidence.error:
        return False
    if evidence.status_code is None:
        return False
    if evidence.status_code in settings.BLOCKED_RESPONSE_STATUS_CODES:
        return True
    header_text = " ".join(
        f"{name} {value}"
        for name, value in evidence.headers.items()
        if name.lower() not in {"content-disposition"}
    ).casefold()
    body = evidence.body_excerpt.casefold()
    response_text = f"{header_text} {body}"
    return any(
        keyword.casefold() in response_text
        for keyword in settings.BLOCKED_RESPONSE_KEYWORDS
    )


def check_bad_category_case(evidence: Evidence) -> None:
    """Accept only evidence that observes a Blocked Response."""
    if not is_blocked_response(evidence):
        raise AssertionError(
            f"bad-category case {evidence.case_id} has no Blocked Response: "
            f"{evidence.format_text()}"
        )


def check_banned_file_case(evidence: Evidence) -> None:
    """Accept only evidence that observes a Blocked Response for a banned file."""
    if not is_blocked_response(evidence):
        raise AssertionError(
            f"banned-file case {evidence.case_id} has no Blocked Response: "
            f"{evidence.format_text()}"
        )


def check_download_success_case(
    evidence: Evidence, expected_extension: str, expected_type: str
) -> None:
    """Accept a successful download whose extension, size and magic bytes agree."""
    artifact = evidence.download
    if evidence.error:
        raise AssertionError(
            f"download case {evidence.case_id} recorded error {evidence.error!r}: "
            f"{evidence.format_text()}"
        )
    if evidence.status_code is None or not 200 <= evidence.status_code < 300:
        raise AssertionError(
            f"download case {evidence.case_id} has no successful HTTP response: "
            f"{evidence.format_text()}"
        )
    if artifact is None:
        raise AssertionError(
            f"download case {evidence.case_id} has no downloaded artifact: "
            f"{evidence.format_text()}"
        )
    if artifact.extension != expected_extension:
        raise AssertionError(
            f"download case {evidence.case_id} expected extension "
            f"{expected_extension!r}, got {artifact.extension!r}: "
            f"{evidence.format_text()}"
        )
    if artifact.size <= 0 or len(artifact.content) != artifact.size:
        raise AssertionError(
            f"download case {evidence.case_id} has empty or inconsistent content: "
            f"{evidence.format_text()}"
        )
    magic = MAGIC_PREFIX_BY_TYPE.get(expected_type)
    if magic is None:
        raise AssertionError(f"unknown expected download type: {expected_type}")
    if not artifact.content.startswith(magic):
        raise AssertionError(
            f"download case {evidence.case_id} magic bytes do not match "
            f"{expected_type!r}: {evidence.format_text()}"
        )
    if artifact.detected_type != expected_type:
        raise AssertionError(
            f"download case {evidence.case_id} expected detected type "
            f"{expected_type!r}, got {artifact.detected_type!r}: "
            f"{evidence.format_text()}"
        )


def check_pdf_download_case(evidence: Evidence) -> None:
    """Accept a PDF discovered from the documentation page and downloaded."""
    check_download_success_case(evidence, ".pdf", "pdf")
    discovered = evidence.discovered_url or ""
    target = urlsplit(discovered)
    if (
        not target.scheme
        or not target.netloc
        or not target.path.lower().endswith(".pdf")
    ):
        raise AssertionError(
            f"PDF case {evidence.case_id} has no absolute PDF URL: "
            f"{evidence.format_text()}"
        )


def check_ssl_interception_case(evidence: Evidence) -> None:
    """Verify the case-01 evidence against the settings for its node."""
    case = settings.CASES.get(evidence.case_id)
    if case is None:
        raise AssertionError(f"unknown case id in evidence: {evidence.case_id}")

    if case.auth_mode and not evidence.auth_mode:
        raise AssertionError(
            f"case {evidence.case_id} requires {case.auth_mode} proxy auth, "
            f"but evidence has no auth_mode: {evidence.format_text()}"
        )

    if evidence.status_code is None or not 200 <= evidence.status_code < 400:
        raise AssertionError(
            f"case {evidence.case_id} has no successful HTTP response: "
            f"{evidence.format_text()}"
        )
    if not evidence.final_url:
        raise AssertionError(
            f"case {evidence.case_id} has no final URL: {evidence.format_text()}"
        )

    assert_ssl_interception(
        evidence, settings.INSPECTION_CA_BY_NODE[case.node]
    )


def check_policyid_case(
    evidence: Evidence,
    *,
    adapter: QueryPolicyId | None = None,
    splunk: settings.SplunkSettings | None = None,
    time_window: TimeWindow | None = None,
) -> PolicyIdVerification:
    """Verify the case's expected Policy ID through the adapter contract."""
    splunk = splunk or settings.splunk_settings()
    expected = settings.EXPECTED_POLICYID_BY_CASE.get(evidence.case_id)
    if expected is None:
        raise AssertionError(
            f"no expected Policy ID configured for case {evidence.case_id}"
        )
    requested_at = evidence.requested_at or datetime.now(timezone.utc)
    window = time_window or settings.time_window_for(requested_at, splunk)
    if adapter is None:
        from .splunk_adapter import query_policyid

        adapter = query_policyid

    result = verify_policyid(
        target_url=evidence.target_url,
        expected_policyid=expected,
        time_window=window,
        marker=evidence.query_marker,
        enabled=splunk.enabled,
        adapter=adapter,
    )
    evidence.policyid_verification = result
    return result
