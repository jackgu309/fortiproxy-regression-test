"""Canonical scenario list and full-suite execution helpers."""

from collections.abc import Iterator
from urllib.parse import urljoin

from . import checks, settings
from .evidence import MAGIC_PREFIX_BY_TYPE, DownloadArtifact, Evidence, FileType
from .policyid import PolicyIdVerification

SCENARIO_SSL_INTERCEPTION_USER = "scenario-01-ssl-interception-user"
SCENARIO_SSL_INTERCEPTION_APP = "scenario-02-ssl-interception-app"
SCENARIO_SSL_INTERCEPTION_BYPASS = "scenario-03-ssl-interception-bypass"
SCENARIO_CATEGORY_GOOD = "scenario-04-category-good"
SCENARIO_CATEGORY_BAD = "scenario-05-category-bad"
SCENARIO_ALLOWLIST_USER = "scenario-06-customized-allowlist-user"
SCENARIO_ALLOWLIST_APP = "scenario-07-customized-allowlist-app"
SCENARIO_BLOCKLIST_USER = "scenario-08-customized-blocklist-user"
SCENARIO_BLOCKLIST_APP = "scenario-09-customized-blocklist-app"
SCENARIO_BANNED_FILE_USER = "scenario-10-banned-file-user"
SCENARIO_BANNED_FILE_EXCEPTION = "scenario-11-banned-file-exception"
SCENARIO_NOT_BANNED_FILE = "scenario-12-not-banned-file"
SCENARIO_BANNED_FILE_APP = "scenario-13-banned-file-app"

SCENARIO_CASE_IDS = {
    SCENARIO_SSL_INTERCEPTION_USER: (
        settings.CASE_01_SSL_INTERCEPTION_NON_AUTH,
        settings.CASE_02_SSL_INTERCEPTION_AUTH,
    ),
    SCENARIO_SSL_INTERCEPTION_APP: (settings.CASE_SSL_INTERCEPTION_APP,),
    SCENARIO_SSL_INTERCEPTION_BYPASS: (settings.CASE_04_SSL_INTERCEPTION_BYPASS,),
    SCENARIO_CATEGORY_GOOD: (settings.CASE_04_CATEGORY_FILTERING_GOOD,),
    SCENARIO_CATEGORY_BAD: (settings.CASE_05_CATEGORY_FILTERING_BAD,),
    SCENARIO_ALLOWLIST_USER: (settings.CASE_06_CUSTOMIZED_ALLOWLIST_USER,),
    SCENARIO_ALLOWLIST_APP: (settings.CASE_06_CUSTOMIZED_ALLOWLIST_APP,),
    SCENARIO_BLOCKLIST_USER: (settings.CASE_07_CUSTOMIZED_BLOCKLIST_USER,),
    SCENARIO_BLOCKLIST_APP: (settings.CASE_08_CUSTOMIZED_BLOCKLIST_APP,),
    SCENARIO_BANNED_FILE_USER: (settings.CASE_09_BANNED_FILE_BLOCK,),
    SCENARIO_BANNED_FILE_EXCEPTION: (settings.CASE_10_BANNED_FILE_EXCEPTION,),
    SCENARIO_NOT_BANNED_FILE: (settings.CASE_11_NOT_BANNED_FILE,),
    SCENARIO_BANNED_FILE_APP: (settings.CASE_12_BANNED_FILE_BLOCK_APP,),
}

# Report-only view of the original requirement as supplied by the user.
# This keeps the 12-row table verbatim rather than collapsing it into the
# 13 canonical scenarios used by the executor.
REQUIREMENT_COVERAGE_ROWS = (
    (
        "User Proxy SSL interception（9999/9090）",
        "case-01-ssl-interception-non-auth (9090) + case-02-ssl-interception-auth (9999)",
        "4 nodes × 2 ports",
    ),
    (
        "App Proxy SSL interception（8888/8080/7777）",
        "case-ssl-interception-app",
        "4 nodes × 3 ports",
    ),
    (
        "User Proxy bypass",
        "case-04-ssl-interception-bypass",
        "4 nodes × 2 ports",
    ),
    (
        "Good category",
        "case-04-category-filtering-good",
        "8 endpoints",
    ),
    (
        "Bad category",
        "case-05-category-filtering-bad",
        "8 endpoints",
    ),
    (
        "Allowlist user / app",
        "case-06-customized-allowlist-user / case-06-customized-allowlist-app",
        "8 + 12 endpoints",
    ),
    (
        "Blocklist user",
        "case-07-customized-blocklist-user",
        "8 endpoints",
    ),
    (
        "Blocklist app",
        "case-08-customized-blocklist-app",
        "12 endpoints",
    ),
    (
        "Banned exe block user",
        "case-09-banned-file-block",
        "8 endpoints",
    ),
    (
        "MSI exception",
        "case-10-banned-file-exception",
        "8 endpoints",
    ),
    (
        "PDF download",
        "case-11-not-banned-file",
        "8 endpoints",
    ),
    (
        "Banned file block app",
        "case-12-banned-file-block-app",
        "12 endpoints",
    ),
)

# Report-only legend that teaches a reader how to interpret the evidence
# block attached to each test result.
EVIDENCE_FIELD_GUIDE_ROWS = (
    ("case_id", "identifies the scenario"),
    ("node / port", "identifies the proxy endpoint"),
    (
        "target_url",
        "the ?frt= marker uniquely identifies this request in Splunk",
    ),
    ("status", "HTTP status; None means no HTTP response was received"),
    (
        "headers / body_excerpt / final_url",
        "empty when the request never reached the proxy",
    ),
    (
        "issuer / chain_issuers",
        "TLS certificate issuers; empty means no TLS handshake happened",
    ),
    ("expected_issuer", "the Inspection CA required for this node"),
    (
        "error",
        "the real failure cause, for example DNS resolution of the proxy host",
    ),
    ("marker", "the Splunk correlation marker"),
    (
        "requested_at",
        "request time used to bound the Splunk lookup window",
    ),
    (
        "download_artifact",
        "download metadata; none means this is not a download case",
    ),
    (
        "Observed certificate issuer",
        "the issuer actually seen; None means no certificate was observed",
    ),
    (
        "Blocked Response evidence",
        "block-page detection result and the response signals behind it",
    ),
    (
        "Skipped Policy ID reason",
        "none does not mean the Policy ID passed; the later assertion may not have run",
    ),
)

OFFLINE_BYPASS_ISSUER = "DigiCert Basic OV G2 TLS CN RSA4096 SHA256 2022 CA1"
OFFLINE_PDF_PATH = "/downloads/fortiproxy-7.6.6.pdf"
OFFLINE_MSI_FILENAME = "PasswareKitAgent_64bit_Setup.msi"
OFFLINE_PDF_FILENAME = "fortiproxy-7.6.6.pdf"

def scenario_ids() -> tuple[str, ...]:
    """Return canonical scenarios derived from the scenario/case mapping."""
    ids = tuple(SCENARIO_CASE_IDS)
    if len(ids) != len(set(ids)):
        raise ValueError("scenario ids must be unique")
    return ids


def scenario_for_case(case_id: str) -> str:
    """Return the one canonical scenario that owns ``case_id``."""
    owners = [
        scenario_id
        for scenario_id, case_ids in SCENARIO_CASE_IDS.items()
        if case_id in case_ids
    ]
    if len(owners) != 1:
        raise KeyError(f"case {case_id!r} belongs to {len(owners)} scenarios")
    return owners[0]


def iter_case_targets() -> Iterator[settings.CaseTarget]:
    """Yield every case endpoint in canonical scenario order."""
    for scenario_id in scenario_ids():
        for case_id in SCENARIO_CASE_IDS[scenario_id]:
            yield from settings.CASE_TARGETS_BY_ID[case_id]


def _plain_offline_evidence(case: settings.CaseTarget) -> Evidence:
    return Evidence(
        case_id=case.case_id,
        node=case.node,
        port=case.port,
        target_url=case.target_url,
        status_code=200,
        headers={"content-type": "text/html"},
        body_excerpt="<html>fake evidence</html>",
        final_url=case.target_url,
        auth_mode=case.auth_mode,
        expected_auth_mode=case.auth_mode,
    )


def _interception_offline_evidence(case: settings.CaseTarget) -> Evidence:
    evidence = _plain_offline_evidence(case)
    issuer = settings.INSPECTION_CA_BY_NODE[case.node]
    evidence.certificate_issuer = issuer
    evidence.certificate_chain_issuers = (issuer,)
    return evidence


def _bypass_offline_evidence(case: settings.CaseTarget) -> Evidence:
    evidence = _plain_offline_evidence(case)
    evidence.certificate_issuer = OFFLINE_BYPASS_ISSUER
    evidence.certificate_chain_issuers = (OFFLINE_BYPASS_ISSUER,)
    return evidence


def _blocked_offline_evidence(case: settings.CaseTarget) -> Evidence:
    evidence = _plain_offline_evidence(case)
    evidence.body_excerpt = (
        f"<html>{settings.BLOCKED_RESPONSE_KEYWORDS[0]}: fake block</html>"
    )
    return evidence


def _msi_offline_evidence(case: settings.CaseTarget) -> Evidence:
    evidence = _plain_offline_evidence(case)
    content = MAGIC_PREFIX_BY_TYPE["msi"] + b" fake msi evidence"
    evidence.headers = {
        "content-type": "application/octet-stream",
        "content-disposition": f'attachment; filename="{OFFLINE_MSI_FILENAME}"',
    }
    evidence.download = DownloadArtifact(
        filename=OFFLINE_MSI_FILENAME,
        extension=".msi",
        size=len(content),
        detected_type=FileType.MSI,
        content=content,
        url=case.target_url,
    )
    return evidence


def _pdf_offline_evidence(case: settings.CaseTarget) -> Evidence:
    evidence = _plain_offline_evidence(case)
    content = MAGIC_PREFIX_BY_TYPE["pdf"] + b" fake pdf evidence"
    discovered_url = urljoin(case.target_url, OFFLINE_PDF_PATH)
    evidence.headers = {
        "content-type": "application/pdf",
        "content-disposition": f'attachment; filename="{OFFLINE_PDF_FILENAME}"',
    }
    evidence.discovered_url = discovered_url
    evidence.download = DownloadArtifact(
        filename=OFFLINE_PDF_FILENAME,
        extension=".pdf",
        size=len(content),
        detected_type=FileType.PDF,
        content=content,
        url=discovered_url,
    )
    return evidence


OFFLINE_BUILDERS_BY_KIND = {
    settings.OfflineKind.PLAIN: _plain_offline_evidence,
    settings.OfflineKind.SSL_INTERCEPTION: _interception_offline_evidence,
    settings.OfflineKind.BYPASS: _bypass_offline_evidence,
    settings.OfflineKind.BLOCKED: _blocked_offline_evidence,
    settings.OfflineKind.MSI: _msi_offline_evidence,
    settings.OfflineKind.PDF: _pdf_offline_evidence,
}


def offline_collector(case: settings.CaseTarget) -> Evidence:
    """Fabricate valid evidence for any case without network access."""
    rule = settings.CASE_RULES_BY_ID[case.case_id]
    return OFFLINE_BUILDERS_BY_KIND[rule.offline](case)


def check_evidence(
    evidence: Evidence,
    *,
    adapter=None,
    splunk: settings.SplunkSettings | None = None,
) -> PolicyIdVerification | None:
    """Assert a case's observable rule, then verify its Policy ID if configured."""
    case_id = evidence.case_id
    rule = settings.CASE_RULES_BY_ID.get(case_id)
    if rule is None:
        raise AssertionError(f"no assertion rule for case {case_id!r}")
    checks.ASSERTIONS_BY_KIND[rule.assertion](evidence)

    if case_id not in settings.EXPECTED_POLICYID_BY_CASE:
        return None
    return checks.check_policyid_case(evidence, adapter=adapter, splunk=splunk)
