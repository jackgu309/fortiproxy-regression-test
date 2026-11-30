"""Canonical scenario list and full-suite execution helpers."""

from collections.abc import Iterator
from urllib.parse import urljoin

from . import checks, settings
from .evidence import MAGIC_PREFIX_BY_TYPE, DownloadArtifact, Evidence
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

SCENARIO_IDS = (
    SCENARIO_SSL_INTERCEPTION_USER,
    SCENARIO_SSL_INTERCEPTION_APP,
    SCENARIO_SSL_INTERCEPTION_BYPASS,
    SCENARIO_CATEGORY_GOOD,
    SCENARIO_CATEGORY_BAD,
    SCENARIO_ALLOWLIST_USER,
    SCENARIO_ALLOWLIST_APP,
    SCENARIO_BLOCKLIST_USER,
    SCENARIO_BLOCKLIST_APP,
    SCENARIO_BANNED_FILE_USER,
    SCENARIO_BANNED_FILE_EXCEPTION,
    SCENARIO_NOT_BANNED_FILE,
    SCENARIO_BANNED_FILE_APP,
)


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

SCENARIO_ID_BY_CASE_ID = {
    case_id: scenario_id
    for scenario_id, case_ids in SCENARIO_CASE_IDS.items()
    for case_id in case_ids
}

OFFLINE_BYPASS_ISSUER = "DigiCert Basic OV G2 TLS CN RSA4096 SHA256 2022 CA1"
OFFLINE_PDF_PATH = "/downloads/fortiproxy-7.6.6.pdf"
OFFLINE_MSI_FILENAME = "PasswareKitAgent_64bit_Setup.msi"
OFFLINE_PDF_FILENAME = "fortiproxy-7.6.6.pdf"

SSL_INTERCEPTION_CASE_IDS = frozenset(
    {
        settings.CASE_01_SSL_INTERCEPTION_NON_AUTH,
        settings.CASE_02_SSL_INTERCEPTION_AUTH,
        settings.CASE_SSL_INTERCEPTION_APP,
    }
)
ALLOWED_FILTERING_CASE_IDS = frozenset(
    {
        settings.CASE_04_CATEGORY_FILTERING_GOOD,
        settings.CASE_06_CUSTOMIZED_ALLOWLIST_USER,
        settings.CASE_06_CUSTOMIZED_ALLOWLIST_APP,
    }
)
BLOCKED_FILTERING_CASE_IDS = frozenset(
    {
        settings.CASE_05_CATEGORY_FILTERING_BAD,
        settings.CASE_07_CUSTOMIZED_BLOCKLIST_USER,
        settings.CASE_08_CUSTOMIZED_BLOCKLIST_APP,
    }
)
BANNED_FILE_CASE_IDS = frozenset(
    {
        settings.CASE_09_BANNED_FILE_BLOCK,
        settings.CASE_12_BANNED_FILE_BLOCK_APP,
    }
)


def scenario_ids() -> tuple[str, ...]:
    """Return the 13 canonical scenarios in source-document order."""
    return SCENARIO_IDS


def scenario_for_case(case_id: str) -> str:
    """Return the canonical scenario that owns an internal case identifier."""
    return SCENARIO_ID_BY_CASE_ID[case_id]


def iter_case_targets() -> Iterator[settings.CaseTarget]:
    """Yield every case endpoint in canonical scenario order."""
    for scenario_id in SCENARIO_IDS:
        for case_id in SCENARIO_CASE_IDS[scenario_id]:
            yield from settings.CASE_TARGETS_BY_ID[case_id]


def offline_collector(case: settings.CaseTarget) -> Evidence:
    """Fabricate valid evidence for any case without network access."""
    evidence = Evidence(
        case_id=case.case_id,
        node=case.node,
        port=case.port,
        target_url=case.target_url,
        status_code=200,
        headers={"content-type": "text/html"},
        body_excerpt="<html>fake evidence</html>",
        final_url=case.target_url,
        auth_mode=case.auth_mode,
    )

    if case.case_id in SSL_INTERCEPTION_CASE_IDS:
        issuer = settings.INSPECTION_CA_BY_NODE[case.node]
        evidence.certificate_issuer = issuer
        evidence.certificate_chain_issuers = (issuer,)
    elif case.case_id == settings.CASE_04_SSL_INTERCEPTION_BYPASS:
        evidence.certificate_issuer = OFFLINE_BYPASS_ISSUER
        evidence.certificate_chain_issuers = (OFFLINE_BYPASS_ISSUER,)
    elif (
        case.case_id in BLOCKED_FILTERING_CASE_IDS
        or case.case_id in BANNED_FILE_CASE_IDS
    ):
        evidence.body_excerpt = (
            f"<html>{settings.BLOCKED_RESPONSE_KEYWORDS[0]}: fake block</html>"
        )
    elif case.case_id == settings.CASE_10_BANNED_FILE_EXCEPTION:
        content = MAGIC_PREFIX_BY_TYPE["msi"] + b" fake msi evidence"
        evidence.headers = {
            "content-type": "application/octet-stream",
            "content-disposition": f'attachment; filename="{OFFLINE_MSI_FILENAME}"',
        }
        evidence.download = DownloadArtifact(
            filename=OFFLINE_MSI_FILENAME,
            extension=".msi",
            size=len(content),
            detected_type="msi",
            content=content,
            url=case.target_url,
        )
    elif case.case_id == settings.CASE_11_NOT_BANNED_FILE:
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
            detected_type="pdf",
            content=content,
            url=discovered_url,
        )
    return evidence


def check_evidence(
    evidence: Evidence,
    *,
    adapter=None,
    splunk: settings.SplunkSettings | None = None,
) -> PolicyIdVerification | None:
    """Assert a case's observable rule, then verify its Policy ID if configured."""
    case_id = evidence.case_id
    if case_id in SSL_INTERCEPTION_CASE_IDS:
        checks.check_ssl_interception_case(evidence)
    elif case_id == settings.CASE_04_SSL_INTERCEPTION_BYPASS:
        checks.check_ssl_interception_bypass_case(evidence)
    elif case_id in ALLOWED_FILTERING_CASE_IDS:
        checks.check_allowed_filtering_case(evidence)
    elif case_id in BLOCKED_FILTERING_CASE_IDS:
        checks.check_blocked_filtering_case(evidence)
    elif case_id in BANNED_FILE_CASE_IDS:
        checks.check_banned_file_case(evidence)
    elif case_id == settings.CASE_10_BANNED_FILE_EXCEPTION:
        checks.check_download_success_case(evidence, ".msi", "msi")
    elif case_id == settings.CASE_11_NOT_BANNED_FILE:
        checks.check_pdf_download_case(evidence)
    else:
        raise AssertionError(f"no assertion rule for case {case_id!r}")

    if case_id not in settings.EXPECTED_POLICYID_BY_CASE:
        return None
    return checks.check_policyid_case(evidence, adapter=adapter, splunk=splunk)
