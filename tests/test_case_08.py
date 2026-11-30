"""Ticket 08: download-control tracer bullet on one User Proxy port."""

import pytest

from fortiproxy_regression import settings
from fortiproxy_regression.checks import (
    check_banned_file_case,
    check_download_success_case,
    check_pdf_download_case,
)
from fortiproxy_regression.evidence import Evidence
from fortiproxy_regression.executor import execute_case
from fortiproxy_regression.transport import collect_download_evidence

BANNED_EXE_CASE = settings.CASES[settings.CASE_09_BANNED_FILE_BLOCK]
MSI_EXCEPTION_CASE = settings.CASES[settings.CASE_10_BANNED_FILE_EXCEPTION]
PDF_CASE = settings.CASES[settings.CASE_11_NOT_BANNED_FILE]
MSI_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
PDF_MAGIC = b"%PDF-1.7\nfortiproxy guide\n"
RESOLVED_PDF_URL = "https://doc.fortinet.com/downloads/fortiproxy-7.6.6.pdf"


class FakeResponse:
    """Minimal response shape used by the transport download seam."""

    def __init__(self, status_code, headers, content, url):
        self.status_code = status_code
        self.headers = headers
        self.content = content
        self.url = url
        self.text = content.decode("latin-1", errors="replace")


def test_offline_foxit_exe_url_produces_blocked_response(record_evidence):
    keyword = settings.BLOCKED_RESPONSE_KEYWORDS[0]

    def _collect(case):
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
            status_code=200,
            headers={"content-type": "text/html"},
            body_excerpt=f"<html>{keyword}: foxitxz_GA_NoFinishPage_FoxitInst.exe</html>",
            final_url=case.target_url,
        )

    evidence = execute_case(
        BANNED_EXE_CASE.case_id,
        BANNED_EXE_CASE.node,
        BANNED_EXE_CASE.port,
        collector=_collect,
    )
    record_evidence(evidence)

    check_banned_file_case(evidence)


def test_offline_msi_exception_download_records_metadata_and_magic(record_evidence):
    content = MSI_MAGIC + b"\x00" * 128
    response = FakeResponse(
        status_code=200,
        headers={
            "content-type": "application/octet-stream",
            "content-disposition": (
                'attachment; filename="PasswareKitAgent_64bit_Setup.msi"'
            ),
        },
        content=content,
        url=MSI_EXCEPTION_CASE.target_url,
    )

    def _download(url):
        assert url == MSI_EXCEPTION_CASE.target_url
        return response

    evidence = collect_download_evidence(MSI_EXCEPTION_CASE, downloader=_download)
    record_evidence(evidence)

    check_download_success_case(evidence, ".msi", "msi")
    assert evidence.format_text().count("download_filename=") == 1
    assert "PasswareKitAgent_64bit_Setup.msi" in evidence.format_text()
    assert f"size={len(content)}" in evidence.format_text()


def test_offline_pdf_link_is_resolved_and_downloaded(record_evidence):
    page_html = (
        "<html><body>"
        '<a href="/document/fortiproxy/7.6.6/administration-guide">Guide</a>'
        '<a class="pdf-download" href="/downloads/fortiproxy-7.6.6.pdf">PDF</a>'
        "</body></html>"
    )
    page_response = FakeResponse(
        status_code=200,
        headers={"content-type": "text/html"},
        content=page_html.encode("utf-8"),
        url=PDF_CASE.target_url,
    )
    pdf_content = PDF_MAGIC + b"%%EOF\n"
    pdf_response = FakeResponse(
        status_code=200,
        headers={
            "content-type": "application/pdf",
            "content-disposition": 'attachment; filename="fortiproxy-7.6.6.pdf"',
        },
        content=pdf_content,
        url=RESOLVED_PDF_URL,
    )

    def _fetch(url):
        assert url == PDF_CASE.target_url
        return page_response

    def _download(url):
        assert url == RESOLVED_PDF_URL
        return pdf_response

    evidence = collect_download_evidence(
        PDF_CASE, page_fetcher=_fetch, downloader=_download
    )
    record_evidence(evidence)

    check_pdf_download_case(evidence)
    assert evidence.discovered_url == RESOLVED_PDF_URL
    assert evidence.download.url == RESOLVED_PDF_URL


def test_offline_missing_pdf_link_fails_with_page_excerpt(record_evidence):
    page_html = (
        "<html><body><h1>Documentation page marker</h1>"
        '<a href="/getting-started">Guide</a></body></html>'
    )
    page_response = FakeResponse(
        status_code=200,
        headers={"content-type": "text/html"},
        content=page_html.encode("utf-8"),
        url=PDF_CASE.target_url,
    )

    def _fetch(url):
        assert url == PDF_CASE.target_url
        return page_response

    def _download(url):
        pytest.fail(f"download must not be attempted after a missing link: {url}")

    evidence = collect_download_evidence(
        PDF_CASE, page_fetcher=_fetch, downloader=_download
    )
    record_evidence(evidence)

    with pytest.raises(AssertionError, match="no .pdf link"):
        check_pdf_download_case(evidence)
    assert "Documentation page marker" in evidence.page_excerpt
    assert "Documentation page marker" in evidence.format_text()


def test_offline_download_magic_mismatch_is_rejected(record_evidence):
    content = b"PK\x03\x04not-an-msi"
    response = FakeResponse(
        status_code=200,
        headers={
            "content-type": "application/octet-stream",
            "content-disposition": (
                'attachment; filename="PasswareKitAgent_64bit_Setup.msi"'
            ),
        },
        content=content,
        url=MSI_EXCEPTION_CASE.target_url,
    )

    evidence = collect_download_evidence(
        MSI_EXCEPTION_CASE, downloader=lambda url: response
    )
    record_evidence(evidence)

    assert evidence.download.detected_type == "unknown"
    with pytest.raises(AssertionError, match="magic bytes"):
        check_download_success_case(evidence, ".msi", "msi")


def test_offline_blocked_executable_is_not_saved_as_download(record_evidence):
    response = FakeResponse(
        status_code=200,
        headers={"content-type": "text/html"},
        content=b"<html>Fortinet Blocked by download control</html>",
        url=BANNED_EXE_CASE.target_url,
    )

    evidence = collect_download_evidence(
        BANNED_EXE_CASE, downloader=lambda url: response
    )
    record_evidence(evidence)

    check_banned_file_case(evidence)
    assert evidence.download is None


@pytest.mark.live
def test_banned_exe_block_live(record_evidence):
    """Requires an internal Windows host with User Proxy access."""
    evidence = execute_case(
        BANNED_EXE_CASE.case_id, BANNED_EXE_CASE.node, BANNED_EXE_CASE.port
    )
    record_evidence(evidence)
    check_banned_file_case(evidence)


@pytest.mark.live
def test_msi_exception_download_live(record_evidence):
    """Requires an internal Windows host with User Proxy access."""
    evidence = execute_case(
        MSI_EXCEPTION_CASE.case_id, MSI_EXCEPTION_CASE.node, MSI_EXCEPTION_CASE.port
    )
    record_evidence(evidence)
    check_download_success_case(evidence, ".msi", "msi")


@pytest.mark.live
def test_pdf_download_live(record_evidence):
    """Requires an internal Windows host with User Proxy access."""
    evidence = execute_case(PDF_CASE.case_id, PDF_CASE.node, PDF_CASE.port)
    record_evidence(evidence)
    check_pdf_download_case(evidence)
