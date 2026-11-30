"""Ticket 09: download control across every documented proxy node and port."""

import pytest

from fortiproxy_regression import settings
from fortiproxy_regression.auth import ProxyResponse
from fortiproxy_regression.checks import (
    check_banned_file_case,
    check_download_success_case,
    check_pdf_download_case,
)
from fortiproxy_regression.executor import execute_case
from fortiproxy_regression.transport import collect_download_evidence

USER_NODES = settings.USER_PROXY_NODES
APP_NODES = settings.APP_PROXY_NODES
USER_ENDPOINTS = {
    (node, port) for node in USER_NODES for port in settings.USER_PROXY_PORTS
}
APP_ENDPOINTS = {(node, port) for node in APP_NODES for port in settings.APP_PROXY_PORTS}

BANNED_TARGETS = tuple(
    (case_id, target.node, target.port)
    for case_id in (
        settings.CASE_09_BANNED_FILE_BLOCK,
        settings.CASE_12_BANNED_FILE_BLOCK_APP,
    )
    for target in settings.CASE_TARGETS_BY_ID[case_id]
)
MSI_TARGETS = tuple(
    (settings.CASE_10_BANNED_FILE_EXCEPTION, target.node, target.port)
    for target in settings.CASE_TARGETS_BY_ID[
        settings.CASE_10_BANNED_FILE_EXCEPTION
    ]
)
PDF_TARGETS = tuple(
    (settings.CASE_11_NOT_BANNED_FILE, target.node, target.port)
    for target in settings.CASE_TARGETS_BY_ID[settings.CASE_11_NOT_BANNED_FILE]
)
MULTI_NODE_ENDPOINTS = (("shghuiyu02", 9090), ("bjvhuiyu01", 9999))
MSI_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
PDF_MAGIC = b"%PDF-1.7\nfortiproxy guide\n"
RESOLVED_PDF_URL = "https://doc.fortinet.com/downloads/fortiproxy-7.6.6.pdf"


class FakeDownloadResponse:
    """Minimal response shape used by the download collection seam."""

    def __init__(self, status_code, headers, content, url, error=None):
        self.status_code = status_code
        self.headers = headers
        self.content = content
        self.url = url
        self.text = content.decode("latin-1", errors="replace")
        self.error = error


def test_banned_exe_case_covers_every_user_and_app_proxy_port():
    user_case_id = settings.CASE_09_BANNED_FILE_BLOCK
    app_case_id = settings.CASE_12_BANNED_FILE_BLOCK_APP

    user_targets = settings.CASE_TARGETS_BY_ID[user_case_id]
    app_targets = settings.CASE_TARGETS_BY_ID[app_case_id]

    assert {(target.node, target.port) for target in user_targets} == USER_ENDPOINTS
    assert {(target.node, target.port) for target in app_targets} == APP_ENDPOINTS
    assert {target.target_url for target in user_targets} == {
        settings.BANNED_FILE_EXE_URL
    }
    # The source document's bare homepage target for case 12 is a typo: the
    # App Proxy case reuses the executable download URL from case 09.
    assert settings.APP_BANNED_FILE_SOURCE_HOMEPAGE_TYPO == "www.foxitsoftware.cn"
    assert {target.target_url for target in app_targets} == {
        settings.BANNED_FILE_EXE_URL
    }
    assert all(
        target.auth_mode == settings.AUTH_MODE_NEGOTIATE
        for target in user_targets
        if target.port == settings.USER_PROXY_AUTH_PORT
    )
    assert all(
        target.auth_mode is None
        for target in user_targets
        if target.port == settings.USER_PROXY_NON_AUTH_PORT
    )
    assert all(
        target.auth_mode == settings.AUTH_MODE_NEGOTIATE
        for target in app_targets
        if target.port == settings.APP_PROXY_AUTH_PORT
    )
    assert all(
        target.auth_mode is None
        for target in app_targets
        if target.port
        in (settings.APP_PROXY_NON_AUTH_PORT, settings.APP_PROXY_WINHTTP_PORT)
    )


def test_exception_and_pdf_cases_cover_both_user_proxy_ports():
    cases = (
        (settings.CASE_10_BANNED_FILE_EXCEPTION, settings.BANNED_FILE_EXCEPTION_MSI_URL),
        (settings.CASE_11_NOT_BANNED_FILE, settings.FORTIPROXY_DOCUMENTATION_URL),
    )

    for case_id, target_url in cases:
        targets = settings.CASE_TARGETS_BY_ID[case_id]

        assert {(target.node, target.port) for target in targets} == USER_ENDPOINTS
        assert {target.target_url for target in targets} == {target_url}
        assert all(
            target.auth_mode == settings.AUTH_MODE_NEGOTIATE
            for target in targets
            if target.port == settings.USER_PROXY_AUTH_PORT
        )
        assert all(
            target.auth_mode is None
            for target in targets
            if target.port == settings.USER_PROXY_NON_AUTH_PORT
        )


@pytest.mark.parametrize(("case_id", "node", "port"), BANNED_TARGETS)
def test_offline_banned_exe_matrix_records_block_and_no_artifact(
    record_evidence, case_id, node, port
):
    target = settings.case_target(case_id, node, port)
    keyword = settings.BLOCKED_RESPONSE_KEYWORDS[0]
    response = FakeDownloadResponse(
        status_code=200,
        headers={"content-type": "text/html"},
        content=f"<html>{keyword}: foxit installer</html>".encode("utf-8"),
        url=target.target_url,
    )

    evidence = collect_download_evidence(target, downloader=lambda url: response)
    record_evidence(evidence)

    assert (evidence.node, evidence.port) == (node, port)
    assert evidence.target_url == settings.BANNED_FILE_EXE_URL
    assert evidence.auth_mode == target.auth_mode
    check_banned_file_case(evidence)
    assert evidence.download is None
    assert "download_artifact=none" in evidence.format_text()


def test_authenticated_download_uses_injected_proxy_hooks(record_evidence):
    target = settings.case_target(
        settings.CASE_10_BANNED_FILE_EXCEPTION, "shghuiyu02", 9999
    )
    content = MSI_MAGIC + b"\x00" * 64
    seen = []

    class FakeAuthenticator:
        def initial_authorization(self, case):
            seen.append(("auth", case.node, case.port, case.auth_mode))
            return settings.AUTH_MODE_NEGOTIATE, "Negotiate token"

        def fallback_authorization(self, case, challenge):
            pytest.fail(f"unexpected Basic fallback: {challenge}")

    class FakeExchange:
        def request(self, case, authorization, url=None):
            request_url = url or case.target_url
            seen.append(("request", request_url, authorization))
            return ProxyResponse(
                status_code=200,
                headers={
                    "content-type": "application/octet-stream",
                    "content-disposition": (
                        'attachment; filename="PasswareKitAgent_64bit_Setup.msi"'
                    ),
                },
                body="",
                content=content,
                final_url=request_url,
            )

    evidence = collect_download_evidence(
        target, exchange=FakeExchange(), authenticator=FakeAuthenticator()
    )
    record_evidence(evidence)

    assert seen == [
        ("auth", "shghuiyu02", 9999, settings.AUTH_MODE_NEGOTIATE),
        ("request", target.target_url, "Negotiate token"),
    ]
    assert evidence.auth_mode == settings.AUTH_MODE_NEGOTIATE
    check_download_success_case(evidence, ".msi", "msi")
    assert evidence.download.content == content


@pytest.mark.parametrize(("node", "port"), [(t[1], t[2]) for t in MSI_TARGETS])
def test_offline_msi_exception_matrix_records_artifact_metadata(
    record_evidence, node, port
):
    target = settings.case_target(
        settings.CASE_10_BANNED_FILE_EXCEPTION, node, port
    )
    content = MSI_MAGIC + f" msi for {node}:{port}".encode("ascii")
    response = FakeDownloadResponse(
        status_code=200,
        headers={
            "content-type": "application/octet-stream",
            "content-disposition": (
                'attachment; filename="PasswareKitAgent_64bit_Setup.msi"'
            ),
        },
        content=content,
        url=target.target_url,
    )

    evidence = collect_download_evidence(target, downloader=lambda url: response)
    record_evidence(evidence)

    assert (evidence.node, evidence.port) == (node, port)
    assert evidence.auth_mode == target.auth_mode
    check_download_success_case(evidence, ".msi", "msi")
    assert evidence.download.content == content
    text = evidence.format_text()
    assert "download_artifact=present" in text
    assert "download_filename='PasswareKitAgent_64bit_Setup.msi'" in text
    assert f"download_size={len(content)}" in text
    assert "download_detected_type='msi'" in text


@pytest.mark.parametrize(("node", "port"), [(t[1], t[2]) for t in PDF_TARGETS])
def test_offline_pdf_matrix_discovers_link_and_records_artifact(
    record_evidence, node, port
):
    target = settings.case_target(settings.CASE_11_NOT_BANNED_FILE, node, port)
    page_html = (
        "<html><body>"
        '<a href="/document/fortiproxy/7.6.6/administration-guide">Guide</a>'
        '<a class="pdf-download" href="/downloads/fortiproxy-7.6.6.pdf">PDF</a>'
        "</body></html>"
    )
    page_response = FakeDownloadResponse(
        status_code=200,
        headers={"content-type": "text/html"},
        content=page_html.encode("utf-8"),
        url=target.target_url,
    )
    pdf_content = PDF_MAGIC + f" pdf for {node}:{port}".encode("ascii")
    pdf_response = FakeDownloadResponse(
        status_code=200,
        headers={
            "content-type": "application/pdf",
            "content-disposition": 'attachment; filename="fortiproxy-7.6.6.pdf"',
        },
        content=pdf_content,
        url=RESOLVED_PDF_URL,
    )

    def _fetch(url):
        assert url == target.target_url
        return page_response

    def _download(url):
        assert url == RESOLVED_PDF_URL
        return pdf_response

    evidence = collect_download_evidence(
        target, page_fetcher=_fetch, downloader=_download
    )
    record_evidence(evidence)

    assert (evidence.node, evidence.port) == (node, port)
    assert evidence.auth_mode == target.auth_mode
    check_pdf_download_case(evidence)
    assert evidence.discovered_url == RESOLVED_PDF_URL
    assert evidence.download.content == pdf_content
    text = evidence.format_text()
    assert "download_artifact=present" in text
    assert "download_filename='fortiproxy-7.6.6.pdf'" in text
    assert f"download_size={len(pdf_content)}" in text
    assert "download_detected_type='pdf'" in text


@pytest.mark.parametrize(("node", "port"), MULTI_NODE_ENDPOINTS)
def test_offline_magic_byte_mismatch_rejected_on_multiple_nodes(
    record_evidence, node, port
):
    target = settings.case_target(
        settings.CASE_10_BANNED_FILE_EXCEPTION, node, port
    )
    response = FakeDownloadResponse(
        status_code=200,
        headers={
            "content-type": "application/octet-stream",
            "content-disposition": (
                'attachment; filename="PasswareKitAgent_64bit_Setup.msi"'
            ),
        },
        content=b"PK\x03\x04not-an-msi",
        url=target.target_url,
    )

    evidence = collect_download_evidence(target, downloader=lambda url: response)
    record_evidence(evidence)

    assert evidence.download.detected_type == "unknown"
    with pytest.raises(AssertionError, match="magic bytes"):
        check_download_success_case(evidence, ".msi", "msi")
    assert "download_artifact=present" in evidence.format_text()


@pytest.mark.parametrize(("node", "port"), MULTI_NODE_ENDPOINTS)
def test_offline_missing_pdf_link_fails_on_multiple_nodes(
    record_evidence, node, port
):
    target = settings.case_target(settings.CASE_11_NOT_BANNED_FILE, node, port)
    page_marker = f"documentation page marker for {node}:{port}"
    page_response = FakeDownloadResponse(
        status_code=200,
        headers={"content-type": "text/html"},
        content=f"<html><h1>{page_marker}</h1></html>".encode("utf-8"),
        url=target.target_url,
    )

    def _download(url):
        pytest.fail(f"download must not be attempted after a missing link: {url}")

    evidence = collect_download_evidence(
        target, page_fetcher=lambda url: page_response, downloader=_download
    )
    record_evidence(evidence)

    with pytest.raises(AssertionError, match="no .pdf link"):
        check_pdf_download_case(evidence)
    assert page_marker in evidence.page_excerpt
    assert page_marker in evidence.format_text()
    assert "download_artifact=none" in evidence.format_text()


@pytest.mark.live
@pytest.mark.parametrize(("case_id", "node", "port"), BANNED_TARGETS)
def test_banned_exe_matrix_live(record_evidence, case_id, node, port):
    """Requires an internal Windows host with User/App Proxy access."""
    evidence = execute_case(case_id, node, port)
    record_evidence(evidence)

    assert evidence.auth_mode == settings.case_target(case_id, node, port).auth_mode
    check_banned_file_case(evidence)


@pytest.mark.live
@pytest.mark.parametrize(("case_id", "node", "port"), MSI_TARGETS)
def test_msi_exception_matrix_live(record_evidence, case_id, node, port):
    """Requires an internal Windows host with User Proxy access."""
    evidence = execute_case(case_id, node, port)
    record_evidence(evidence)
    check_download_success_case(evidence, ".msi", "msi")


@pytest.mark.live
@pytest.mark.parametrize(("case_id", "node", "port"), PDF_TARGETS)
def test_pdf_matrix_live(record_evidence, case_id, node, port):
    """Requires an internal Windows host with User Proxy access."""
    evidence = execute_case(case_id, node, port)
    record_evidence(evidence)
    check_pdf_download_case(evidence)
