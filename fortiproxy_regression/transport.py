"""Live evidence collection through an explicitly configured proxy."""

import os
import re
import socket
import ssl
from email.message import Message
from urllib.parse import unquote, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup
import requests_negotiate_sspi  # noqa: F401 - exposes served peercert on responses
import urllib3
from requests.adapters import HTTPAdapter
from cryptography import x509
from cryptography.x509.oid import NameOID

from . import settings
from .auth import (
    ProxyAuthenticationError,
    ProxyAuthenticator,
    ProxyResponse,
)
from .checks import is_blocked_response
from .evidence import DownloadArtifact, Evidence, detect_file_type

_CONNECT_OK = re.compile(rb"^HTTP/\d\.\d 2\d\d")
_MAX_CONNECT_RESPONSE = 64 * 1024


def probe_proxy_challenge(case, authorization):
    """Return ``(status, headers)`` of a raw CONNECT, or ``None`` if unreachable.

    requests turns a rejected CONNECT into an exception without the
    ``Proxy-Authenticate`` header, so the challenge must be read directly.
    """
    target = urlsplit(case.target_url)
    host = target.hostname
    if not host:
        return None
    port = target.port or 443
    authorization_line = (
        f"Proxy-Authorization: {authorization}\r\n" if authorization else ""
    )
    try:
        with socket.create_connection(
            (case.proxy_host, case.port), timeout=settings.REQUEST_TIMEOUT_SECONDS
        ) as raw_socket:
            raw_socket.sendall(
                f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                f"{authorization_line}\r\n".encode("ascii")
            )
            response = bytearray()
            while b"\r\n\r\n" not in response and len(response) <= _MAX_CONNECT_RESPONSE:
                chunk = raw_socket.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
    except OSError:
        return None

    lines = bytes(response).split(b"\r\n\r\n", 1)[0].split(b"\r\n")
    parts = lines[0].decode("latin-1").split()
    if len(parts) < 2 or not parts[1].isdigit():
        return None
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            name, value = line.split(b":", 1)
            headers[name.decode("latin-1").strip()] = value.decode("latin-1").strip()
    return int(parts[1]), headers


def collect_evidence(
    case: settings.CaseTarget,
    *,
    exchange=None,
    authenticator: ProxyAuthenticator | None = None,
) -> Evidence:
    """Collect HTTP response and served leaf issuer for one case target."""
    evidence = Evidence(
        case_id=case.case_id,
        node=case.node,
        port=case.port,
        target_url=case.target_url,
    )
    if case.auth_mode is None:
        return _collect_non_auth(case, evidence)

    if authenticator is None:
        authenticator = ProxyAuthenticator()
    if exchange is None:
        exchange = RequestsProxyExchange()
    try:
        mode, authorization = authenticator.initial_authorization(case)
    except ProxyAuthenticationError as error:
        evidence.error = str(error)
        return evidence

    for attempt in range(2):
        response = exchange.request(case, authorization)
        if response.status_code != 407:
            evidence.auth_mode = mode
            _apply_response(evidence, response)
            if response.error:
                evidence.error = response.error
            return evidence
        if attempt == 1:
            evidence.error = f"proxy rejected {mode} authentication with HTTP 407"
            return evidence
        try:
            fallback = authenticator.fallback_authorization(
                case, response.headers.get("Proxy-Authenticate", "")
            )
        except ProxyAuthenticationError as error:
            evidence.error = str(error)
            return evidence
        if fallback is None:
            evidence.error = f"proxy rejected {mode} authentication with HTTP 407"
            return evidence
        mode, authorization = fallback

    return evidence


def collect_download_evidence(
    case: settings.CaseTarget,
    *,
    page_fetcher=None,
    downloader=None,
    exchange=None,
    authenticator=None,
) -> Evidence:
    """Collect a download through the case's explicitly configured proxy port.

    The response body is inspected in memory only. Downloaded files are never
    executed or handed to another process.
    """
    evidence = Evidence(
        case_id=case.case_id,
        node=case.node,
        port=case.port,
        target_url=case.target_url,
        auth_mode=case.auth_mode,
    )
    if downloader is None:
        if case.auth_mode is None:
            downloader = _proxy_downloader(case)
        else:
            downloader = _authenticated_downloader(
                case,
                exchange,
                authenticator,
                on_mode=lambda mode: setattr(evidence, "auth_mode", mode),
            )

    target_url = case.target_url
    if case.case_id == settings.CASE_11_NOT_BANNED_FILE:
        if page_fetcher is None:
            page_fetcher = downloader
        try:
            page_response = page_fetcher(case.target_url)
        except requests.RequestException as error:
            evidence.error = f"documentation page request failed: {error}"
            return evidence
        _apply_download_response(evidence, page_response, case.target_url)
        evidence.page_excerpt = evidence.body_excerpt
        pdf_url = _find_pdf_url(
            page_response.text or "", evidence.final_url or case.target_url
        )
        if pdf_url is None:
            evidence.error = "no .pdf link found on documentation page"
            return evidence
        evidence.discovered_url = pdf_url
        target_url = pdf_url

    try:
        response = downloader(target_url)
    except requests.RequestException as error:
        evidence.error = f"download request failed: {error}"
        return evidence

    _apply_download_response(evidence, response, target_url)
    response_error = getattr(response, "error", None)
    if response_error:
        evidence.error = response_error
        return evidence
    if is_blocked_response(evidence):
        return evidence

    content = response.content or b""
    filename = _download_filename(target_url, evidence.headers)
    evidence.download = DownloadArtifact(
        filename=filename,
        extension=os.path.splitext(filename)[1].lower(),
        size=len(content),
        detected_type=detect_file_type(content),
        content=content,
        url=evidence.final_url,
    )
    return evidence


def _apply_download_response(evidence: Evidence, response, fallback_url: str) -> None:
    """Copy response data into evidence for both page and file fetches.

    Binary downloads are inspected from their magic bytes; their decoded text
    is not copied into the report.
    """
    evidence.status_code = response.status_code
    evidence.headers = dict(response.headers)
    content_type = next(
        (
            value.casefold()
            for name, value in evidence.headers.items()
            if name.lower() == "content-type"
        ),
        "",
    )
    text_like = not content_type or any(
        marker in content_type for marker in ("text/", "html", "json", "xml")
    )
    body = getattr(response, "text", None)
    if body is None:
        body = getattr(response, "body", "") or ""
    if text_like:
        evidence.body_excerpt = (body or "")[: settings.BODY_EXCERPT_CHARS]
    else:
        evidence.body_excerpt = ""
    evidence.final_url = (
        getattr(response, "url", None)
        or getattr(response, "final_url", None)
        or fallback_url
    )


def _find_pdf_url(page_html: str, page_url: str) -> str | None:
    """Return the first absolute PDF link found in a documentation page."""
    soup = BeautifulSoup(page_html, "html.parser")
    for link in soup.find_all("a", href=True):
        href = str(link["href"]).strip()
        if not href or not urlsplit(href).path.lower().endswith(".pdf"):
            continue
        absolute = urljoin(page_url, href)
        target = urlsplit(absolute)
        if target.scheme and target.netloc and target.path.lower().endswith(".pdf"):
            return absolute
    return None


def _proxy_downloader(case: settings.CaseTarget):
    """Return a GET callable bound to the case's explicit proxy."""
    proxy_url = f"http://{case.proxy_host}:{case.port}"
    proxies = {"http": proxy_url, "https": proxy_url}

    def _get(url):
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        return requests.get(
            url,
            proxies=proxies,
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
            verify=False,
        )

    return _get


def _authenticated_downloader(case, exchange, authenticator, on_mode=None):
    """Return a GET callable that authenticates to the case's proxy port."""
    if exchange is None:
        exchange = RequestsProxyExchange()
    if authenticator is None:
        authenticator = ProxyAuthenticator()
    try:
        mode, authorization = authenticator.initial_authorization(case)
    except ProxyAuthenticationError as error:

        def _failed(url):
            return ProxyResponse(
                status_code=None,
                headers={},
                body="",
                final_url=url,
                error=str(error),
            )

        return _failed

    if on_mode is not None:
        on_mode(mode)

    def _get(url):
        nonlocal mode, authorization
        response = exchange.request(case, authorization, url=url)
        if response.status_code == 407:
            try:
                fallback = authenticator.fallback_authorization(
                    case, response.headers.get("Proxy-Authenticate", "")
                )
            except ProxyAuthenticationError as error:
                response.error = str(error)
                return response
            if fallback is None:
                response.error = (
                    f"proxy rejected {mode} authentication with HTTP 407"
                )
                return response
            mode, authorization = fallback
            if on_mode is not None:
                on_mode(mode)
            response = exchange.request(case, authorization, url=url)
            if response.status_code == 407:
                response.error = (
                    f"proxy rejected {mode} authentication with HTTP 407"
                )
        return response

    return _get


def _download_filename(url: str, headers: dict[str, str]) -> str:
    """Return a safe basename from Content-Disposition or the request URL."""
    disposition = next(
        (
            value
            for name, value in headers.items()
            if name.lower() == "content-disposition"
        ),
        "",
    )
    if disposition:
        message = Message()
        message["Content-Disposition"] = disposition
        name = message.get_filename() or message.get_param("filename")
        if name:
            return re.split(r"[\\/]", unquote(name))[-1] or "download"
    return re.split(r"[\\/]", unquote(urlsplit(url).path))[-1] or "download"


def _collect_non_auth(case: settings.CaseTarget, evidence: Evidence) -> Evidence:
    """Existing Non-authenticated Proxy Port path (ticket 01)."""
    proxy_url = f"http://{case.proxy_host}:{case.port}"
    proxies = {"http": proxy_url, "https": proxy_url}

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    try:
        response = requests.get(
            case.target_url,
            proxies=proxies,
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
            verify=False,
        )
    except requests.RequestException as error:
        evidence.error = f"HTTP request failed: {error}"
        return evidence

    evidence.status_code = response.status_code
    evidence.headers = dict(response.headers)
    evidence.body_excerpt = response.text[: settings.BODY_EXCERPT_CHARS]
    evidence.final_url = response.url

    try:
        issuer = fetch_leaf_issuer(case)
        evidence.certificate_issuer = issuer
        evidence.certificate_chain_issuers = (issuer,)
    except (OSError, ssl.SSLError, ValueError, RuntimeError) as error:
        evidence.error = f"certificate issuer unavailable: {error}"
    return evidence


def _apply_response(evidence: Evidence, response: ProxyResponse) -> None:
    """Copy externally observable proxy-response data into the evidence."""
    evidence.status_code = response.status_code
    evidence.headers = response.headers
    evidence.body_excerpt = response.body[: settings.BODY_EXCERPT_CHARS]
    evidence.final_url = response.final_url
    evidence.certificate_issuer = response.certificate_issuer
    chain = response.certificate_chain_issuers
    if not chain and response.certificate_issuer:
        chain = (response.certificate_issuer,)
    evidence.certificate_chain_issuers = chain


class AuthenticatedProxyAdapter(HTTPAdapter):
    """Attach proxy authorization to the CONNECT as well as the request."""

    def __init__(self, authorization):
        super().__init__()
        self._authorization = authorization

    def proxy_headers(self, proxy):
        headers = super().proxy_headers(proxy)
        headers["Proxy-Authorization"] = self._authorization
        return headers


class RequestsProxyExchange:
    """Live proxy exchange using an explicitly configured (node, port)."""

    def __init__(self, session_factory=None, challenge_probe=None):
        self._session_factory = session_factory or requests.Session
        self._challenge_probe = challenge_probe or probe_proxy_challenge

    def request(self, case, authorization, url=None):
        request_url = url or case.target_url
        challenge = self._challenge_probe(case, authorization)
        if challenge is not None and challenge[0] == 407:
            return ProxyResponse(
                status_code=407,
                headers=challenge[1],
                body="",
                final_url=request_url,
            )

        session = self._session_factory()
        session.trust_env = False
        adapter = AuthenticatedProxyAdapter(authorization)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        proxy_url = f"http://{case.proxy_host}:{case.port}"
        proxies = {"http": proxy_url, "https": proxy_url}
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        try:
            response = session.get(
                request_url,
                proxies=proxies,
                timeout=settings.REQUEST_TIMEOUT_SECONDS,
                verify=False,
            )
        except requests.RequestException as error:
            return ProxyResponse(
                status_code=None,
                headers={},
                body="",
                final_url=request_url,
                error=f"HTTP request failed: {error}",
            )

        try:
            der = getattr(response, "peercert", None)
            issuer = (
                _issuer_from_der(der)
                if der
                else fetch_leaf_issuer(case, proxy_authorization=authorization)
            )
        except (OSError, ssl.SSLError, ValueError, RuntimeError) as error:
            issuer = None
            error_text = f"certificate issuer unavailable: {error}"
        else:
            error_text = None
        return ProxyResponse(
            status_code=response.status_code,
            headers=dict(response.headers),
            body=response.text,
            final_url=response.url,
            content=getattr(response, "content", b"") or b"",
            certificate_issuer=issuer,
            error=error_text,
        )


def fetch_leaf_issuer(
    case: settings.CaseTarget, proxy_authorization: str | None = None
) -> str:
    """Return the common name of the leaf certificate issuer via CONNECT."""
    target = urlsplit(case.target_url)
    host = target.hostname
    port = target.port or 443
    if not host:
        raise ValueError(f"target has no host: {case.target_url}")

    authorization = (
        f"Proxy-Authorization: {proxy_authorization}\r\n"
        if proxy_authorization
        else ""
    )
    with socket.create_connection(
        (case.proxy_host, case.port), timeout=settings.REQUEST_TIMEOUT_SECONDS
    ) as raw_socket:
        raw_socket.sendall(
            f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            f"{authorization}\r\n".encode("ascii")
        )
        response = bytearray()
        while b"\r\n\r\n" not in response:
            chunk = raw_socket.recv(4096)
            if not chunk:
                raise RuntimeError("proxy closed the CONNECT handshake")
            response.extend(chunk)
            if len(response) > _MAX_CONNECT_RESPONSE:
                raise RuntimeError("proxy CONNECT response too large")

        status_line = bytes(response).split(b"\r\n", 1)[0]
        if not _CONNECT_OK.match(status_line):
            raise RuntimeError(
                f"proxy CONNECT failed: {status_line.decode('latin-1')}"
            )

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
            der_certificate = tls_socket.getpeercert(binary_form=True)
            if not der_certificate:
                raise RuntimeError("no served certificate in TLS handshake")

    return _issuer_from_der(der_certificate)


def _issuer_from_der(der_certificate: bytes) -> str:
    """Return the issuer common name of a served certificate."""
    certificate = x509.load_der_x509_certificate(der_certificate)
    common_names = certificate.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    if common_names:
        return " | ".join(str(name.value) for name in common_names)
    return certificate.issuer.rfc4514_string()
