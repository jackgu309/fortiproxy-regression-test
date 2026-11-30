"""Live evidence collection through an explicitly configured proxy."""

import os
import re
import socket
import ssl
from contextlib import contextmanager
from dataclasses import dataclass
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
MAX_AUTH_ATTEMPTS = 8


@dataclass(frozen=True)
class _ConnectResult:
    """Parsed status and headers from one raw CONNECT handshake."""

    status: int | None
    headers: dict[str, str]
    status_line: str


def _connect_target(case):
    """Return the ``(host, port)`` a CONNECT tunnel must reach."""
    target = urlsplit(case.target_url)
    host = target.hostname
    if not host:
        raise ValueError(f"target has no host: {case.target_url}")
    return host, target.port or 443


@contextmanager
def _connect_tunnel(case, authorization, *, strict: bool):
    """Yield ``(raw_socket, host, parsed_response)`` for one CONNECT tunnel.

    ``strict=False`` is used for challenge probing where an unreachable proxy
    is reported as ``None``. ``strict=True`` is used for certificate reads
    where a missing or failed tunnel must be reported as evidence error.
    """
    host, target_port = _connect_target(case)
    authorization_line = (
        f"Proxy-Authorization: {authorization}\r\n" if authorization else ""
    )
    try:
        raw_socket = socket.create_connection(
            (case.proxy_host, case.port),
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )
    except OSError:
        if strict:
            raise
        yield None, host, _ConnectResult(None, {}, "")
        return

    with raw_socket:
        raw_socket.sendall(
            f"CONNECT {host}:{target_port} HTTP/1.1\r\nHost: {host}:{target_port}\r\n"
            f"{authorization_line}\r\n".encode("ascii")
        )
        response = bytearray()
        while b"\r\n\r\n" not in response and len(response) <= _MAX_CONNECT_RESPONSE:
            chunk = raw_socket.recv(4096)
            if not chunk:
                if strict:
                    raise RuntimeError("proxy closed the CONNECT handshake")
                break
            response.extend(chunk)
            if len(response) > _MAX_CONNECT_RESPONSE:
                if strict:
                    raise RuntimeError("proxy CONNECT response too large")
                break

        lines = bytes(response).split(b"\r\n\r\n", 1)[0].split(b"\r\n")
        status_line = lines[0].decode("latin-1")
        parts = status_line.split()
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
        headers = {}
        for line in lines[1:]:
            if b":" in line:
                name, value = line.split(b":", 1)
                headers[name.decode("latin-1").strip()] = (
                    value.decode("latin-1").strip()
                )
        if strict:
            if status is None or not _CONNECT_OK.match(status_line.encode("latin-1")):
                raise RuntimeError(f"proxy CONNECT failed: {status_line}")
        yield raw_socket, host, _ConnectResult(status, headers, status_line)


def probe_proxy_challenge(case, authorization):
    """Return ``(status, headers)`` of a raw CONNECT, or ``None`` if unreachable.

    requests turns a rejected CONNECT into an exception without the
    ``Proxy-Authenticate`` header, so the challenge must be read directly.
    """
    try:
        with _connect_tunnel(case, authorization, strict=False) as (
            _socket,
            _host,
            response,
        ):
            if response.status is None:
                return None
            return response.status, response.headers
    except OSError:
        return None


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
        expected_auth_mode=case.auth_mode,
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

    for _attempt in range(MAX_AUTH_ATTEMPTS):
        response = exchange.request(case, authorization)
        if response.status_code != 407:
            evidence.auth_mode = mode
            _apply_response(evidence, response)
            if response.error:
                evidence.error = response.error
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

    evidence.error = (
        f"proxy rejected {mode} authentication with HTTP 407 after "
        f"{MAX_AUTH_ATTEMPTS} attempts"
    )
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
        expected_auth_mode=case.auth_mode,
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
    proxies = settings.proxy_proxies(case)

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
        for _attempt in range(MAX_AUTH_ATTEMPTS):
            response = exchange.request(case, authorization, url=url)
            if response.status_code != 407:
                return response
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
        response.error = (
            f"proxy rejected {mode} authentication with HTTP 407 after "
            f"{MAX_AUTH_ATTEMPTS} attempts"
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
    proxies = settings.proxy_proxies(case)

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

    rule = settings.CASE_RULES_BY_ID[case.case_id]
    try:
        if rule.requires_full_chain:
            chain = tuple(fetch_certificate_chain(case))
            if not chain:
                raise RuntimeError("complete peer certificate chain unavailable")
        else:
            chain = (fetch_leaf_issuer(case),)
        evidence.certificate_issuer = chain[0]
        evidence.certificate_chain_issuers = chain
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
    rule = settings.CASE_RULES_BY_ID.get(evidence.case_id)
    requires_full_chain = rule is not None and rule.requires_full_chain
    chain = response.certificate_chain_issuers
    if not chain and response.certificate_issuer and not requires_full_chain:
        chain = (response.certificate_issuer,)
    evidence.certificate_chain_issuers = chain
    if requires_full_chain and not chain:
        evidence.error = evidence.error or "complete peer certificate chain unavailable"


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

    def __init__(
        self, session_factory=None, challenge_probe=None, chain_provider=None
    ):
        self._session_factory = session_factory or requests.Session
        self._challenge_probe = challenge_probe or probe_proxy_challenge
        self._chain_provider = chain_provider or fetch_certificate_chain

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
        proxies = settings.proxy_proxies(case)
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

        rule = settings.CASE_RULES_BY_ID[case.case_id]
        chain = ()
        try:
            if rule.requires_full_chain:
                chain = tuple(self._chain_provider(case, authorization) or ())
                if not chain:
                    raise RuntimeError("complete peer certificate chain unavailable")
            else:
                der = getattr(response, "peercert", None)
                issuer = (
                    _issuer_from_der(der)
                    if der
                    else fetch_leaf_issuer(case, proxy_authorization=authorization)
                )
                chain = (issuer,) if issuer else ()
        except (OSError, ssl.SSLError, ValueError, RuntimeError) as error:
            chain = ()
            error_text = f"certificate issuer unavailable: {error}"
        else:
            error_text = None
        return ProxyResponse(
            status_code=response.status_code,
            headers=dict(response.headers),
            body=response.text,
            final_url=response.url,
            content=getattr(response, "content", b"") or b"",
            certificate_issuer=chain[0] if chain else None,
            certificate_chain_issuers=chain,
            error=error_text,
        )


def fetch_certificate_chain(
    case: settings.CaseTarget, proxy_authorization: str | None = None
) -> tuple[str, ...]:
    """Return every served certificate issuer through a raw CONNECT tunnel.

    A missing chain is an explicit failure: callers must never degrade to the
    leaf issuer and silently accept a bypass case.
    """
    with _connect_tunnel(case, proxy_authorization, strict=True) as (
        raw_socket,
        host,
        _response,
    ):
        chain = tuple(_openssl_chain_issuers(raw_socket, host))
    if not chain:
        raise RuntimeError("complete peer certificate chain unavailable")
    return chain


def fetch_leaf_issuer(
    case: settings.CaseTarget, proxy_authorization: str | None = None
) -> str:
    """Return the common name of the leaf certificate issuer via CONNECT."""
    return fetch_certificate_chain(case, proxy_authorization)[0]


def _openssl_chain_issuers(raw_socket, host: str) -> tuple[str, ...]:
    """Read the full peer chain from a connected socket with pyOpenSSL."""
    try:
        from OpenSSL import SSL
    except ImportError as error:  # pragma: no cover - depends on install state
        raise RuntimeError(
            "pyOpenSSL is required to read the complete peer certificate chain"
        ) from error

    context = SSL.Context(SSL.SSLv23_METHOD)
    context.set_verify(SSL.VERIFY_NONE, lambda *_args: True)
    connection = SSL.Connection(context, raw_socket)
    connection.set_tlsext_host_name(host.encode("idna"))
    connection.set_connect_state()
    connection.do_handshake()
    served_chain = connection.get_peer_cert_chain() or ()
    return tuple(_issuer_from_x509(certificate) for certificate in served_chain)


def _issuer_from_x509(certificate) -> str:
    """Return the issuer common name of one pyOpenSSL certificate."""
    certificate_cryptography = certificate.to_cryptography()
    common_names = certificate_cryptography.issuer.get_attributes_for_oid(
        NameOID.COMMON_NAME
    )
    if common_names:
        return " | ".join(str(name.value) for name in common_names)
    return certificate_cryptography.issuer.rfc4514_string()


def _issuer_from_der(der_certificate: bytes) -> str:
    """Return the issuer common name of a served certificate."""
    certificate = x509.load_der_x509_certificate(der_certificate)
    common_names = certificate.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    if common_names:
        return " | ".join(str(name.value) for name in common_names)
    return certificate.issuer.rfc4514_string()
