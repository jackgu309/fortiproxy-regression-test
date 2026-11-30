"""Live evidence collection through an explicitly configured proxy."""

import re
import socket
import ssl
from urllib.parse import urlsplit

import requests
import urllib3
from cryptography import x509
from cryptography.x509.oid import NameOID

from . import settings
from .evidence import Evidence

_CONNECT_OK = re.compile(rb"^HTTP/\d\.\d 2\d\d")
_MAX_CONNECT_RESPONSE = 64 * 1024


def collect_evidence(case: settings.CaseTarget) -> Evidence:
    """Collect HTTP response and served leaf issuer for one case target."""
    evidence = Evidence(
        case_id=case.case_id,
        node=case.node,
        port=case.port,
        target_url=case.target_url,
    )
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
        evidence.certificate_issuer = fetch_leaf_issuer(case)
    except (OSError, ssl.SSLError, ValueError, RuntimeError) as error:
        evidence.error = f"certificate issuer unavailable: {error}"
    return evidence


def fetch_leaf_issuer(case: settings.CaseTarget) -> str:
    """Return the common name of the leaf certificate issuer via CONNECT."""
    target = urlsplit(case.target_url)
    host = target.hostname
    port = target.port or 443
    if not host:
        raise ValueError(f"target has no host: {case.target_url}")

    with socket.create_connection(
        (case.proxy_host, case.port), timeout=settings.REQUEST_TIMEOUT_SECONDS
    ) as raw_socket:
        raw_socket.sendall(
            f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode(
                "ascii"
            )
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

    certificate = x509.load_der_x509_certificate(der_certificate)
    common_names = certificate.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    if common_names:
        return " | ".join(str(name.value) for name in common_names)
    return certificate.issuer.rfc4514_string()
