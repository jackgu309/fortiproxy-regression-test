"""Proxy authentication for Authenticated Proxy Ports.

Credentials are resolved at run time from environment variables or the Windows
credential store. No password is stored in settings, evidence or reports.
"""

import base64
import os
from dataclasses import dataclass, field

from . import settings


class ProxyAuthenticationError(RuntimeError):
    """An identity could not be supplied to the proxy."""


def windows_credential(case, environ=None):
    """Read the proxy's generic credential from the Windows credential store.

    Returns ``(username, password)`` or ``None``; a missing store is normal off
    Windows and is not an error.
    """
    environ = os.environ if environ is None else environ
    target = environ.get(settings.CREDENTIAL_TARGET_ENV) or (
        f"{case.proxy_host}:{case.port}"
    )
    try:
        import win32cred

        credential = win32cred.CredRead(
            TargetName=target, CredType=win32cred.CRED_TYPE_GENERIC
        )
        username = credential.get("UserName")
        blob = credential.get("CredentialBlob")
        if not username or not blob:
            return None
        password = (
            blob.decode("utf-16-le") if isinstance(blob, bytes) else str(blob)
        )
        return username, password
    except Exception:  # missing credential or missing platform support
        return None


@dataclass
class ProxyResponse:
    """Observable result of one proxy request, independent of the HTTP client."""

    status_code: int | None
    headers: dict[str, str]
    body: str
    final_url: str
    certificate_issuer: str | None = None
    certificate_chain_issuers: tuple[str, ...] = ()
    error: str | None = None
    content: bytes = b""


@dataclass(frozen=True)
class _Credentials:
    username: str
    password: str = field(repr=False)

    def authorization(self) -> str:
        """Return a Basic proxy-authorization value; never rendered in repr."""
        token = base64.b64encode(
            f"{self.username}:{self.password}".encode("utf-8")
        ).decode("ascii")
        return f"Basic {token}"


class ProxyAuthenticator:
    """Selects proxy credentials without ever exposing a password."""

    def __init__(
        self,
        *,
        environ=None,
        credential_store=None,
        token_factory=None,
        mode=None,
    ):
        self._environ = os.environ if environ is None else environ
        self._credential_store = credential_store or (
            lambda case: windows_credential(case, self._environ)
        )
        self._token_factory = token_factory
        self._mode = mode

    def initial_authorization(self, case):
        """Return ``(mode, authorization)`` for the first proxy attempt.

        Negotiate/Kerberos using Windows integrated authentication is the
        primary mode; Basic is used only when configured explicitly.
        """
        mode = (
            self._mode
            or self._environ.get(settings.PROXY_AUTH_MODE_ENV)
            or case.auth_mode
        )
        if mode == settings.AUTH_MODE_NEGOTIATE:
            targetspn = f"HTTP/{case.proxy_host}"
            token_factory = self._token_factory or self._windows_negotiate_token
            token = token_factory(targetspn)
            return mode, "Negotiate " + base64.b64encode(token).decode("ascii")
        if mode == settings.AUTH_MODE_BASIC:
            credentials = self._resolve_credentials(case)
            if credentials is None:
                raise ProxyAuthenticationError(self._missing_credentials_message())
            return mode, credentials.authorization()
        raise ProxyAuthenticationError(f"unsupported proxy authentication mode: {mode!r}")

    def fallback_authorization(self, case, challenge):
        """Return ``(mode, authorization)`` after a Basic proxy challenge."""
        if "basic" not in challenge.lower():
            return None
        credentials = self._resolve_credentials(case)
        if credentials is None:
            raise ProxyAuthenticationError(self._missing_credentials_message())
        return settings.AUTH_MODE_BASIC, credentials.authorization()

    def _resolve_credentials(self, case):
        username = self._environ.get(settings.PROXY_USERNAME_ENV)
        password = self._environ.get(settings.PROXY_PASSWORD_ENV)
        if username and password:
            domain = self._environ.get(settings.PROXY_DOMAIN_ENV, "")
            if domain and "\\" not in username:
                username = f"{domain}\\{username}"
            return _Credentials(username=username, password=password)
        if self._credential_store is not None:
            stored = self._credential_store(case)
            if stored is not None:
                return _Credentials(username=stored[0], password=stored[1])
        return None

    @staticmethod
    def _windows_negotiate_token(targetspn):
        """Create the initial Windows Negotiate token for the proxy SPN."""
        try:
            import sspi

            client = sspi.ClientAuth("Negotiate", targetspn=targetspn)
            status, buffers = client.authorize()
            if status:
                raise ProxyAuthenticationError(
                    f"Negotiate authentication unavailable: SSPI status {status}"
                )
            return bytes(buffers[0].Buffer)
        except ProxyAuthenticationError:
            raise
        except Exception as error:  # SSPI failures must not leak credential data
            raise ProxyAuthenticationError(
                f"Negotiate authentication unavailable: {error}"
            ) from None

    @staticmethod
    def _missing_credentials_message():
        return (
            "Proxy requires Basic authentication but no domain credentials are "
            f"available; set {settings.PROXY_USERNAME_ENV} and "
            f"{settings.PROXY_PASSWORD_ENV} or provide a Windows credential."
        )
