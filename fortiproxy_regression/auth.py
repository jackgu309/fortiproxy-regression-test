"""Proxy authentication for Authenticated Proxy Ports.

Credentials are resolved at run time from environment variables or the Windows
credential store. No password is stored in settings, evidence or reports.
Negotiate/Kerberos keeps one SSPI context per attempt so a token-bearing 407
challenge can be answered with the next SPNEGO token instead of falling back.
"""

import base64
import os
import re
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


class _StaticNegotiateContext:
    """Compatibility context for callers that supply a single token factory."""

    def __init__(self, token_factory):
        self._token_factory = token_factory

    def step(self, token: bytes | None) -> bytes:
        return _as_bytes(self._token_factory())


class _SspiNegotiateContext:
    """One Windows SSPI context driven through every SPNEGO round."""

    _SUCCESS = 0
    _CONTINUE_STATUSES = frozenset({0x00090312, 0x00090313, 0x00090314})

    def __init__(self, targetspn: str):
        try:
            import sspi

            self._client = sspi.ClientAuth("Negotiate", targetspn=targetspn)
        except Exception as error:
            raise ProxyAuthenticationError(
                f"Negotiate authentication unavailable: {error}"
            ) from None

    def step(self, token: bytes | None) -> bytes:
        """Advance SSPI with the server token and return the client token."""
        try:
            status, buffers = self._client.authorize(token)
        except Exception as error:
            raise ProxyAuthenticationError(
                f"Negotiate authentication unavailable: {error}"
            ) from None
        if status != self._SUCCESS and status not in self._CONTINUE_STATUSES:
            raise ProxyAuthenticationError(
                f"Negotiate authentication unavailable: SSPI status {status}"
            )
        if not buffers:
            return b""
        return bytes(buffers[0].Buffer)


class ProxyAuthenticator:
    """Selects proxy credentials without ever exposing a password."""

    def __init__(
        self,
        *,
        environ=None,
        credential_store=None,
        token_factory=None,
        negotiate_context_factory=None,
        mode=None,
    ):
        self._environ = os.environ if environ is None else environ
        self._credential_store = credential_store or (
            lambda case: windows_credential(case, self._environ)
        )
        self._token_factory = token_factory
        self._negotiate_context_factory = negotiate_context_factory
        self._configured_mode = _coerce_mode(mode) if mode is not None else None
        self._negotiate_context = None
        self._active_mode = None

    def initial_authorization(self, case):
        """Return ``(mode, authorization)`` for the first proxy attempt.

        Negotiate/Kerberos using Windows integrated authentication is the
        primary mode; Basic is used only when configured explicitly or offered
        as a fallback.
        """
        mode = self._configured_mode or self._mode_from_environment_or_case(case)
        if mode is settings.AuthMode.NEGOTIATE:
            targetspn = f"HTTP/{case.proxy_host}"
            self._negotiate_context = self._new_negotiate_context(targetspn)
            token = self._negotiate_context.step(None)
            self._active_mode = mode
            return mode, _negotiate_authorization(token)
        if mode is settings.AuthMode.BASIC:
            credentials = self._resolve_credentials(case)
            if credentials is None:
                raise ProxyAuthenticationError(self._missing_credentials_message())
            self._active_mode = mode
            return mode, credentials.authorization()
        raise ProxyAuthenticationError(f"unsupported proxy authentication mode: {mode!r}")

    def fallback_authorization(self, case, challenge):
        """Return ``(mode, authorization)`` after a 407 proxy challenge.

        A Negotiate challenge carrying a server token advances the existing
        SPNEGO context. A Basic challenge uses the configured credentials.
        """
        challenge_lower = challenge.casefold()
        if "negotiate" in challenge_lower and self._negotiate_context is not None:
            token = _negotiate_token_from_challenge(challenge)
            if token is not None:
                try:
                    next_token = self._negotiate_context.step(token)
                except ProxyAuthenticationError:
                    raise
                except Exception as error:
                    raise ProxyAuthenticationError(
                        f"Negotiate authentication failed: {error}"
                    ) from None
                if next_token:
                    self._active_mode = settings.AuthMode.NEGOTIATE
                    return settings.AuthMode.NEGOTIATE, _negotiate_authorization(
                        next_token
                    )
                return None
        if "basic" in challenge_lower:
            credentials = self._resolve_credentials(case)
            if credentials is None:
                raise ProxyAuthenticationError(self._missing_credentials_message())
            self._active_mode = settings.AuthMode.BASIC
            return settings.AuthMode.BASIC, credentials.authorization()
        return None

    def _mode_from_environment_or_case(self, case):
        raw_mode = (
            self._environ.get(settings.PROXY_AUTH_MODE_ENV)
            or case.auth_mode
            or settings.AuthMode.NEGOTIATE
        )
        return _coerce_mode(raw_mode)

    def _new_negotiate_context(self, targetspn):
        if self._negotiate_context_factory is not None:
            return self._negotiate_context_factory(targetspn)
        if self._token_factory is not None:
            return _StaticNegotiateContext(
                lambda: self._token_factory(targetspn)
            )
        return _SspiNegotiateContext(targetspn)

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
        return _SspiNegotiateContext(targetspn).step(None)

    @staticmethod
    def _missing_credentials_message():
        return (
            "Proxy requires Basic authentication but no domain credentials are "
            f"available; set {settings.PROXY_USERNAME_ENV} and "
            f"{settings.PROXY_PASSWORD_ENV} or provide a Windows credential."
        )


def _coerce_mode(mode) -> settings.AuthMode:
    """Normalize a configured authentication mode to the enum."""
    if isinstance(mode, settings.AuthMode):
        return mode
    return settings.AuthMode(str(mode).strip().casefold())


def _as_bytes(token) -> bytes:
    """Accept byte-like tokens and literal strings without leaking secrets."""
    if isinstance(token, bytes):
        return token
    if isinstance(token, str):
        return token.encode("ascii")
    return bytes(token)


def _negotiate_authorization(token) -> str:
    """Return a Proxy-Authorization value for one SPNEGO token."""
    return "Negotiate " + base64.b64encode(_as_bytes(token)).decode("ascii")


def _negotiate_token_from_challenge(challenge: str) -> bytes | None:
    """Extract a base64 Negotiate token from a Proxy-Authenticate header."""
    match = re.search(
        r"(?i)\bNegotiate\s+([A-Za-z0-9+/]+={0,2})", challenge
    )
    if match is None:
        return None
    try:
        return base64.b64decode(match.group(1), validate=True)
    except (ValueError, base64.binascii.Error):
        return None
