"""Observable result of one case attempt."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from .policyid import PolicyIdVerification
from .settings import AuthMode

class FileType(str, Enum):
    """Download types recognized from magic bytes only."""

    EXE = "exe"
    MSI = "msi"
    PDF = "pdf"
    UNKNOWN = "unknown"


MAGIC_PREFIX_BY_TYPE = {
    FileType.EXE.value: b"MZ",
    FileType.MSI.value: b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    FileType.PDF.value: b"%PDF-",
}


def detect_file_type(content: bytes) -> FileType:
    """Detect a download type from magic bytes only."""
    for file_type, prefix in MAGIC_PREFIX_BY_TYPE.items():
        if content.startswith(prefix):
            return FileType(file_type)
    return FileType.UNKNOWN


@dataclass(frozen=True)
class DownloadArtifact:
    """A downloaded file validated in memory; it is never executed."""

    filename: str
    extension: str
    size: int
    detected_type: FileType
    content: bytes
    url: str = ""


@dataclass
class Evidence:
    """Record collected through the case-executor seam."""

    case_id: str
    node: str
    port: int
    target_url: str
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body_excerpt: str = ""
    final_url: str = ""
    certificate_issuer: str | None = None
    certificate_chain_issuers: tuple[str, ...] = ()
    expected_issuer: str | None = None
    auth_mode: AuthMode | None = None
    expected_auth_mode: AuthMode | None = None
    error: str | None = None
    query_marker: str | None = None
    requested_at: datetime | None = None
    policyid_verification: "PolicyIdVerification | None" = None
    download: DownloadArtifact | None = None
    discovered_url: str | None = None
    page_excerpt: str = ""

    def format_text(self) -> str:
        """One-line evidence summary for the terminal and HTML report."""
        auth_mode = _enum_value(self.auth_mode)
        expected_auth_mode = _enum_value(self.expected_auth_mode)
        text = (
            f"case={self.case_id} node={self.node} port={self.port} "
            f"target={self.target_url} status={self.status_code} "
            f"auth_mode={auth_mode!r} "
            f"expected_auth_mode={expected_auth_mode!r} "
            f"headers={self.headers!r} body_excerpt={self.body_excerpt!r} "
            f"final_url={self.final_url!r} "
            f"issuer={self.certificate_issuer!r} "
            f"chain_issuers={list(self.certificate_chain_issuers)!r} "
            f"expected_issuer={self.expected_issuer!r} error={self.error!r} "
            f"marker={self.query_marker!r} "
            f"requested_at={self.requested_at!r}"
        )
        if self.policyid_verification is not None:
            text += f" policyid_check={self.policyid_verification.format_text()}"
        if self.download is None:
            text += " download_artifact=none"
        else:
            text += (
                " download_artifact=present "
                f"download_filename={self.download.filename!r} "
                f"download_extension={self.download.extension!r} "
                f"download_size={self.download.size} "
                f"download_detected_type={_enum_value(self.download.detected_type)!r} "
                f"download_url={self.download.url!r}"
            )
        if self.discovered_url:
            text += f" discovered_url={self.discovered_url!r}"
        if self.page_excerpt:
            text += f" page_excerpt={self.page_excerpt!r}"
        return text


def _enum_value(value):
    """Return a readable primitive for enum-valued evidence fields."""
    return value.value if isinstance(value, Enum) else value
