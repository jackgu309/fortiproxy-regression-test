"""Observable result of one case attempt."""

from dataclasses import dataclass, field
from datetime import datetime

from .policyid import PolicyIdVerification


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
    auth_mode: str | None = None
    error: str | None = None
    query_marker: str | None = None
    requested_at: datetime | None = None
    policyid_verification: "PolicyIdVerification | None" = None

    def format_text(self) -> str:
        """One-line evidence summary for the terminal and HTML report."""
        text = (
            f"case={self.case_id} node={self.node} port={self.port} "
            f"target={self.target_url} status={self.status_code} "
            f"auth_mode={self.auth_mode!r} "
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
        return text
