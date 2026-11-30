"""Observable result of one case attempt."""

from dataclasses import dataclass, field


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
    expected_issuer: str | None = None
    auth_mode: str | None = None
    error: str | None = None

    def format_text(self) -> str:
        """One-line evidence summary for the terminal and HTML report."""
        return (
            f"case={self.case_id} node={self.node} port={self.port} "
            f"target={self.target_url} status={self.status_code} "
            f"auth_mode={self.auth_mode!r} "
            f"headers={self.headers!r} body_excerpt={self.body_excerpt!r} "
            f"final_url={self.final_url!r} "
            f"issuer={self.certificate_issuer!r} "
            f"expected_issuer={self.expected_issuer!r} error={self.error!r}"
        )
