"""Report contract: the HTML report explains every evidence field."""

import conftest

EXPECTED_EXPLANATIONS = (
    ("case_id", "identifies the scenario"),
    ("node / port", "identifies the proxy endpoint"),
    ("target_url", "the ?frt= marker uniquely identifies this request in Splunk"),
    ("status", "HTTP status; None means no HTTP response was received"),
    ("headers / body_excerpt / final_url", "empty when the request never reached the proxy"),
    ("issuer / chain_issuers", "TLS certificate issuers; empty means no TLS handshake happened"),
    ("expected_issuer", "the Inspection CA required for this node"),
    ("error", "the real failure cause, for example DNS resolution of the proxy host"),
    ("marker", "the Splunk correlation marker"),
    ("requested_at", "request time used to bound the Splunk lookup window"),
    ("download_artifact", "download metadata; none means this is not a download case"),
    ("Observed certificate issuer", "the issuer actually seen; None means no certificate was observed"),
    ("Blocked Response evidence", "block-page detection result and the response signals behind it"),
    ("Skipped Policy ID reason", "none does not mean the Policy ID passed; the later assertion may not have run"),
)


def test_report_summary_contains_evidence_field_guide():
    prefix, summary, postfix = [], [], []

    conftest.pytest_html_results_summary(prefix, summary, postfix, None)

    rendered = "".join(prefix + summary + postfix)
    for field, explanation in EXPECTED_EXPLANATIONS:
        assert field in rendered
        assert explanation in rendered
