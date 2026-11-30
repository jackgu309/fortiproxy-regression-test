# 01: Non-authenticated User Proxy SSL Interception tracer bullet

**What to build:** As a regression engineer, I can run one end-to-end SSL Interception check against `shghuiyu01` on its Non-authenticated Proxy Port and see a pass/fail decision plus the served certificate issuer in the terminal and HTML report. This establishes the settings module, the case-executor evidence seam, the leaf-certificate issuer assertion and the offline fake-evidence test path.

**Blocked by:** None (can start immediately)

**Status:** resolved

- [x] A settings module holds the node name, port, target URL and Inspection CA for the chosen target; no value is hardcoded in case logic.
- [x] Executing the case through the primary seam returns evidence containing HTTP response, final URL and served certificate issuer.
- [x] The case passes only when the issuer equals the Inspection CA assigned to `shghuiyu01`; a different issuer fails with both values shown in the report.
- [x] pytest terminal output and an HTML report both show the case result and its evidence.
- [x] An offline test supplies fabricated evidence and verifies both the pass and fail paths without network access.

## Answer

Implemented the tracer bullet. `settings.py` owns the `shghuiyu01` Non-authenticated Proxy Port target (9090, `https://www.baidu.com`) and Inspection CA 01. `execute_case` is the primary seam returning an `Evidence` record; the live collector obtains the HTTP response, final URL and served leaf-certificate issuer from the TLS handshake via `cryptography` (no browser, no OS proxy change, no OpenSSL subprocess). `check_ssl_interception_case` accepts only the CA assigned to the evidence's node and reports both expected and observed issuers on mismatch; evidence carries both values for the HTML report. One live pytest case is marked `live` and deselected by default; offline fake-evidence tests cover the pass and wrong-issuer paths. Evidence is printed in the terminal summary and embedded inline in `report.html`. Default `pytest`: 2 passed, 1 deselected, no network access.
