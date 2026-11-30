# 01: Non-authenticated User Proxy SSL Interception tracer bullet

**What to build:** As a regression engineer, I can run one end-to-end SSL Interception check against `shghuiyu01` on its Non-authenticated Proxy Port and see a pass/fail decision plus the served certificate issuer in the terminal and HTML report. This establishes the settings module, the case-executor evidence seam, the leaf-certificate issuer assertion and the offline fake-evidence test path.

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] A settings module holds the node name, port, target URL and Inspection CA for the chosen target; no value is hardcoded in case logic.
- [ ] Executing the case through the primary seam returns evidence containing HTTP response, final URL and served certificate issuer.
- [ ] The case passes only when the issuer equals the Inspection CA assigned to `shghuiyu01`; a different issuer fails with both values shown in the report.
- [ ] pytest terminal output and an HTML report both show the case result and its evidence.
- [ ] An offline test supplies fabricated evidence and verifies both the pass and fail paths without network access.
