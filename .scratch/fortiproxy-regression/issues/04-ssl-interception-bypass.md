# 04: SSL Interception Bypass matrix

**What to build:** As a regression engineer, I can verify that the bypass target keeps its origin certificate on both User Proxy ports, and the report records the issuer actually observed.

**Blocked by:** 02: Authenticated Proxy Port support

**Status:** ready-for-agent

- [ ] The SharePoint bypass target is checked on both User Proxy ports for all four nodes.
- [ ] A case passes only when no Inspection CA appears in the served certificate chain.
- [ ] The observed non-inspection issuer is recorded as evidence but is not a hard pass criterion, so certificate-chain rotation does not cause a false failure.
- [ ] The expected Policy ID for the bypass case is recorded in the case definition for later verification.
- [ ] An offline test proves that a chain containing any Inspection CA fails the bypass case.
