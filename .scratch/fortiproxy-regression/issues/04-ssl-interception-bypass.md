# 04: SSL Interception Bypass matrix

**What to build:** As a regression engineer, I can verify that the bypass target keeps its origin certificate on both User Proxy ports, and the report records the issuer actually observed.

**Blocked by:** 02: Authenticated Proxy Port support

**Status:** resolved

- [x] The SharePoint bypass target is checked on both User Proxy ports for all four nodes.
- [x] A case passes only when no Inspection CA appears in the served certificate chain.
- [x] The observed non-inspection issuer is recorded as evidence but is not a hard pass criterion, so certificate-chain rotation does not cause a false failure.
- [x] The expected Policy ID for the bypass case is recorded in the case definition for later verification.
- [x] An offline test proves that a chain containing any Inspection CA fails the bypass case.

## Answer

Implemented `case-04-ssl-interception-bypass` in the existing settings/executor/evidence/checks/report seam. `settings.py` owns the SharePoint bypass URL, all four User Proxy nodes and hosts, both User Proxy ports (9999 Negotiate, 9090 non-authenticated), all eight node-specific Inspection CAs, and Policy ID `272` on each bypass `CaseTarget` plus `EXPECTED_POLICYID_BY_CASE` for the ticket 07 adapter. `CASE_TARGETS_BY_ID` now holds the eight-target matrix while `execute_case` resolves a case by `(node, port)`, so the live case is parameterized over both ports on every node.

`Evidence` gained `certificate_chain_issuers` and renders it in the terminal/HTML evidence summary. `check_ssl_interception_bypass_case` requires a successful response, a served chain, matching proxy authentication mode and no Inspection CA anywhere in that chain; the observed non-inspection issuer is evidence only and is never compared to a hard-coded origin CA. `collect_evidence` copies a supplied chain from the proxy exchange and otherwise falls back to the served leaf issuer, which is also what the Non-authenticated Proxy Port collector records.

Offline tests cover the eight-target executor matrix, acceptance of origin and rotated non-inspection issuers, rejection of every Inspection CA at leaf/intermediate/root positions (24 parameterized cases), chain collection through the exchange seam, the leaf fallback, and the non-authenticated collector. Eight live pytest cases are marked `live` and deselected by default; live execution still requires an internal Windows host whose proxy hostnames resolve. Default pytest result after merging integration tip `ab58169`: 76 passed, 12 deselected. No merge commit was needed because that tip was already an ancestor.

Known limitation: Python 3.11's `ssl.SSLSocket` exposes only the leaf certificate, so the live collector currently records the served leaf issuer as a one-element chain unless a collector supplies the full chain. The assertion already fails for any Inspection CA present in the recorded chain; full live peer-chain capture needs a later collector enhancement or a TLS library that exposes the chain.
