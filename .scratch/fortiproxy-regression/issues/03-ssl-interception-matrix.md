# 03: SSL Interception full matrix

**What to build:** As a regression engineer, I can verify SSL Interception on every documented node and port, and the report shows which Inspection CA was seen for each target.

**Blocked by:** 02: Authenticated Proxy Port support

**Status:** resolved

- [x] All four User Proxy nodes are checked on both their Authenticated and Non-authenticated Proxy Ports.
- [x] All four App Proxy nodes are checked on their Authenticated, Non-authenticated and WinHTTP Ports.
- [x] Each case passes only against the Inspection CA mapped to its own node; a CA from a different node fails.
- [x] The App Proxy target is normalized to `www.baidu.com` across all three port groups.
- [x] Evidence records node, port, target URL and observed issuer for every combination.
- [x] Offline tests cover a wrong-CA case on at least two different nodes.

## Answer

Implemented the full SSL Interception matrix through the existing settings/executor/evidence/checks/report seams. `settings.py` now owns all eight nodes, their proxy hosts and Inspection CAs, and exposes 20 canonical targets: four User Proxy nodes × ports 9999/9090 and four App Proxy nodes × ports 8888/8080/7777. App Proxy SSL Interception uses the normalized `https://www.baidu.com` target on all three port groups. `case_target()` resolves one `(case_id, node, port)` to its configured target; `execute_case()` and `check_ssl_interception_case()` use it, and the check compares the observed issuer with the CA mapped to the evidence's own node, so an issuer from another node fails with both CAs in the message. Evidence records `node`, `port`, `target`, observed `issuer` and `expected_issuer` through the existing terminal/HTML report path.

Offline tests cover all 20 combinations with each node's correct CA, a wrong-CA case for all eight nodes, matrix completeness, auth-mode expectations and report evidence fields. Twenty live cases are marked `live` and deselected by default. The WinHTTP port is exercised as an explicitly configured non-authenticated proxy port because ADR-0001 keeps Windows/WinHTTP client configuration out of scope; live execution still requires an internal Windows host with proxy access and was not run here. Default `pytest`: 67 passed, 24 deselected; live collection: 24/91 tests collected (67 deselected).
