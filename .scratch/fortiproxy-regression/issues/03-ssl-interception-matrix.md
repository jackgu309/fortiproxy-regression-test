# 03: SSL Interception full matrix

**What to build:** As a regression engineer, I can verify SSL Interception on every documented node and port, and the report shows which Inspection CA was seen for each target.

**Blocked by:** 02: Authenticated Proxy Port support

**Status:** ready-for-agent

- [ ] All four User Proxy nodes are checked on both their Authenticated and Non-authenticated Proxy Ports.
- [ ] All four App Proxy nodes are checked on their Authenticated, Non-authenticated and WinHTTP Ports.
- [ ] Each case passes only against the Inspection CA mapped to its own node; a CA from a different node fails.
- [ ] The App Proxy target is normalized to `www.baidu.com` across all three port groups.
- [ ] Evidence records node, port, target URL and observed issuer for every combination.
- [ ] Offline tests cover a wrong-CA case on at least two different nodes.
