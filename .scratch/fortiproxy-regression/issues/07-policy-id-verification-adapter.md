# 07: Policy ID verification adapter

**What to build:** As a regression engineer, I can verify the Policy ID of a request through the company's existing Splunk tooling when it is configured, and get clear manual-lookup information when it is not.

**Blocked by:** 01: Non-authenticated User Proxy SSL Interception tracer bullet

**Status:** ready-for-agent

- [ ] An adapter exposes a `query_policyid(marker, policyid, time_window)` contract and is the only place that touches the internal `query-from-splunk` package.
- [ ] The adapter binds to the real usage example supplied for that package; until it is supplied, only the contract and a fake implementation exist.
- [ ] A unique marker is appended to target URLs only when Splunk verification is enabled.
- [ ] When enabled, at least one case asserts that the expected Policy ID appears for its marker within the configured time window.
- [ ] When Splunk settings are absent, the assertion is skipped and the report contains the time window, target URL and expected Policy ID needed for a manual lookup on the internal Splunk platform.
- [ ] Offline tests cover success, missing expected Policy ID and skipped paths using a fake adapter, with no Splunk connection.
