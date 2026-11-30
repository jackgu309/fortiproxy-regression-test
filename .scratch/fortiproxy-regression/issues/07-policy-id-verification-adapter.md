# 07: Policy ID verification adapter

**What to build:** As a regression engineer, I can verify the Policy ID of a request through the company's existing Splunk tooling when it is configured, and get clear manual-lookup information when it is not.

**Blocked by:** 01: Non-authenticated User Proxy SSL Interception tracer bullet

**Status:** resolved

- [x] An adapter exposes a `query_policyid(marker, policyid, time_window)` contract and is the only place that touches the internal `query-from-splunk` package.
- [x] The adapter binds to the real usage example supplied for that package; until it is supplied, only the contract and a fake implementation exist.
- [x] A unique marker is appended to target URLs only when Splunk verification is enabled.
- [x] When enabled, at least one case asserts that the expected Policy ID appears for its marker within the configured time window.
- [x] When Splunk settings are absent, the assertion is skipped and the report contains the time window, target URL and expected Policy ID needed for a manual lookup on the internal Splunk platform.
- [x] Offline tests cover success, missing expected Policy ID and skipped paths using a fake adapter, with no Splunk connection.

## Answer

Implemented the Policy ID verification adapter. `fortiproxy_regression/splunk_adapter.py` is the sole boundary allowed to touch the internal `query-from-splunk` package; it exposes `query_policyid(marker, policyid, time_window)` and deliberately raises `SplunkAdapterUnavailableError` with a clear message instead of guessing an import path, signature or return shape. `fortiproxy_regression/policyid.py` holds the shared `QueryPolicyId` protocol, `TimeWindow`, the `FakePolicyIdAdapter`, marker helpers and `verify_policyid`.

Splunk verification is opt-in through `FRT_SPLUNK_ENABLED`; `FRT_SPLUNK_TIME_WINDOW_MINUTES` and `FRT_RUN_ID` are optional. When enabled, `execute_case` appends `?frt=<run-id>-<case-id>` to the target URL, records the marker and request time in evidence, and uses a process-wide generated run id when none is supplied. When disabled, target URLs are untouched. The `assert_policyid` pytest fixture in `conftest.py` asserts a passed result, fails with evidence on a missing Policy ID, and calls `pytest.skip` with the time window, target URL and expected Policy ID for manual lookup when settings are absent; evidence is written to both the terminal summary and `report.html`. Case 01's expected Policy ID is `29`, from the requirement document.

Verification: default `pytest` run with the pinned interpreter gave 21 passed, 2 deselected (both `live` cases), with no Splunk or network connection. The integration tip `00b2a10` was merged (already an ancestor, no conflicts) and the full suite was rerun with the same result. Implementation commit `9ca51ce`.

Open item: binding the real `query-from-splunk` function still requires a usage example from the internal tooling owner; the contract and fake adapter are ready for that binding.
