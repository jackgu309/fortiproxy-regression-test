# 05: Blocked Response detection and bad-category tracer bullet

**What to build:** As a regression engineer, I can verify a bad-category block on one User Proxy Non-authenticated Port and distinguish a genuine block page from a network failure.

**Blocked by:** 01: Non-authenticated User Proxy SSL Interception tracer bullet

**Status:** resolved

- [x] A configured set of block-page keywords and block status codes determines whether a response is a Blocked Response.
- [x] The `pan.baidu.com` bad-category case passes only when a Blocked Response is observed.
- [x] Connection reset, timeout and DNS failure are reported as failures, never as a successful block.
- [x] Evidence includes the response status, headers and a body excerpt for inspection.
- [x] Offline tests cover keyword match, status-code match and connection failure.

## Answer

Implemented the bad-category tracer bullet on `shghuiyu01` port 9090. `settings.py` now owns the `pan.baidu.com` case target plus configurable `BLOCKED_RESPONSE_KEYWORDS` and `BLOCKED_RESPONSE_STATUS_CODES`. `is_blocked_response` accepts a configured keyword in headers or body, or a configured status code; any recorded error, including connection reset, timeout and DNS failure, overrides block-looking signals and is rejected by `check_bad_category_case`. `Evidence.format_text` now includes status, headers and body excerpt, so both the pytest terminal summary and HTML report expose the response under inspection. The live case is marked `live` and deselected by default. Offline tests cover keyword hits in body and headers, status-code hit, reset/timeout/DNS failures, an ordinary 200 response, and report evidence. Default `pytest`: 10 passed, 2 deselected, no network access. The live case was not run because the internal proxy domains are unreachable from this environment.
