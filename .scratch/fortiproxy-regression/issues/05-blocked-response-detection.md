# 05: Blocked Response detection and bad-category tracer bullet

**What to build:** As a regression engineer, I can verify a bad-category block on one User Proxy Non-authenticated Port and distinguish a genuine block page from a network failure.

**Blocked by:** 01: Non-authenticated User Proxy SSL Interception tracer bullet

**Status:** ready-for-agent

- [ ] A configured set of block-page keywords and block status codes determines whether a response is a Blocked Response.
- [ ] The `pan.baidu.com` bad-category case passes only when a Blocked Response is observed.
- [ ] Connection reset, timeout and DNS failure are reported as failures, never as a successful block.
- [ ] Evidence includes the response status, headers and a body excerpt for inspection.
- [ ] Offline tests cover keyword match, status-code match and connection failure.
