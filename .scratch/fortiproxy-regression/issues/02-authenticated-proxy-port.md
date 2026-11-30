# 02: Authenticated Proxy Port support

**What to build:** As a regression engineer, I can run an SSL Interception case through an Authenticated Proxy Port using the same evidence and report path as ticket 01, with Windows domain identity supplied without storing a password in the repository.

**Blocked by:** 01: Non-authenticated User Proxy SSL Interception tracer bullet

**Status:** ready-for-agent

- [ ] `shghuiyu01` on its Authenticated Proxy Port completes an SSL Interception case end to end.
- [ ] Negotiate/Kerberos is the primary authentication mode and uses Windows integrated authentication.
- [ ] When the proxy issues an HTTP Basic challenge, the executor falls back to Basic with domain credentials from the environment or Windows credential store.
- [ ] No password appears in settings, case code or the report.
- [ ] Authentication mode is configurable, and an offline test verifies the negotiated path, the Basic fallback path and the missing-credentials failure.
