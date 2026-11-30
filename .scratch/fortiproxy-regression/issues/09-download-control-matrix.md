# 09: Banned File download control full matrix

**What to build:** As a regression engineer, I can verify download control across every documented User Proxy and App Proxy port using the same evidence and report path as ticket 08.

**Blocked by:** 02: Authenticated Proxy Port support; 08: Banned File download control tracer bullet

**Status:** ready-for-agent

- [ ] The banned executable case runs on every User Proxy port and every App Proxy port, including the WinHTTP Port.
- [ ] The App Proxy banned-file case reuses the executable download URL from the User Proxy case, with the bare homepage target recorded as a source-document typo.
- [ ] The MSI exception and the non-banned PDF cases run on both User Proxy ports.
- [ ] Each case records artifact metadata and never executes a downloaded file.
- [ ] Offline tests cover magic-byte mismatch and missing PDF link for more than one node.
