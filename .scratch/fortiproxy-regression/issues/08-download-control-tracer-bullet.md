# 08: Banned File download control tracer bullet

**What to build:** As a regression engineer, I can verify a banned executable, a banned-file exception and an ordinary PDF download on one User Proxy Non-authenticated Port, with download results judged by file content rather than by a status code alone.

**Blocked by:** 05: Blocked Response detection and bad-category tracer bullet

**Status:** ready-for-agent

- [ ] The Foxit executable URL produces a Blocked Response on the chosen port.
- [ ] The MSI exception URL downloads successfully with an `.msi` filename or extension, non-empty content and matching magic bytes.
- [ ] The FortiProxy documentation page is parsed for a `.pdf` link, which is resolved and downloaded successfully with matching magic bytes.
- [ ] A missing PDF link fails the case with a page excerpt in the evidence.
- [ ] Downloaded artifacts are validated but never executed.
- [ ] Evidence records filename, extension, size and detected file type for each download case.
