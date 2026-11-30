# 09: Banned File download control full matrix

**What to build:** As a regression engineer, I can verify download control across every documented User Proxy and App Proxy port using the same evidence and report path as ticket 08.

**Blocked by:** 02: Authenticated Proxy Port support; 08: Banned File download control tracer bullet

**Status:** resolved

- [x] The banned executable case runs on every User Proxy port and every App Proxy port, including the WinHTTP Port.
- [x] The App Proxy banned-file case reuses the executable download URL from the User Proxy case, with the bare homepage target recorded as a source-document typo.
- [x] The MSI exception and the non-banned PDF cases run on both User Proxy ports.
- [x] Each case records artifact metadata and never executes a downloaded file.
- [x] Offline tests cover magic-byte mismatch and missing PDF link for more than one node.

## Answer

Extended the ticket 08 download-control seam to the full matrix in `settings.py`: case 09 covers four User Proxy nodes × two ports, case 12 covers four App Proxy nodes × three ports (including WinHTTP), and cases 10/11 cover all four User Proxy nodes × two ports. Case 12 reuses `BANNED_FILE_EXE_URL`; `APP_BANNED_FILE_SOURCE_HOMEPAGE_TYPO` records the source document's bare `www.foxitsoftware.cn` target as a typo.

`collect_download_evidence` now records `auth_mode` and uses the same Negotiate/Basic proxy authentication path as HTTP evidence collection on authenticated ports; `execute_case` forwards those hooks. `ProxyResponse` carries the in-memory response bytes, and `Evidence.format_text` records `download_artifact=present|none` with filename, extension, size and detected type. Blocked downloads still produce no artifact; no file is written, opened or executed.

Offline tests cover all 36 live endpoints with fabricated evidence, and magic-byte mismatch plus missing-PDF-link failures on two User Proxy nodes/ports. The 36 live cases are marked `live` and deselected by default. Default `pytest`: 228 passed, 127 deselected. Live cases were not run because the internal proxy hostnames are unreachable from this environment.

Open items: none.
