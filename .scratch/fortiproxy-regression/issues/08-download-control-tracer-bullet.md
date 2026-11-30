# 08: Banned File download control tracer bullet

**What to build:** As a regression engineer, I can verify a banned executable, a banned-file exception and an ordinary PDF download on one User Proxy Non-authenticated Port, with download results judged by file content rather than by a status code alone.

**Blocked by:** 05: Blocked Response detection and bad-category tracer bullet

**Status:** resolved

- [x] The Foxit executable URL produces a Blocked Response on the chosen port.
- [x] The MSI exception URL downloads successfully with an `.msi` filename or extension, non-empty content and matching magic bytes.
- [x] The FortiProxy documentation page is parsed for a `.pdf` link, which is resolved and downloaded successfully with matching magic bytes.
- [x] A missing PDF link fails the case with a page excerpt in the evidence.
- [x] Downloaded artifacts are validated but never executed.
- [x] Evidence records filename, extension, size and detected file type for each download case.

## Answer

Implemented the download-control tracer bullet on `shghuiyu01` port 9090 (User Proxy Non-authenticated Port) using the existing settings/executor/evidence/checks/report seams. `settings.py` now owns the Foxit banned `.exe`, Passware MSI exception and FortiProxy documentation-page targets as cases 09–11. `transport.collect_download_evidence` fetches through the explicit proxy, parses the documentation page with BeautifulSoup for a `.pdf` anchor, resolves it with `urljoin`, and reads file bodies into in-memory `DownloadArtifact` records; it never writes, opens or executes a downloaded file. `checks.check_banned_file_case`, `check_download_success_case` and `check_pdf_download_case` assert on evidence only: a genuine Blocked Response for the banned executable, and `2xx` plus matching extension, non-empty size, detected type and magic bytes (`.exe` `MZ`, `.msi` OLE compound header, `.pdf` `%PDF-`) for successful downloads. A missing PDF link records the page excerpt in evidence and fails the case. `Evidence.format_text` exposes filename, extension, size and detected type to the terminal summary and HTML report; binary bodies are excluded from the excerpt. Blocked-page detection now ignores `Content-Disposition` filenames and only treats binary response bodies as opaque, so a legitimate `fortiproxy-7.6.6.pdf` is not mistaken for a block page.

Offline tests cover the blocked `.exe`, MSI success and metadata, PDF discovery/resolution/download, missing-link excerpt, magic-byte mismatch and the absence of an artifact for a blocked response. Three live end-to-end cases are marked `live` and excluded by default. Default `pytest`: 43 passed, 7 deselected, no network access. The live cases were not run because the internal proxy hostnames are unreachable from this environment.
