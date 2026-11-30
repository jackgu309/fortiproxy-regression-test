Status: ready-for-agent

## Problem Statement

FortiProxy receives frequent OS upgrades. After each upgrade, an engineer manually walks a long runbook: change the Windows proxy setting, open a browser, read the certificate issuer, check whether a site is allowed or blocked, try a download, and search the internal Splunk platform for a Policy ID. The runbook covers 13 scenarios across 8 proxy nodes and 5 proxy ports. This consumes significant time and is easy to perform inconsistently, so regressions can be missed.

The source document numbers cases 1–12 with case 6 appearing twice; consequently there are 13 distinct scenarios. All 13 are in scope.

## Solution

A Python regression suite that executes every scenario through a configured `(node, port)` pair and collects an evidence record for each attempt: HTTP response, served certificate issuer, download metadata and observed Policy IDs. Assertions are expressed against that evidence, so the suite is deterministic and reviewable without driving a browser or changing OS proxy settings. Results are reported in the pytest terminal and in an HTML report.

The suite deliberately does not exercise the Windows/WinHTTP client configuration path; see ADR-0001.

## User Stories

1. As a regression engineer, I want all 13 documented scenarios encoded as cases, so that an OS upgrade can be verified without following the manual runbook.
2. As a regression engineer, I want each case expanded across every node and port listed for it, so that all proxy endpoints are covered.
3. As a regression engineer, I want to run the whole suite with one command, so that a post-upgrade check is a single action.
4. As a regression engineer, I want to select a subset of cases, so that I can re-check a single capability quickly.
5. As a regression engineer, I want node names, ports, target URLs, Inspection CA names and expected Policy IDs kept in one settings module, so that changes do not require editing case logic.
6. As a regression engineer, I want credentials supplied only through environment variables or Windows integrated authentication, so that no password is stored in the repository.
7. As a regression engineer, I want Authenticated Proxy Port cases to authenticate with Negotiate/Kerberos by default, so that Windows domain identities are used.
8. As a regression engineer, I want a Basic challenge to fall back to domain credentials, so that a proxy configured for Basic authentication is still testable.
9. As a regression engineer, I want the authentication mode configurable, so that the same suite works against differently configured test environments.
10. As a regression engineer, I want each attempt to produce an evidence record, so that failures can be diagnosed without re-running manually.
11. As a regression engineer, I want the evidence to include the served certificate issuer, so that SSL interception results are explicit.
12. As a regression engineer, I want an SSL Interception case to pass only when the issuer is the Inspection CA assigned to that node, so that node-specific CA configuration is verified.
13. As a regression engineer, I want SSL Interception verified on both Authenticated and Non-authenticated Proxy Ports of every User Proxy node, so that both ports are covered.
14. As a regression engineer, I want SSL Interception verified on the Authenticated, Non-authenticated and WinHTTP Ports of every App Proxy node, so that all three ports are covered.
15. As a regression engineer, I want an SSL Interception Bypass case to pass when no Inspection CA appears in the certificate chain, so that bypass rules are verified.
16. As a regression engineer, I want the observed non-inspection issuer recorded, so that a human can confirm it matches the expected origin CA.
17. As a regression engineer, I want the observed issuer treated as evidence rather than a hard bypass criterion, so that normal certificate-chain rotation does not cause false failures.
18. As a regression engineer, I want Category-based Filtering good-category checks to confirm baidu.com is reachable on every User Proxy port, so that good categories remain allowed.
19. As a regression engineer, I want Category-based Filtering bad-category checks to confirm pan.baidu.com produces a Blocked Response on every User Proxy port, so that bad categories remain blocked.
20. As a regression engineer, I want Customized Category Filtering allowlist checks for www.real.com on User Proxy, so that the user allowlist is verified.
21. As a regression engineer, I want Customized Category Filtering allowlist checks for www.foxitsoftware.cn on App Proxy, so that the app allowlist is verified.
22. As a regression engineer, I want Customized Category Filtering blocklist checks for www.zhihu.com on User Proxy, so that the user blocklist is verified.
23. As a regression engineer, I want Customized Category Filtering blocklist checks for www.msftconnecttests.com on App Proxy, so that the app blocklist is verified.
24. As a regression engineer, I want allowed targets to be accompanied by the expected Policy ID, so that the correct policy is proven to have handled the request.
25. As a regression engineer, I want Banned File checks to confirm the Foxit installer is blocked, so that download control is verified on User Proxy and App Proxy.
26. As a regression engineer, I want the banned-file exception installer to download successfully, so that documented exceptions remain usable.
27. As a regression engineer, I want a non-banned PDF to download successfully from the FortiProxy documentation page, so that ordinary downloads are not over-blocked.
28. As a regression engineer, I want the PDF link discovered from the documentation page rather than hard-coded, so that a changed asset path is handled.
29. As a regression engineer, I want a failed PDF-link discovery to fail with a saved page excerpt, so that the cause is obvious.
30. As a regression engineer, I want downloaded files checked for expected extension, non-empty content and matching magic bytes, so that a block page saved as a file is not mistaken for a successful download.
31. As a regression engineer, I want downloaded files never executed, so that the suite cannot install or launch anything.
32. As a regression engineer, I want Blocked Response detection driven by configurable keywords and status codes, so that a changed block page can be accommodated without code edits.
33. As a regression engineer, I want a bare connection failure not counted as a Blocked Response, so that network outages are not reported as correct policy behaviour.
34. As a regression engineer, I want Policy ID verification to call the existing internal `query-from-splunk` package through a single adapter, so that the suite does not reimplement a Splunk client.
35. As a regression engineer, I want a unique marker added to target URLs only when Splunk verification is enabled, so that the corresponding log line can be identified unambiguously.
36. As a regression engineer, I want target URLs left untouched when Splunk verification is disabled, so that tests do not alter behaviour unnecessarily.
37. As a regression engineer, I want missing Splunk configuration to produce a skipped Policy ID assertion with the time window, target URL and expected Policy ID printed, so that a human can verify on the internal Splunk platform.
38. As a regression engineer, I want a readable HTML report in addition to terminal output, so that results can be shared with colleagues who do not read logs.
39. As a regression engineer, I want the evidence for each failed case included in the report, so that triage does require reproducing the run.
40. As a regression engineer, I want cases executed sequentially by default, so that time-window-based log correlation is not disturbed.
41. As a regression engineer, I want concurrency configurable and permitted only with Splunk correlation disabled, so that faster runs remain trustworthy.
42. As a regression engineer, I want the suite runnable with fake evidence in an offline environment, so that development is possible without access to the internal proxy network.
43. As a regression engineer, I want the case matrix normalized from the source document's duplicated case number and baidu.cn/baidu.com inconsistency, so that the suite has one canonical case list.
44. As a regression engineer, I want the normalization decisions recorded in the spec, so that future readers know they were deliberate.

## Implementation Decisions

- The suite is built with Python and pytest. Dependencies are installed in a repository-local virtual environment and pinned in a requirements manifest: `pytest`, `pytest-html`, `requests`, an HTML parsing library, `cryptography` and a Windows Negotiate/Kerberos-capable HTTP auth library.
- A single settings module holds all constants: node names, port groups, node-to-Inspection-CA mapping, target URLs, expected Policy IDs, Blocked Response keywords and status codes, timeouts and Splunk query settings. Credentials come only from environment variables or Windows integrated authentication. The free-text requirement document is not parsed at runtime.
- Two test seams are used. The primary seam is a case executor that takes a case identifier and a `(node, port)` target and returns an evidence record. All assertions consume only that evidence. The secondary seam is a `query_policyid(marker, policyid, time_window)` adapter, which is the only place that imports the internal `query-from-splunk` package.
- The evidence record contains: case identifier, node, port, target URL, HTTP status, response headers, a body excerpt, final URL, served certificate issuer, download artifact metadata and observed Policy IDs. A skipped Policy ID assertion records its reason.
- The exact public API of `query-from-splunk` is not available in the development environment. The adapter defines the contract; the implementation binds to the package's real function once a usage example is supplied. This is an explicit open item, not an assumed interface.
- Authenticated Proxy Ports use Negotiate/Kerberos as the primary authentication mode. If the proxy issues an HTTP Basic challenge, the executor falls back to Basic with domain credentials from the environment or Windows credential store. The mode is configurable.
- Non-authenticated Proxy Ports send no proxy credentials.
- SSL Interception assertions compare the leaf certificate issuer with the Inspection CA mapped to the node. The issuer is obtained from the TLS handshake and parsed with `cryptography`; an OpenSSL subprocess is not a runtime dependency.
- SSL Interception Bypass assertions require that no issuer in the served chain is one of the eight Inspection CAs. The observed issuer is recorded for review but is not itself a hard criterion.
- The App Proxy SSL Interception target is normalized to `www.baidu.com` across all three port groups; the source document's `www.baidu.cn` in the first group is treated as a typo.
- Category-based Filtering and Customized Category Filtering allowed targets require a successful HTTP response plus the expected Policy ID when Splunk verification is enabled. Blocked targets require a Blocked Response.
- A Blocked Response is an HTTP response whose headers or body contain a configured FortiProxy block-page keyword, or whose status code is in the configured block-code set. Connection reset, timeout and DNS failure are not Blocked Responses.
- The banned-file exception and non-banned PDF cases require HTTP success, a filename or extension matching the expected type, non-empty content and magic bytes matching `.exe`, `.msi` or `.pdf` respectively. Downloads are validated in memory or saved for inspection but never executed.
- The PDF for the non-banned download case is discovered by parsing the documentation page for a `.pdf` link and resolving it against the page URL. Failure to find a link fails the case with a page excerpt in the evidence.
- The App Proxy banned-file case reuses the Foxit `.exe` download URL from the User Proxy banned-file case; the source document's bare `www.foxitsoftware.cn` target is treated as a typo and recorded as such.
- Policy ID verification is optional. It runs only when Splunk settings are present. When enabled, a unique query marker of the form `?frt=<run-id>-<case-id>` is appended to target URLs and the adapter searches the internal Splunk platform by marker and Policy ID within a bounded time window. When disabled, the assertion is skipped and the evidence contains the information needed for a manual lookup on the internal Splunk platform.
- Reports consist of pytest terminal output and an HTML report. No additional JSON summary is produced.
- Execution is sequential by default. A concurrency setting exists but values above one are rejected while Splunk verification is enabled.
- The suite performs read-only verification. It does not change FortiProxy configuration, Windows proxy settings or WinHTTP settings.

## Testing Decisions

- A good test asserts only externally observable behaviour recorded in the evidence: response status and content signals, served certificate issuer, download characteristics and observed Policy IDs. Tests never assert that an internal helper was called, and they do not depend on how configuration is parsed or how the certificate was decoded.
- Every one of the 13 scenarios is a pytest case, parameterized over its documented nodes and ports. The case matrix itself is verified to contain the expected number of targets for each capability.
- Offline tests supply fabricated evidence through the primary seam to verify each assertion rule: correct Inspection CA accepted, wrong CA rejected, bypass with no Inspection CA accepted, bypass with an Inspection CA rejected, Blocked Response keyword and status accepted, connection failure rejected, allowed target without expected Policy ID rejected when Splunk is enabled, and download magic-byte mismatch rejected.
- The Splunk adapter is tested against a fake implementation of the agreed `query_policyid` contract, including the skipped and missing-credentials paths. No test requires a live Splunk connection.
- There is no prior art in this repository: it contains no test suite before this work. The seam design follows ADR-0001 and the terminology in `GLOSSARY.md`.

## Out of Scope

- Automating the Windows proxy setting or WinHTTP configuration path, including the browser certificate dialog. This is a deliberate deviation recorded in ADR-0001.
- Implementing or replacing the internal Splunk access tooling; only an adapter around `query-from-splunk` is built.
- Changing FortiProxy policies or configuration on any test node.
- Guaranteeing availability or stability of external target sites such as baidu.com, www.real.com, www.foxitsoftware.cn, www.zhihu.com, www.msftconnecttests.com and doc.fortinet.com.
- Scenarios not listed in the first-phase requirement document.
- Executing downloaded files, installing software or modifying the host beyond the repository-local virtual environment.
- Running the real suite from the current development machine, where the eight internal proxy hostnames do not resolve. Real execution requires an internal Windows host with network access.

## Further Notes

- The source document has 13 distinct scenarios because case 6 is duplicated. The suite uses a canonical numbering that preserves the distinction between the User Proxy and App Proxy allowlist cases.
- The source document uses `www.baidu.cn` in one App Proxy SSL Interception group and `www.baidu.com` elsewhere; this spec normalizes to `www.baidu.com`.
- The source document describes the App Proxy banned-file case with the bare `www.foxitsoftware.cn` homepage; this spec uses the same executable download URL as the User Proxy banned-file case.
- The internal `query-from-splunk` package name is known, but its import path, function signature and return shape are not. A usage example is required before the adapter can be finalized.
- The eight proxy hostnames are internal test domains and did not resolve from the development environment; DNS resolution failure there is not evidence that the hosts are invalid.
