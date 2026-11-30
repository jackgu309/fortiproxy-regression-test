# 10: Full suite integration and concurrency guard

**What to build:** As a regression engineer, I can run all 13 documented scenarios in one suite, get a complete HTML report, and rely on a guard that prevents concurrent runs from corrupting Splunk log correlation.

**Blocked by:** 03: SSL Interception full matrix; 04: SSL Interception Bypass matrix; 06: Category-based and Customized Category Filtering matrix; 07: Policy ID verification adapter; 09: Banned File download control full matrix

**Status:** ready-for-agent

- [ ] A single pytest invocation executes all 13 scenarios across their documented nodes and ports.
- [ ] The HTML report includes every case result, observed certificate issuer, Blocked Response evidence and skipped Policy ID reasons.
- [ ] Execution is sequential by default; a configured concurrency above one is rejected while Splunk verification is enabled.
- [ ] The offline mode runs the complete case matrix with fabricated evidence and no network access.
- [ ] A short usage guide explains how to install dependencies, run the suite locally and run it on an internal Windows host.
