# 10: Full suite integration and concurrency guard

**What to build:** As a regression engineer, I can run all 13 documented scenarios in one suite, get a complete HTML report, and rely on a guard that prevents concurrent runs from corrupting Splunk log correlation.

**Blocked by:** 03: SSL Interception full matrix; 04: SSL Interception Bypass matrix; 06: Category-based and Customized Category Filtering matrix; 07: Policy ID verification adapter; 09: Banned File download control full matrix

**Status:** resolved

- [x] A single pytest invocation executes all 13 scenarios across their documented nodes and ports.
- [x] The HTML report includes every case result, observed certificate issuer, Blocked Response evidence and skipped Policy ID reasons.
- [x] Execution is sequential by default; a configured concurrency above one is rejected while Splunk verification is enabled.
- [x] The offline mode runs the complete case matrix with fabricated evidence and no network access.
- [x] A short usage guide explains how to install dependencies, run the suite locally and run it on an internal Windows host.

## Answer

Implemented in worktree `d:/fortiproxy-regression-test/.codebuddy/worktrees/ticket-10` on branch `ticket/10-full-suite-integration`.

- `fortiproxy_regression/suite.py` defines the 13 canonical scenarios, expands them to 120 `(case, node, port)` endpoints, supplies fake evidence for every case without network access, and reuses the existing checks for interception, bypass, filtering, blocked response, downloads and Policy ID verification.
- `conftest.py` rejects `FRT_CONCURRENCY > 1` while `FRT_SPLUNK_ENABLED` is on before pytest collects tests; default execution remains sequential. HTML report extras now label the observed certificate issuer, Blocked Response evidence and skipped Policy ID reason for each case.
- `README.md` and `requirements.txt` document dependency installation, the default offline local run, live marker usage, credentials, Splunk settings and the internal Windows host procedure.
- Verification after merging the latest integration tip (`220d2c9`, already present): `d:/fortiproxy-regression-test/.venv/Scripts/python.exe -m pytest -q` produced `355 passed, 127 deselected`; live cases were excluded by the `live` marker. The HTML report test confirmed all scenario names, a case result, issuer, Blocked Response keyword and skipped Policy ID reason are present.
- Pre-existing open item unchanged: the real `query-from-splunk` adapter still requires a usage example before live Splunk verification can be finalized. Live cases were not executed from the development host because the internal proxy nodes are unreachable.
