# 06: Category-based and Customized Category Filtering matrix

**What to build:** As a regression engineer, I can verify good-category access, allowlist access and blocklist blocking for both User Proxy and App Proxy on every documented port.

**Blocked by:** 02: Authenticated Proxy Port support; 05: Blocked Response detection and bad-category tracer bullet

**Status:** resolved

- [x] `www.baidu.com` good-category access is checked on both User Proxy ports.
- [x] The User Proxy allowlist target `www.real.com` and the App Proxy allowlist target `www.foxitsoftware.cn` are checked on all their documented ports.
- [x] The User Proxy blocklist target `www.zhihu.com` and the App Proxy blocklist target `www.msftconnecttests.com` produce a Blocked Response on all their documented ports.
- [x] Allowed cases require HTTP success; blocked cases require a Blocked Response and never accept a connection failure.
- [x] The expected Policy IDs for these cases are recorded in evidence for later verification.
- [x] Offline tests cover one allowed case and one blocked case for each filtering type.

## Answer

Implemented the filtering matrix on branch `ticket/06-category-filtering-matrix` from integration tip `ab58169`.

- `settings.py` now defines all eight User Proxy nodes and App Proxy nodes, their proxy hosts, documented port groups, filter case IDs and target URLs. `CASE_TARGETS_BY_ID` expands each case over its documented `(node, port)` targets; `CASES` remains the primary-target view used by existing checks.
- `executor.execute_case` selects the exact matrix target for the requested `(node, port)`, so the same case ID runs on every documented endpoint. The primary seam and evidence format are unchanged.
- `checks.check_allowed_filtering_case` requires a successful HTTP response without an error; `checks.check_blocked_filtering_case` requires a configured Blocked Response and reuses the existing block-page detection, which rejects connection failures. `check_bad_category_case` now delegates to the generic blocked check.
- Expected Policy IDs are recorded through the existing Policy ID verification adapter: 29 for good category, 129 for User Proxy allowlist, 16 for App Proxy allowlist, 26 for User Proxy blocklist and 299 for App Proxy blocklist. Bad category has no documented Policy ID and is therefore not asserted.
- `tests/test_case_06.py` covers matrix counts, executor target selection, one allowed and one blocked path for Category-based and Customized Category Filtering, connection-failure rejection, all five Policy IDs in evidence, and all 56 matrix targets through fake evidence. Live matrix cases are marked `live` and excluded by default.

Verification: default `pytest` passes 110 offline tests with 60 live tests deselected. Integration tip `ab58169` was already an ancestor of the branch; merging it reported "Already up to date" and the full offline suite was rerun successfully afterwards.
