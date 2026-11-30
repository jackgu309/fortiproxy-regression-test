# 06: Category-based and Customized Category Filtering matrix

**What to build:** As a regression engineer, I can verify good-category access, allowlist access and blocklist blocking for both User Proxy and App Proxy on every documented port.

**Blocked by:** 02: Authenticated Proxy Port support; 05: Blocked Response detection and bad-category tracer bullet

**Status:** ready-for-agent

- [ ] `www.baidu.com` good-category access is checked on both User Proxy ports.
- [ ] The User Proxy allowlist target `www.real.com` and the App Proxy allowlist target `www.foxitsoftware.cn` are checked on all their documented ports.
- [ ] The User Proxy blocklist target `www.zhihu.com` and the App Proxy blocklist target `www.msftconnecttests.com` produce a Blocked Response on all their documented ports.
- [ ] Allowed cases require HTTP success; blocked cases require a Blocked Response and never accept a connection failure.
- [ ] The expected Policy IDs for these cases are recorded in evidence for later verification.
- [ ] Offline tests cover one allowed case and one blocked case for each filtering type.
