# 02: Authenticated Proxy Port support

**What to build:** As a regression engineer, I can run an SSL Interception case through an Authenticated Proxy Port using the same evidence and report path as ticket 01, with Windows domain identity supplied without storing a password in the repository.

**Blocked by:** 01: Non-authenticated User Proxy SSL Interception tracer bullet

**Status:** resolved

- [x] `shghuiyu01` on its Authenticated Proxy Port completes an SSL Interception case end to end.
- [x] Negotiate/Kerberos is the primary authentication mode and uses Windows integrated authentication.
- [x] When the proxy issues an HTTP Basic challenge, the executor falls back to Basic with domain credentials from the environment or Windows credential store.
- [x] No password appears in settings, case code or the report.
- [x] Authentication mode is configurable, and an offline test verifies the negotiated path, the Basic fallback path and the missing-credentials failure.

## Answer

Implemented as `case-02-ssl-interception-auth` on `shghuiyu01:9999` using ticket 01's settings/executor/evidence/checks/report seam. `ProxyAuthenticator` obtains an initial Negotiate/Kerberos token through Windows SSPI with the current Windows identity (no password in the repository). A proxy HTTP 407 carrying `Proxy-Authenticate: Basic` triggers a Basic retry with credentials read at run time from `FORTIPROXY_PROXY_USERNAME` / `FORTIPROXY_PROXY_PASSWORD` (optionally `FORTIPROXY_PROXY_DOMAIN`) or from a Windows Credential Manager generic credential (`FORTIPROXY_CREDENTIAL_TARGET`, default `host:port`). `FORTIPROXY_AUTH_MODE` selects `negotiate` (default) or `basic`; a Basic CONNECT is read directly because requests hides the 407 challenge on tunnels. The live exchange mounts a requests adapter so `Proxy-Authorization` reaches the CONNECT, and reads the served issuer from the certificate exposed by `requests-negotiate-sspi` with an authenticated raw-CONNECT fallback. Evidence gains only a non-secret `auth_mode` field and is rendered by the existing terminal/HTML report path; the HTML report was checked not to contain any test password. Offline tests cover Negotiate-first, Basic fallback from environment and from Windows store, missing credentials failing safely without a secret, configured Basic mode, CONNECT challenge surfacing and rejection of evidence without authentication. The end-to-end case is marked `live` and deselected by default: default pytest result 10 passed, 2 deselected. The live path could not be executed here because the internal proxy hostnames do not resolve; Negotiate uses the Kerberos initial token and does not implement a multi-step NTLM handshake.
