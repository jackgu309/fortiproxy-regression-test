# FortiProxy Regression Testing

Vocabulary for the automated regression suite that verifies FortiProxy behaviour after OS upgrades.

## Proxy topology

**User Proxy**:
The proxy group for user web traffic: `shghuiyu01`, `shghuiyu02`, `bjvhuiyu01`, `bjvhuiyu02`. Each node exposes an authenticated port and a non-authenticated port.
_Avoid_: user-facing proxy, HTTP proxy

**App Proxy**:
The proxy group for application web traffic: `shghuiyu03`, `shghuiyu04`, `bjvhuiyu03`, `bjvhuiyu04`. Each node exposes an authenticated port, a non-authenticated port and a WinHTTP port.
_Avoid_: application proxy, backend proxy

**Authenticated Proxy Port**:
A proxy port that requires the caller to prove an identity before forwarding traffic (9999 on User Proxy, 8888 on App Proxy).
_Avoid_: secure port, 9999 port

**Non-authenticated Proxy Port**:
A proxy port that forwards traffic without an identity challenge (9090 on User Proxy, 8080 on App Proxy).
_Avoid_: open port, anonymous port

**WinHTTP Port**:
The App Proxy port reserved for WinHTTP clients (7777).
_Avoid_: windows port, system proxy port

## TLS behaviour

**SSL Interception**:
The proxy terminates TLS and re-signs the session with the inspection CA assigned to that node. Detection is by the issuer of the served certificate.
_Avoid_: MITM, TLS inspection, HTTPS inspection

**Inspection CA**:
The node-specific certificate authority whose name appears as issuer when SSL interception happens, e.g. `Morgan Stanley Prod COD S2 SSL Inspection CA 01` for `shghuiyu01`.
_Avoid_: proxy certificate, root CA, inspection certificate

**SSL Interception Bypass**:
A session whose certificate is not issued by any Inspection CA, i.e. the origin site's chain is presented unchanged. Recording the observed non-inspection issuer is evidence, not the pass criterion.
_Avoid_: bypass rule, no-inspection policy

## Filtering

**Category-based Filtering**:
The built-in category policy: good categories are allowed, bad categories are blocked.
_Avoid_: URL filtering, web filtering

**Customized Category Filtering**:
The customer-defined policy expressed as an allowlist and a blocklist.
_Avoid_: custom category, whitelist, blacklist

**Banned File**:
A file type named by the download-control policy, for which a download must not succeed. A listed exception is still downloadable.
_Avoid_: blocked file, malicious file

**Blocked Response**:
An HTTP response whose headers or body carry the Fortinet block-page signature, or the configured block status code. A connection failure without such a response is not a Blocked Response.
_Avoid_: denied, rejected, failed request

**Policy ID**:
The numeric identifier recorded in a FortiProxy log line for the policy that handled a request, e.g. `29` for an interception policy.
_Avoid_: rule id, policy number
