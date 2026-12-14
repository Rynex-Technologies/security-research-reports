# TLS Certificate Verification Disabled for Proxy API and VM-Console Connections

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-018 |
| **Category** | Source Code Review |
| **Severity** | High |
| **CVSS v3.1** | 7.4 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`) |
| **CWE** | CWE-295: Improper Certificate Validation |
| **OWASP** | Not applicable. |
| **Affected Component** | Outbound TLS client of a virtualization management server: proxy API client and VM-console proxy |
| **Status** | Reported |

---

## 1. Executive Summary

The management server opens two kinds of outbound TLS connections — to a registered proxy service and to a hypervisor's VM console — with certificate verification forcibly disabled. As a result, the authentication token for the proxy and the hypervisor API session identifier are transmitted over a channel whose certificate is never checked. Anyone who controls the configured peer, or can intercept the path, receives those secrets and can read or forge the management traffic.

## 2. Vulnerability Description

The server makes two categories of outbound TLS connection:

1. **Proxy API** (`https://<proxy>/api/v1`) — authenticated with the proxy's secret authentication token.
2. **VM console** (`wss://<hypervisor>/api/consoles/...`) — authenticated with the hypervisor API session identifier.

Both are created with certificate verification hard-disabled. A normal TLS client rejects the same self-signed endpoint with a self-signed-certificate error, while the real server connects successfully, records the socket as unauthorized, and sends the secret over it. A party controlling the configured endpoint — or an on-path attacker able to present any certificate — therefore receives the proxy token and the API session, and can read or forge the proxied traffic.

The vulnerable code already has a per-server "allow unauthorized certificates" flag available, but the console path overrides it with an explicit `false`, and the proxy API path is not gated by the flag at all.

## 3. Affected Component

- Application / module: management server TLS client — proxy API agent factory and VM-console proxy
- Endpoint or file: `packages/server/src/mixins/proxy_client.<ext>`, `packages/server/src/proxy_console.<ext>`, `packages/server/src/index.<ext>`
- Version: `Not disclosed`

## 4. Root Cause Analysis

The proxy-client mixin builds the outbound agent used for every proxy API call with a hard-coded disabled verification:

```js
getAgent(timeout) {
  ...
  agent = new Agent({
    connect: { rejectUnauthorized: false },
    headersTimeout: timeout,
    bodyTimeout: timeout,
  })
```

The console-proxy module does the same on the WebSocket and on the legacy raw TLS fallback:

```js
const serverSocket = new WebSocket(url, ['binary'], {
  agent,
  rejectUnauthorized: false,
  headers: { cookie: `session_id=${sessionId}` },
})
```

The decisive nuance: the server entry point already derives an agent that respects the per-server flag —

```js
new ProxyAgent({
  getProxyForUrl: () => server.httpProxy,
  rejectUnauthorized: !server.allowUnauthorized,
})
```

— but the explicit `rejectUnauthorized: false` passed by the console path overrides it. Even an administrator who has not enabled "allow unauthorized certificates" still gets an unverified console connection. The proxy API path is likewise not gated by the flag.

The root cause is that a security decision intended to be centralized in one agent factory is bypassed by hard-coded option objects at two call sites, and the option is never derived from configuration.

## 5. Prerequisites and Attack Scenario

- Either (a) an on-path position between the management server and the proxy/hypervisor, or (b) the ability to control the registered proxy address, which is an administrative action consistent with a "trusted proxy" deployment model.
- The server performs its normal outbound calls (health checks, scheduled proxy calls, opening a VM console).
- No interaction from the end user is required; the connections happen in normal operation.

Attack narrative: an attacker positioned on the network path presents any certificate for the proxy endpoint. The server accepts it without verification and sends its proxy authentication token; the attacker then reads or forges the proxied JSON-RPC traffic. Similarly, when an administrator opens a VM console, the server connects to the hypervisor console endpoint without verification and sends the API session identifier.

## 6. Steps to Reproduce

1. Build and start the real management server and, if desired, the legacy web interface.
2. Start a local HTTPS/WSS endpoint with a self-signed certificate that logs whether the peer socket was authorized and logs received request headers.
3. Authenticate as an administrator and register a proxy whose address is the self-signed endpoint.
4. Trigger a proxy health check. It returns success, and the endpoint logs that the TLS socket was not authorized, along with the proxy authentication token cookie and the server-version request.
5. Against a self-signed `wss://` endpoint, run a stock WebSocket client as a control — it fails with a self-signed-certificate error — then invoke the real console-proxy function. It connects, and the endpoint logs that the socket was not authorized plus the session cookie, then relays console messages in both directions.
6. Observe that a fabricated server version returned by the endpoint is accepted and stored by the management server.

## 7. Proof of Concept

Minimal self-signed stand-in endpoint (redacted):

```js
import https from 'node:https'
import fs from 'node:fs'
import wsPkg from 'ws'
const { WebSocketServer } = wsPkg

const key = fs.readFileSync('/tmp/lab/tls/key.pem')
const cert = fs.readFileSync('/tmp/lab/tls/cert.pem')
const log = o => console.log(JSON.stringify(o))

const server = https.createServer({ key, cert }, (req, res) => {
  let body = ''
  req.on('data', c => (body += c))
  req.on('end', () => {
    log({
      event: 'HTTPS_REQUEST', method: req.method, url: req.url,
      tlsAuthorized: req.socket.authorized,
      headers: req.headers, body,
    })
    res.writeHead(200, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify({ jsonrpc: '2.0', id: 0,
      result: { productVersion: 'fake-proxy', fake: true } }))
  })
})

const wss = new WebSocketServer({ server })
wss.on('connection', (ws, req) => {
  log({ event: 'WSS_CONNECTION', url: req.url,
    tlsAuthorized: req.socket.authorized, headers: req.headers })
  ws.send(Buffer.from('HELLO_FROM_ENDPOINT'))
  ws.on('message', d => { log({ event: 'WSS_MSG', data: d.toString() }); ws.send(Buffer.from('ECHO:' + d)) })
})

server.listen(443, '203.0.113.10', () => log({ event: 'LISTENING' }))
```

Observed on the endpoint when the server performs a proxy call:

```json
{"event":"HTTPS_REQUEST","method":"POST","url":"/api/v1",
 "tlsAuthorized":false,
 "headers":{"cookie":"authenticationToken=[REDACTED]"},
 "body":"{\"id\":0,\"jsonrpc\":\"2.0\",\"method\":\"system.getServerVersion\"}"}
```

Observed when the server opens a console proxy:

```json
{"event":"CONTROL_REJECTED","code":"DEPTH_ZERO_SELF_SIGNED_CERT","message":"self-signed certificate"}
{"event":"CLIENT_RECEIVED","data":"HELLO_FROM_ENDPOINT"}
{"event":"CLIENT_RECEIVED","data":"ECHO:HELLO_VIA_CONSOLE"}
```

```json
{"event":"WSS_CONNECTION","url":"/api/consoles/test-console","tlsAuthorized":false,
 "headers":{"cookie":"session_id=[REDACTED]"}}
```

The stock client refused the certificate, but the real console-proxy function selected it anyway and sent the session identifier over it.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Ran a stock TLS/WebSocket client against the self-signed endpoint (control) | Rejected with a self-signed-certificate error |
| E-02 | Ran the real console-proxy function against the same endpoint | Connected successfully; relayed console messages both ways |
| E-03 | Registered the self-signed endpoint as a proxy and triggered a health check | Health check returned success; endpoint logged `tlsAuthorized:false` |
| E-04 | Inspected headers received by the endpoint on the proxy call | Proxy authentication token present in cleartext |
| E-05 | Inspected headers received by the endpoint on the console call | Hypervisor API session identifier present in cleartext |
| E-06 | Inspected the stored proxy record after the health check | A fabricated server version returned by the endpoint was stored and displayed |
| E-07 | Reviewed the source for the verification option and the per-server flag | Hard-coded `false` overrides the configuration-derived value |

## 9. Impact

- **Confidentiality:** High. The proxy authentication token (full control of the proxy API) and the hypervisor API session identifier are transmitted over an unverified channel and are readable by the peer or an on-path attacker.
- **Integrity:** High. The attacker controls the TLS endpoint and therefore every response the server consumes — demonstrated by a fabricated server version that the server stored and displayed — and can tamper with relayed console/API traffic.
- **Availability:** None. Not directly affected.
- **Business impact:** Compromise of management-plane credentials and trust in the management server's view of its proxies and hypervisors, enabling further control of the virtualized environment.

## 10. Severity Justification

The vector `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` scores 7.4 (High).

- **Attack Vector: Network** — the vulnerable connections are outbound network connections to a remote proxy/hypervisor address.
- **Attack Complexity: High** — requires a privileged user to have registered the endpoint and a connection to occur while the attacker is on the path or controls the peer.
- **Privileges Required: None** — the network attacker needs no account; the connection is triggered by the server's own outbound call. The configuration step is administrative, which is why complexity is High.
- **User Interaction: None** — health checks and console opens happen in normal operation.
- **Scope: Unchanged** — impact is on the eavesdropped channel and the secrets it carries.
- **Confidentiality/Integrity: High** — both secrets and response integrity are demonstrably exposed.
- **Availability: None** — not demonstrated.

Lower scores would apply if integrity were limited to what was actually modified (6.5) or if the admin configuration were counted as an attacker privilege (6.8); 7.4 is used because both secrets and response integrity are exposed.

## 11. Remediation

1. Remove `rejectUnauthorized: false` from both the WebSocket options and the legacy TLS fallback in the console-proxy module, and let the configuration-derived agent decide. Require an explicit per-server opt-in for self-signed hypervisors.
2. Thread the per-server/per-proxy setting into the proxy-client agent factory instead of hard-coding `false`; default to verification enabled.
3. Replace the all-or-nothing "allow unauthorized certificates" switch with certificate pinning or trust-on-first-use.
4. Add a CI/static check that fails on `rejectUnauthorized: false` and disabled global TLS verification in server-side client code.
5. Rotate any proxy tokens or API sessions that may have been exposed.

Illustrative example (not from the affected system):

```diff
- agent = new Agent({ connect: { rejectUnauthorized: false }, ... })
+ agent = new Agent({ connect: { rejectUnauthorized: !server.allowUnauthorized }, ... })
```

```diff
- const serverSocket = new WebSocket(url, ['binary'], { rejectUnauthorized: false, ... })
+ const serverSocket = new WebSocket(url, ['binary'], { agent, ... })
```

## 12. Key Takeaways for Learners

- A centralized security decision is worthless if call sites can override it with hard-coded options; search for literal `false` near security flags.
- Compare a control client against the real component — the contrast (rejected vs accepted) is the clearest proof of a validation bug.
- Log `socket.authorized` on a stand-in peer to convert "the cert was ignored" into concrete evidence.
- Secrets sent over an unverified channel should be treated as disclosed; remediation includes rotation.
- Distinguish "missing feature" from "overridden guard" when scoring and describing root cause.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` |

## 14. References

- CWE-295: Improper Certificate Validation
- OWASP Transport Layer Security Cheat Sheet
- RFC 6125: Representation and Verification of Domain-Based Application Service Identity
