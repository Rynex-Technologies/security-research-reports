# WebSocket Scan Subscription Lacks Per-Scan Ownership Authorization

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-022 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 4.3 (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`) |
| **CWE** | CWE-639: Authorization Bypass Through User-Controlled Key |
| **OWASP** | A01:2021 – Broken Access Control |
| **Affected Component** | Scan-event WebSocket subscription handler of a security-scanning API |
| **Status** | Reported |

---

## 1. Executive Summary

The scan WebSocket accepts a `subscribe` command that takes a caller-supplied scan identifier and never verifies that the authenticated user owns or may read that scan. An authenticated attacker who knows another user's scan identifier can subscribe to it and receives the same live finding events as the victim. Authorization is checked when the connection is established but not repeated for the scan resource being requested.

## 2. Vulnerability Description

The WebSocket endpoint authenticates a connection using a token and matching user identifier from the query string, then delegates commands to a connection manager. The `subscribe` command passes the caller-supplied scan identifier to a subscription routine that adds the connection to a set keyed only by that identifier. There is no scan lookup and no ownership check. When a finding is broadcast, the event is sent to every connection in the set.

The root cause is that authorization is performed at connection time but never repeated at object level for the requested scan resource. A subscription is a resource access, and the resource key is entirely attacker-controlled. Supporting checks showed that the only commands are `subscribe`, `unsubscribe`, and `ping`, and that no REST endpoint returns another user's scan identifier.

## 3. Affected Component

- Application / module: security-scanning API — scan WebSocket endpoint, connection manager, and broadcast helper
- Endpoint or file: `app/main.<ext>` (WebSocket endpoint), `app/websocket/manager.<ext>` (`subscribe_to_scan`, `handle_client_command`), `app/websocket/broadcast.<ext>` (`broadcast_finding`)
- Version: `Not disclosed`

## 4. Root Cause Analysis

Subscription is keyed only by the caller-supplied scan identifier:

```python
async def subscribe_to_scan(self, connection, scan_id: str):
    # no scan lookup and no ownership check
    self.subscriptions.setdefault(scan_id, set()).add(connection)
    await connection.send_json({"event": "subscribed", "data": {"scan_id": scan_id}})
```

The command dispatcher routes `subscribe` straight to that routine:

```python
async def handle_client_command(self, connection, message: dict):
    command = message.get("command")
    if command == "subscribe":
        await self.subscribe_to_scan(connection, message["scan_id"])
    elif command == "unsubscribe":
        ...
    elif command == "ping":
        ...
```

Broadcast then delivers to every connection in the attacker-controlled key's set:

```python
async def broadcast_scan_event(self, scan_id: str, event: dict):
    for connection in self.subscriptions.get(scan_id, set()):
        await connection.send_json(event)
```

Connection-time authentication validates the token and matching user identifier, but that identity is never compared against the scan's owner before the subscription is added. The scan identifier is the only access control, and it is supplied by the caller.

## 5. Prerequisites and Attack Scenario

- A valid ordinary account on the scanning service.
- Knowledge of the victim's scan identifier. In the lab it was supplied directly; no REST endpoint, error message, or log that discloses it was found, so it is assumed to be learned from a shared link, a log, or another leak.
- The victim's scan must be active so a finding is broadcast while the attacker is subscribed.

Attack narrative: the attacker logs in as themselves and opens a scan WebSocket with their own token. They send `subscribe` with the victim's scan identifier. The server acknowledges without checking ownership. When the victim's scan produces a finding, the broadcast function sends the identical event frame to both the victim and the attacker.

## 6. Steps to Reproduce

1. Start the real scanning API locally against a local database.
2. Register two real accounts through the registration endpoint — one victim, one attacker — and save their tokens; confirm they have different identifiers.
3. Connect both accounts to the scan WebSocket endpoint using their own tokens and identifiers.
4. Have the victim subscribe to a chosen scan identifier (its own scan).
5. Have the attacker subscribe to the same scan identifier; observe that the server acknowledges the subscription instead of returning an authorization error.
6. Trigger a real finding broadcast for that scan identifier through the project's broadcast function.
7. Observe that both connections receive the identical finding frame, and that the attacker did not use the victim's credentials.
8. Run the supporting checks: send `unsubscribe` and `ping` from the attacker connection (only affect the attacker's own connection), and confirm the command set and that no REST route discloses scan identifiers.

## 7. Proof of Concept

Subscription flow, redacted:

```python
# Victim legitimately subscribes to their own scan.
await victim_ws.send(json.dumps({"command": "subscribe", "scan_id": scan_id}))

# Attacker subscribes to the SAME scan identifier despite not owning it.
await attacker_ws.send(json.dumps({"command": "subscribe", "scan_id": scan_id}))
# A correct server would answer with an error here. It does not.
```

Observed output (identifiers and tokens redacted):

```text
victim_id: <VICTIM_ID> attacker_id: <ATTACKER_ID> victim_scan_id: <SCAN_UUID>
VICTIM connected:   {"event":"connected","data":{"user_id":<VICTIM_ID>,...}}
ATTACKER connected: {"event":"connected","data":{"user_id":<ATTACKER_ID>,...}}
VICTIM subscribe ack:   {"event":"subscribed","data":{"scan_id":"<SCAN_UUID>",...},...}
ATTACKER subscribe ack: {"event":"subscribed","data":{"scan_id":"<SCAN_UUID>",...},...}
broadcast trigger HTTP: 200 {"emitted":true,"scan_id":"<SCAN_UUID>"}
VICTIM frames:   ["{\"event\":\"finding\",...\"title\":\"...\"...}"]
ATTACKER frames: ["{\"event\":\"finding\",...\"title\":\"...\"...}"]
ATTACKER_RECEIVED_VICTIM_FINDING: True
ATTACKER unsubscribe ack: {"event":"unsubscribed",...}
ATTACKER ping ack: {"event":"pong",...}
```

The decisive line is `ATTACKER_RECEIVED_VICTIM_FINDING: True`: the attacker never used the victim's credentials.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Registered two real accounts through the live API | Two distinct user identifiers and tokens |
| E-02 | Connected both accounts to the scan WebSocket with their own tokens | Both connections accepted and identified separately |
| E-03 | Victim subscribed to its own scan identifier | Subscription acknowledged |
| E-04 | Attacker subscribed to the same scan identifier | Acknowledged with `subscribed`, no authorization error |
| E-05 | Triggered a real finding broadcast for that scan | Both connections received the identical finding frame |
| E-06 | Checked the attacker's payload contents | Title, description, component, CWE, score, and remediation; no passwords, tokens, or file contents |
| E-07 | Sent `unsubscribe` and `ping` from the attacker connection | Only the attacker's own connection was affected; no victim control |
| E-08 | Reviewed REST routes for scan-identifier disclosure | No public or cross-user endpoint returned scan identifiers |

## 9. Impact

- **Confidentiality:** Low. An authenticated low-privilege user can observe another user's scan findings in real time once the scan identifier is known; the disclosed payload included finding title, description, affected component, CWE, score, and remediation — no secrets.
- **Integrity:** None. No state was changed; the attacker cannot modify or cancel another user's scan.
- **Availability:** None. No denial of service was shown.
- **Business impact:** Exposure of scan findings may reveal the vulnerabilities discovered in a tenant's assets to another tenant, which can aid targeted attacks, but no credentials or control were exposed.

## 10. Severity Justification

The vector `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` scores 4.3 (Medium).

- **Attack Vector: Network** — the WebSocket is reachable over the network.
- **Attack Complexity: Low** — no race, special timing, or victim cooperation.
- **Privileges Required: Low** — a valid ordinary account is required.
- **User Interaction: None** — the attacker acts alone.
- **Scope: Unchanged** — impact stays within the vulnerable service's security authority.
- **Confidentiality: Low** — finding metadata for one known scan is disclosed.
- **Integrity/Availability: None** — no state change or denial of service was shown.

The score was deliberately not inflated: no credentials or secrets appeared in the event, no scan-identifier disclosure path was found, and no control command exists.

## 11. Remediation

1. Before adding a connection to a scan's subscriber set, look up the scan and verify that the scan's owner matches the authenticated user, or that an explicit shared-access grant exists; reject otherwise with an authorization-closing event.
2. Re-check authorization on every broadcast (or store only authorization-checked subscriptions) so a changed ownership or revoked share cannot continue leaking.
3. Prefer opaque, per-user subscription tokens over raw scan identifiers, and log denied subscription attempts.
4. Add an integration test with two users where user B subscribes to user A's scan and asserts that no finding frame is delivered.

Illustrative example (not from the affected system):

```diff
 async def subscribe_to_scan(self, connection, user_id: str, scan_id: str):
-    self.subscriptions.setdefault(scan_id, set()).add(connection)
+    scan = await self.store.get_scan(scan_id)
+    if scan is None or scan.owner_id != user_id:
+        await connection.send_json({"event": "error", "code": 403})
+        return
+    self.subscriptions.setdefault(scan_id, set()).add(connection)
```

## 12. Key Takeaways for Learners

- Authenticating a connection is not the same as authorizing every resource it requests; object-level checks must repeat per request.
- An attacker-controlled key (here the scan identifier) is the classic object-reference authorization bug; always resolve it server-side and compare ownership.
- Prove the impact with two real accounts and a real broadcast, and state clearly that the attacker never used the victim's credentials.
- Check the surrounding command set and disclosure paths before scoring, so the finding is neither over- nor under-stated.
- A confidentiality-only finding with metadata exposure is typically Low-to-Medium, not Critical.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` |

## 14. References

- CWE-639: Authorization Bypass Through User-Controlled Key
- OWASP Top 10 2021: A01 – Broken Access Control
- OWASP WebSocket Security Cheat Sheet
