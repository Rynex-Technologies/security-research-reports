# Session Replay Records Cleartext Values of Hidden Inputs and Button-Type Inputs

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-033 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 6.4 (`CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:N`) |
| **CWE** | CWE-201: Insertion of Sensitive Information Into Sent Data |
| **OWASP** | Not applicable |
| **Affected Component** | Browser session-replay instrumentation and its bundled DOM recorder |
| **Status** | Reported |

---

## 1. Executive Summary

A browser session-replay SDK promises that all input values are masked before data leaves the browser, and its default configuration enables the "mask all inputs" option. Under those defaults, the value of hidden inputs and of button-type inputs is nevertheless recorded and transmitted in clear text. Because hidden inputs commonly carry single-use password-reset, magic-link, and invitation tokens, an observer who can read stored replay data can extract those tokens and use them to take over accounts while the tokens are still valid.

## 2. Vulnerability Description

The instrumentation package records DOM snapshots and incremental mutation events and forwards them to a collector. Masking is implemented inside the bundled recorder: the "mask all inputs" option is expanded into a fixed allow-list of input types, and a separate guard decides whether the masker runs at all.

The allow-list contains no entry for `hidden`, `button`, or `submit`, so hidden inputs are returned unchanged. A second guard explicitly excludes `submit` and `button` from masking even when the caller configures those types, so button values cannot be masked through configuration. The SDK's public option type does not enumerate `hidden`, `button`, or `submit` either, so there is no supported way to request masking for them.

The result is that visible text and password fields are masked to `******` while hidden token fields on the same page are recorded verbatim, both in the initial full snapshot and in later incremental events.

## 3. Affected Component

- Application / module: session-replay instrumentation package and the bundled recorder library
- Endpoint or file: `/src/experimental/instrumentation-replay/` (instrumentation, default options, public types) and the recorder bundle `/dist/recorder.js`
- Version: `Not disclosed`

## 4. Root Cause Analysis

1. **The mask allow-list omits the affected types.** When the mask-all option is `true`, the recorder expands it to a fixed map that covers text-like and password fields but not `hidden`, `button`, or `submit`:

   ```js
   const maskTypeOptions = maskAllFieldValues === true ? {
     color: true, date: true, "datetime-local": true, email: true, month: true,
     number: true, range: true, search: true, tel: true, text: true, time: true,
     url: true, week: true, textarea: true, select: true, password: true
   } : options.maskTypeOptions;
   ```

2. **The masker only acts on types present in that map.** The per-field masking helper returns the value unchanged unless the field's type is a key in the map. `hidden` is never a key, so hidden values pass through verbatim.

3. **A second guard skips the masker for button-like types.** Even if a caller adds `button` to the map, this branch never calls the masker:

   ```js
   if (attributes.type !== "radio" && attributes.type !== "checkbox" &&
       attributes.type !== "submit" && attributes.type !== "button" && value) {
     attributes.value = maskFieldValue({ ... });
   } else if (checked) { attributes.checked = checked; }
   ```

4. **The SDK's defaults take exactly this path.** The instrumentation's default options set the mask-all flag to `true` and pass a minimal per-type map, and the constructor forwards those defaults into the recorder. Because mask-all is `true`, any caller-supplied per-type options are ignored entirely and the fixed map above is used.

5. **The SDK's type surface cannot express the fix.** The public masking option type enumerates a fixed set of field types and omits `hidden`, `button`, and `submit`, so operators cannot opt in through supported configuration; the only fix is to correct the recorder.

In one sentence: the recorder's mask-all allow-list and its pre-mask guard both exclude hidden and button-family field types, and the SDK's default configuration selects that path with no supported way to override it.

## 5. Prerequisites and Attack Scenario

1. Session replay is enabled with default options: the instrumentation is constructed with no arguments, and no non-default configuration is used anywhere in the demonstration.
2. The recorded page contains a hidden input carrying a security-relevant value, or a button-type input whose value attribute carries one. Hidden token fields are the normal pattern for password reset, address verification, magic links, invitation acceptance, and framework anti-forgery tokens.
3. The attacker can read the stored replay payload: a replay viewer, a support or staff role with read access to recordings, or anyone holding collector credentials.
4. The victim loads the page and has not yet submitted the form when the attacker acts.

Not required: network position near the victim, victim credentials, access to the victim's browser, a malicious payload on the page, or any change to SDK configuration.

Attack narrative: a support-staff account with read access to recorded sessions opens a recording of a password-reset page. The recorded payload contains the reset token in clear text inside the hidden input node. Before the victim submits the form, the attacker posts the token to the application's public reset-confirmation endpoint, sets a password of their choosing, and logs in as the victim. The victim's own submission then fails because the token has already been consumed.

## 6. Steps to Reproduce

The demonstration is a scripted chain that runs a purpose-built mock application plus a collector, a real browser loading the SDK with default options, and a separate attacker process that has access only to the collector's output files.

1. Build the real packages from the tested source revision, or reuse the prepared build, and record the resolved versions.
2. Bundle a minimal client page against the real packages, with no aliasing of the recorder library, so the shipped recorder is the one executed.
3. Start the mock application and the collector on a single local origin; the application keeps all state in memory and the page posts recorded data to the collector on the same origin.
4. Create a modified copy of the recorder bundle that adds `hidden`, `button`, and `submit` to both mask allow-lists and removes them from the pre-mask guard; bundle a second client against this copy for the fix check. The installed package is not modified.
5. Load the reset page in a fresh browser context. The page renders a hidden token input plus a visible password field and starts the SDK with default instrumentation options.
6. Poll the collector until a full DOM snapshot arrives and record the time from navigation start.
7. Spawn a separate attacker process that receives only the collector output directory and the application's base URL. It parses the payload, extracts the hidden token, and calls the application's public endpoints.
8. After a short fixed delay, have the victim submit the form, so the victim's request arrives after the attacker's.
9. Record the victim status, the attacker transcript, server-side state, and confirmation that the attacker process received no cookie material.
10. Repeat with the victim submitting first, and with a very short token lifetime, to establish the honest limits of the finding.
11. Repeat the identical chain against the patched bundle to confirm the fix.

## 7. Proof of Concept

Recorder payload excerpt showing the hidden token captured verbatim while the visible password field is masked:

```text
event:     full DOM snapshot
json path: payload.events[3].attributes.event
             -> data.node.childNodes.1.childNodes.2.childNodes.5.childNodes.1
node:      { "type": 2, "tagName": "input",
             "attributes": { "type": "hidden", "name": "token",
                             "value": "[REDACTED_TOKEN]" } }
```

The same record contains the page's visible password input, masked to `******`.

Attacker transcript (extracted token redacted):

```json
{
  "flow": "race-reset",
  "extracted": {
    "name": "token", "type": "hidden",
    "value": "[REDACTED_TOKEN]",
    "carriers": ["full-snapshot", "mutation-attributes"]
  },
  "ato": true,
  "steps": [
    { "step": "POST /reset/confirm with extracted token", "status": 200, "body": {"ok": true} },
    { "step": "POST /login with attacker-chosen password", "status": 200, "body": {"ok": true} },
    { "step": "GET /me with resulting session", "status": 200, "body": {"ok": true} }
  ],
  "credentialCheck": { "containsCookieHeader": false, "containsSetCookie": false }
}
```

The victim's own submission in the same scenario returns `409 already_used`.

Measured outcomes across the scripted runs (two browser engines):

| Flow | Attacker result |
|---|---|
| Password reset | redeems token, logs in as the victim |
| Magic link | receives a victim session |
| Invite acceptance | joins the victim's organisation as the victim |
| Address verification | sets the verified flag on the victim; no access gained |
| OAuth form fields | no access demonstrated |
| Anti-forgery token only | rejected: no session cookie |
| Button-value gift code (contrived) | one-time code redeemed; no account takeover |

Incremental events also leak: a value assigned through the element property, a value set through an attribute, a hidden input added dynamically with a fresh token, and a token appearing after client-side navigation were all recovered from later events, so the issue is not limited to the first snapshot.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Loaded a reset page with default instrumentation options | Visible password field masked to `******`; hidden token field recorded in clear text |
| E-02 | Walked the full-snapshot node tree | Hidden input node carried the token value verbatim |
| E-03 | Ran a separate process with access only to collector output | Process extracted the token and redeemed it at the public endpoint |
| E-04 | Had the victim submit after the attacker | Victim received `409 already_used` |
| E-05 | Had the victim submit first | Attacker received `409 already_used`, confirming the timing window |
| E-06 | Forced a very short token lifetime | Attacker received `410 expired`, confirming expiry closes the window |
| E-07 | Tested an anti-forgery token without a session cookie | Application returned `401` |
| E-08 | Tested four mainstream framework anti-forgery field patterns | Each hidden token was recorded while visible inputs stayed masked |
| E-09 | Configured blocking-selector and pre-send scrubbing mitigations | Both removed the value from the payload |
| E-10 | Configured the per-type masking option for the affected types | Hidden field masked, button value still recorded raw |
| E-11 | Repeated the chain against the patched recorder | Extracted value was `******`; attacker requests failed |

## 9. Impact

- **Confidentiality:** The attacker obtains the victim's account and its data; a request to the profile endpoint returns the victim's profile.
- **Integrity:** The attacker sets the victim's password, joins the victim's organisation, or marks the victim's address verified. The victim's token is also burned, so the legitimate action fails.
- **Availability:** Nothing was degraded in the demonstration.
- **Business impact:** Observability read access is intended to let a person watch sessions, not act as the end user. The leak collapses that separation for any application that places a bearer-style token in a hidden field, which is the standard pattern for reset, invitation, magic-link, and anti-forgery flows.

Honest limits of the finding:

- The replay payload did not contain the session cookie; the impact is one-shot tokens that mint a session, not direct cookie theft.
- An anti-forgery token alone is not exploitable; without a session cookie the application rejects the request.
- The demonstration used a purpose-built mock application that is faithful on token single-use, token lifetime, session cookies, and framework field naming, but is not a real product.
- The timing window in the harness was manufactured; in practice the attacker succeeds only if they act before the victim submits.

## 10. Severity Justification

| Metric | Value | Justification |
|---|---|---|
| Attack Vector | Network (N) | Payloads are read from the collector over the network and the attacker makes HTTP calls to the application. |
| Attack Complexity | High (H) | Two independent conditions: a recorded page with a token in a hidden or button field, and action inside the window between flush and submission. |
| Privileges Required | Low (L) | An authenticated observability reader with recording read access, or a staff/support role. Not unauthenticated. |
| User Interaction | Required (R) | The victim must load the page and must not submit first. |
| Scope | Unchanged (U) | Retained conservatively, although the effect crosses from the observability component into the application. |
| Confidentiality | High (H) | The attacker obtains the victim's account and its data. |
| Integrity | High (H) | The attacker changes the victim's password, organisation membership, or verification state. |
| Availability | None (N) | Nothing was degraded. |

Higher variants exist if a scope change is accepted and the timing race is treated as reliably winnable (up to roughly 8.7), and a lower variant applies to deployments that only ever place anti-forgery tokens in hidden fields (around 2.6). The 6.4 score is the conservative, best-supported assessment.

## 11. Remediation

1. Add `hidden`, `button`, and `submit` to both mask allow-lists in the recorder.
2. Remove `submit` and `button` from the pre-mask exclusion guard so the masker can run for them; keep `radio` and `checkbox` excluded because their value semantics are not user-visible text.
3. Add the same types to the SDK's public masking option type so operators can opt in or out explicitly.
4. Document precisely which field types the mask-all option covers, or list the unmasked types explicitly.
5. As defence in depth, add a default pre-send scrubber that deletes `value` from hidden and button-family nodes, which protects users even before the recorder fix ships.

```diff
- if (attributes.type !== "radio" && attributes.type !== "checkbox" &&
-     attributes.type !== "submit" && attributes.type !== "button" && value) {
+ if (attributes.type !== "radio" && attributes.type !== "checkbox" && value) {
    attributes.value = maskFieldValue({ ... });
  } else if (checked) { attributes.checked = checked; }
```

```diff
  const maskTypeOptions = maskAllFieldValues === true ? {
    date: true, "datetime-local": true, email: true,
+   hidden: true,
+   button: true,
+   submit: true,
    month: true,
```

Illustrative example (not from the affected system):

```diff
 export type MaskTypeOptions = {
   password?: boolean;
   text?: boolean;
+  hidden?: boolean;
+  button?: boolean;
+  submit?: boolean;
   ...
 };
```

## 12. Key Takeaways for Learners

- "Mask all" is only as strong as the allow-list behind it; enumerate every field type explicitly when reviewing masking code.
- Look for a second guard that runs *before* the masker; it can silently defeat configuration that appears correct.
- Default configuration is the real attack surface: a secure-looking option name does not prove the code path it selects is complete.
- Validate with an end-to-end chain from stored payload to application action, and report the negative results (CSRF-only, consumed tokens, expiry) with the same rigour.
- Distinguish "steals the session cookie" from "steals one-shot tokens that mint a session"; the remediation and severity differ.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-201: Insertion of Sensitive Information Into Sent Data — https://cwe.mitre.org/data/definitions/201.html
- CWE-200: Exposure of Sensitive Information to an Unauthorized Actor — https://cwe.mitre.org/data/definitions/200.html
- OWASP: Sensitive Data Exposure — https://owasp.org/www-project-top-ten/
- MDN: `<input>` element types — https://developer.mozilla.org/en-US/docs/Web/HTML/Element/input
