# Unsanitized Markdown/HTML Rendering of Schema Descriptions in an Admin UI

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-020 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 4.0 (`CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:N`) |
| **CWE** | CWE-79: Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) |
| **OWASP** | A03:2021 – Injection |
| **Affected Component** | Legacy schema-input component of a management web interface |
| **Status** | Reported |

---

## 1. Executive Summary

A legacy form component in the management web interface renders a schema's `description` field as raw HTML, converting Markdown and injecting the result without any sanitizer. Any HTML placed in a description becomes live DOM in an administrator's screen. In the default production deployment the Content-Security-Policy blocks inline script handlers, so the demonstrated impact is HTML injection; with the CSP absent the same markup executes JavaScript.

## 2. Vulnerability Description

The legacy schema-input component renders `schema.description` with `dangerouslySetInnerHTML` and no sanitizer. This happens in two steps: a Markdown library converts the description to HTML, and the HTML string is injected directly into the DOM. The result is that markup such as bold tags, images with handlers, and similar elements in the description become real elements.

No path was found by which a remote, lower-privileged user can control the description. The only live producers are server-side plugin code and static API-method descriptions. The finding is therefore reported as a confirmed unsafe rendering sink, not a confirmed remote cross-site scripting issue. It becomes script execution only when the default CSP is absent.

## 3. Affected Component

- Application / module: legacy management web UI — schema-input component
- Endpoint or file: `packages/web/src/common/schema-input/helpers.<ext>` (`renderDescription`), with consumers in the object/array input components and the primitive input wrapper; reachable from the plugin-settings and job-creation screens
- Version: `Not disclosed`

## 4. Root Cause Analysis

The render helper converts the description to HTML and injects it as-is:

```js
// packages/web/src/common/schema-input/helpers.js
export const renderDescription = description => (
  <span className='text-muted' dangerouslySetInnerHTML={{ __html: toHtml(description || '') }} />
)
```

The Markdown library passes raw embedded HTML through by default. The result is injected with `dangerouslySetInnerHTML`, so elements in the description become real DOM. There is no sanitizer and no allow-list of tags or attributes.

A defence-in-depth control currently limits the consequence: the server defines a strict default CSP applied outside development mode, with a script policy that does not include inline execution and an image policy restricted to the same origin and data URIs. Verification confirmed the CSP blocks inline handlers while still allowing the HTML itself to render, and it also limits data exfiltration. The sink is a real injection point, but the CSP is the only control preventing script execution.

## 5. Prerequisites and Attack Scenario

- A source that can set `schema.description` — in the only live path found, a server-side plugin author or a static API-method description compiled into the UI.
- An administrator who opens the affected plugin-settings or job-creation screen.
- In default production, the CSP is present and blocks inline handlers; for script execution, the deployment must lack the default CSP (development mode or a customized security-header configuration) and a source of untrusted descriptions must exist.

Attack narrative: a plugin whose configuration schema contains a description with markup is loaded. When an administrator expands that plugin's configuration, the description is rendered as live DOM. In production the CSP blocks any inline handler, limiting the effect to injected markup (for example a fake form or misleading link). If the CSP has been removed, the same markup executes script in the management origin.

## 6. Steps to Reproduce

1. Build and start the management server and the legacy web interface.
2. As a test fixture, place an HTML payload into the description of an existing bundled test plugin's configuration schema, then restart the server.
3. Sign in as an administrator and open the plugin-settings screen; expand the test plugin's configuration.
4. Inspect the DOM: the description is parsed into live elements (a bold marker renders as bold, not literal tags).
5. In default production mode, observe in the browser console that the CSP blocked the inline handler and the payload did not execute; confirm the probe variable is undefined.
6. Restart the server in development mode (which removes the default CSP), confirm no CSP header is sent, load a cache-busted URL, and expand the plugin again. The inline handler now runs and the probe variable is set.
7. Revert the fixture and restore the server to normal mode.

## 7. Proof of Concept

Test-fixture description (injected into a bundled plugin's schema for reproduction only):

```js
      description:
        '<b id="html-injection-proof">HTML_INJECTION_PROOF</b>' +
        '<svg/onload="window.__SESSION_PROBE=(window.__SESSION_PROBE||0)+1">' +
        '<script>window.__SCRIPT_TAG_RAN=true</script>',
```

Vulnerable sink (identifiers renamed):

```js
export const renderDescription = description => (
  <span className='text-muted' dangerouslySetInnerHTML={{ __html: toHtml(description || '') }} />
)
```

Observed under the default production CSP:

```text
Content-Security-Policy: The page's settings blocked an event handler (script-src-attr)
```

```js
window.__SESSION_PROBE     // undefined — inline handler did not run
```

Observed in development mode with the CSP absent:

```js
window.__SESSION_PROBE     // 1 — the inline handler ran
window.__SCRIPT_TAG_RAN    // undefined — a <script> inserted via innerHTML never runs
```

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Placed a markup payload in a bundled plugin's schema description | Payload present in the configuration schema |
| E-02 | Opened the plugin-settings screen as an administrator | Description rendered as a live bold element, not literal tags |
| E-03 | Inspected the DOM node | The marker element was a real element with bold styling |
| E-04 | Checked the browser console under the default CSP | CSP blocked the inline handler; probe variable undefined |
| E-05 | Confirmed no CSP header was sent in development mode | Header count was zero |
| E-06 | Reopened the screen with the CSP absent | Inline handler executed and set the probe variable |
| E-07 | Inserted a control image handler directly from the console with no CSP | Handler fired and no policy-violation event was raised |

## 9. Impact

- **Confidentiality:** Low, under the default CSP (no script runs, only what injected markup can display). High if the CSP is absent and a source of untrusted descriptions exists, since session material becomes readable by script.
- **Integrity:** Low, under the default CSP (injected markup can alter the page or present false UI). High if script executes.
- **Availability:** None. No availability impact was demonstrated.
- **Business impact:** Under the default deployment, arbitrary markup in administrative screens enables fake forms, credential phishing, and UI redressing. If the CSP is removed and a lower-privileged source of descriptions exists, the same sink becomes stored script execution in the management origin.

## 10. Severity Justification

The vector `CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:N` scores 4.0 (Medium).

- **Attack Vector: Network** — the admin UI is reached over the network.
- **Attack Complexity: High** — requires a source that can set the description and a victim who opens the screen; no remote lower-privileged source was identified.
- **Privileges Required: High** — the only demonstrated producer is a server-side plugin author.
- **User Interaction: Required** — the administrator must open the affected screen.
- **Scope: Changed** — injected markup lives in the web origin and can affect the admin's browser context.
- **Confidentiality/Integrity: Low** — under the CSP, markup only displays; no script or secret read.
- **Availability: None** — not demonstrated.

If the default CSP were absent and an untrusted description source existed, the same sink would correspond to `AV:N/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:N` (about 7.3, High). That is not the reported score because two preconditions were not met in the tested default deployment; it is given only to show the ceiling.

## 11. Remediation

1. Sanitize the rendered HTML: run the Markdown output through a strict allow-list sanitizer, or, if descriptions are meant to be plain text, render them as React children instead of via `dangerouslySetInnerHTML`.
2. Configure the Markdown library not to pass raw HTML through, and disallow event-handler attributes and script-scheme URLs.
3. Treat a schema description as untrusted whenever it can originate from a plugin, an integration, or any data not compiled into the trusted UI.
4. Keep the default CSP; do not run production in development mode, and do not relax the script policy with inline execution.
5. Add a lint/CI rule banning `dangerouslySetInnerHTML` with unsanitized input, and unit-test the render path against an image-handler payload.

Illustrative example (not from the affected system):

```diff
- <span className='text-muted' dangerouslySetInnerHTML={{ __html: toHtml(description || '') }} />
+ <span className='text-muted'>{description}</span>
```

## 12. Key Takeaways for Learners

- "Markdown to HTML" plus direct injection is a classic sink; the Markdown step does not sanitize, it only formats.
- A defence-in-depth control (the CSP) can reduce severity, but it must be documented as the only thing standing between HTML injection and script execution.
- Report the sink honestly: demonstrate it, but do not claim a remote source that does not exist.
- Always test both configurations (CSP present and absent) to separate injected markup from real script execution.
- Note the caching pitfall: a cached document can carry an old CSP header, so use a cache-busted URL when testing a configuration change.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` |

## 14. References

- CWE-79: Improper Neutralization of Input During Web Page Generation
- OWASP Cross Site Scripting Prevention Cheat Sheet
- OWASP Content Security Policy Cheat Sheet
