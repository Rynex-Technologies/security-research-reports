# Hyperlink Scheme Allowlist Bypass and HTML Injection in a Rich-Text Editor

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-006 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 4.4 (`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N`) |
| **CWE** | CWE-79: Improper Neutralization of Input During Generation of Rich Text ('HTML Injection') |
| **OWASP** | Not applicable. |
| **Affected Component** | Rich-text label widget in the graphical editor of a model-driven tool |
| **Status** | Reported |

---

## 1. Executive Summary

The graphical editor renders model annotations as rich text. Its hyperlink guard checks only whether a parsed URL's scheme is `http` or `https`, without verifying that the URL is otherwise valid, and then interpolates both the raw hyperlink and the raw model text into an HTML string. An untrusted model can inject extra HTML and anchor attributes, creating a `file://` or custom-scheme link that the victim triggers by clicking the displayed text, defeating the documented hyperlink mitigation.

## 2. Vulnerability Description

When an editable rich-text label is created, its constructor inspects the hyperlink with a scheme check limited to `http` and `https`. It does not call the URL parser's validity check. It then builds an HTML string by inserting the raw hyperlink and the raw model text, and passes that string to the rich-text setter.

Both values are attacker-controlled through the model. Either can contain quote characters and HTML markup that break out of the intended `<a>` element, add attributes such as an external-link flag, or introduce a second anchor with a different scheme. The result is a clickable `file://` or custom-protocol link even though the documented mitigation only permits web schemes.

No script execution is claimed: the widget is a rich-text renderer, not a browser engine.

## 3. Affected Component

- Application / module: graphical editor, text-interaction widget and symbol rendering
- Endpoint or file: `text_interaction` module (`EditableLabel` hyperlink handling) and `symbols` module
- Version: `Not disclosed`

## 4. Root Cause Analysis

Illustrative example (not from the affected system):
```python
# Simplified representation
if URL(hyperlink).scheme() in ('http', 'https'):   # no isValid() check
    html = '<a href="%s">%s</a>' % (hyperlink, model_text)  # both values unescaped
    self.set_rich_text(html)
```

- The scheme check does not validate the URL and can be confused by crafted input.
- The raw hyperlink is interpolated into an attribute without HTML escaping, so it can close the attribute or the tag.
- The raw model text is interpolated into element content without escaping, so it can inject a new anchor.
- The rich-text setter renders the resulting markup and enables external link activation, so a `file://` link becomes clickable.

## 5. Prerequisites and Attack Scenario

The attacker supplies a model containing a crafted hyperlink annotation or symbol text. The victim opens the model in the graphical editor and clicks the displayed link.

Attack narrative: the model includes a hyperlink whose scheme passes the shallow check, but whose text or URL carries injected markup that produces a `file://` anchor. The victim sees an ordinary-looking link and clicks it. The rich-text widget hands the `file://` URL to the operating system, opening a local file or invoking a registered custom protocol handler.

## 6. Steps to Reproduce

1. Prepare an environment with the graphical editor and its GUI toolkit available, run in headless/offscreen mode.
2. Run the reproduction script that constructs the rich-text widget with two crafted cases.
3. In the first case, confirm the rendered anchors include a `file://` URL, that external-link activation is enabled, and that a file anchor is present.
4. In the second case, confirm that a `file://` anchor is produced from the unescaped symbol text even though the hyperlink itself is a valid `https://` URL.

## 7. Proof of Concept

Representative output from the headless run (host paths generalized):

```text
case 1:
  ANCHOR_HREFS = ['https://example.test/', 'file:///tmp/example.txt']
  openExternalLinks = True
  FILE_ANCHOR_PRESENT = True

case 2:
  hyperlink = 'https://example.test/'
  ANCHOR_HREFS = ['https://example.test/', 'file:///tmp/example.txt']
  FILE_ANCHOR_PRESENT = True
```

In both cases the intended scheme restriction was bypassed and a `file://` anchor was created. The second case shows that escaping only the hyperlink is insufficient because the model text is also interpolated.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Rendered a crafted hyperlink through the rich-text widget | Multiple anchors present, including a `file://` URL |
| E-02 | Inspected the widget configuration | External-link activation enabled |
| E-03 | Rendered a valid `https` hyperlink with crafted symbol text | A `file://` anchor was still created from the unescaped text |

## 9. Impact

- **Confidentiality:** Low — clicking a `file://` or custom-scheme link can open or invoke local resources.
- **Integrity:** Low — a custom protocol handler could perform local actions depending on what is registered.
- **Availability:** None claimed.
- **Business impact:** The documented hyperlink mitigation can be bypassed by an untrusted model, and a user click can reach local files or registered desktop handlers.

## 10. Severity Justification

The vector `AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N` (4.4) reflects a locally opened model (`AV:L`), a single crafted annotation (`AC:L`), no privileges to supply the model (`PR:N`), and a victim who must click the link (`UI:R`). Scope is Unchanged because impact stays in the victim's local desktop session (`S:U`). Confidentiality and Integrity are Low because a click can open local resources or invoke a handler; no code execution is claimed and there is no availability impact.

## 11. Remediation

1. Validate the URL with the parser's validity check in addition to strict scheme and host allowlisting.
2. HTML-escape both the URL and the display text (`html.escape(..., quote=True)`).

```diff
- if URL(hyperlink).scheme() in ('http', 'https'):
-     html = '<a href="%s">%s</a>' % (hyperlink, model_text)
-     self.set_rich_text(html)
+ parsed = URL(hyperlink)
+ if parsed.isValid() and parsed.scheme() in ('http', 'https'):
+     safe_url = html.escape(hyperlink, quote=True)
+     safe_text = html.escape(model_text, quote=True)
+     self.set_rich_text('<a href="%s">%s</a>' % (safe_url, safe_text))
```

Prefer setting plain text and inserting the link through an explicit cursor operation, and disable external link activation unless the URL has been fully validated.

## 12. Key Takeaways for Learners

- A scheme check is not URL validation; use the parser's validity check as well.
- Escaping one interpolated value is not enough when multiple values reach an HTML sink.
- Rich-text widgets render markup; treat their input as untrusted HTML.
- Documented mitigations must be tested against crafted input, not assumed correct.
- State the impact precisely: link/handler invocation is not the same as script execution.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | Not provided in the original report. |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')
- CWE-116: Improper Encoding or Escaping of Output
- OWASP: Cross Site Scripting Prevention Cheat Sheet
