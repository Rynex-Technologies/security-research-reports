<!--
REPORT TEMPLATE
Copy this file into web-application/ or source-code/, rename it (lowercase-hyphens, max 60 chars,
no product or company names), and fill in every section in order.
Delete all HTML comments (like this one) before you commit.

Rules in short:
- Keep all 14 sections and their order. If a section does not apply, write "Not applicable."
- If something is unknown, write "Not provided in the original report." Never guess.
- No screenshots. Evidence is text: redacted requests, command output, short code, tables.
- Placeholders only: target.example.com, 203.0.113.10, <PORT>, [REDACTED].
- Relative days only in the timeline. No real dates, versions, counts, or names.
- Label invented code with: "Illustrative example (not from the affected system):"
-->

# <Descriptive Vulnerability Title: generic, no product, sector, or institution names>

| Field | Details |
|---|---|
| **Report ID** | RPT-WEB-### or RPT-SRC-### (next free number) |
| **Category** | Web Application / Source Code Review |
| **Severity** | Critical / High / Medium / Low |
| **CVSS v3.1** | 0.0 (`CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_`) |
| **CWE** | CWE-###: Name |
| **OWASP** | Category, for example A01:2021 Broken Access Control (web reports) |
| **Affected Component** | Generic description, for example "Administrative export endpoint" |
| **Status** | Fixed / Reported / Disclosed |

---

## 1. Executive Summary

<!-- 2 to 4 sentences for a non-technical reader: what was found, where (generically), and the business risk. -->

## 2. Vulnerability Description

<!-- Technical explanation of the flaw and why it exists. -->

## 3. Affected Component

- Application / module: <generic description>
- Endpoint or file: `<generic/placeholder/path>`
- Version: `Not disclosed`

## 4. Root Cause Analysis

<!-- Explain the underlying defect, not only the symptom.
     For source code reports, include a short vulnerable snippet with identifiers renamed
     and a one-line explanation of each risky line. -->

```text
// vulnerable code or configuration (renamed identifiers)
```

## 5. Prerequisites and Attack Scenario

<!-- Who can exploit this, what access or conditions are needed, and a short realistic attack narrative. -->

- **Access required:**
- **Knowledge required:**
- **Conditions:**

## 6. Steps to Reproduce

<!-- Minimal numbered steps using placeholders. Must match the method actually used. -->

1.
2.
3.

## 7. Proof of Concept

<!-- Redacted request/response, commands, or short code. No real hosts, secrets, or personal data. -->

```http
GET /path HTTP/1.1
Host: target.example.com
Cookie: [REDACTED]
```

## 8. Evidence

<!-- Text-only observations. No exact counts, sizes, or dates. -->

| ID | What was done | What was observed |
|---|---|---|
| E-01 | | |
| E-02 | | |

## 9. Impact

- **Confidentiality:**
- **Integrity:**
- **Availability:**
- **Business impact:**

## 10. Severity Justification

<!-- Explain each CVSS metric you chose and why. The score must match the vector. -->

- `AV:` &mdash;
- `AC:` &mdash;
- `PR:` &mdash;
- `UI:` &mdash;
- `S:` &mdash;
- `C:` / `I:` / `A:` &mdash;

## 11. Remediation

1. **Immediate fix:**
2. **Long-term / defense in depth:**

```diff
- vulnerable code or configuration
+ fixed code or configuration
```

## 12. Key Takeaways for Learners

<!-- 3 to 5 bullets: what this report teaches about finding, validating, and writing up this vulnerability class. -->

-
-
-

## 13. Timeline

<!-- Relative days only. Use "Not provided in the original report." if unknown. -->

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | Day X |
| Fixed | Day Y |

## 14. References

<!-- Only generic public references: CWE, OWASP, RFCs, standards. No vendor advisories, platform links, or target-specific URLs. -->

- CWE-###: Name &mdash; https://cwe.mitre.org/data/definitions/###.html
- OWASP: <page name> &mdash; <URL>
