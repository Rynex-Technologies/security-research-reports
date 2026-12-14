# Publicly Accessible Spreadsheet Exports Expose Applicant Personal Data

| Field | Details |
|---|---|
| **Report ID** | RPT-WEB-001 |
| **Category** | Web Application |
| **Severity** | High |
| **CVSS v3.1** | 7.5 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`) (estimated) |
| **CWE** | CWE-200: Exposure of Sensitive Information to an Unauthorized Actor |
| **OWASP** | A01:2021 – Broken Access Control |
| **Affected Component** | Spreadsheet export files stored in publicly reachable web directories |
| **Status** | Reported |

---

## 1. Executive Summary

Several spreadsheet exports containing applicant records were found publicly retrievable on two web subdomains of the target. The workbooks held personal contact details, location and course information, academic results, and financial figures, with no demonstrated authentication in the historical captures. The disclosure is substantial enough to support targeted phishing, impersonation, and fraud, creating both privacy and business risk.

## 2. Vulnerability Description

The application exposed applicant report exports as files in directories served directly by the web front end. The files were not generated per request behind an authenticated session; they existed as downloadable artifacts under predictable or lightly obscured paths and could be retrieved by anyone who learned the path.

One export used an ordinary, easily guessed filename and another used a deliberately unusual filename. Neither pattern constitutes an access control, and the historical captures showed no authentication challenge before the file was returned. The exposure was observed in public historical captures of the site, which establishes that the files were publicly retrievable at the time they were served. The original report notes that current live accessibility was not independently confirmed.

## 3. Affected Component

- Application / module: Public reporting directory of a web portal, alongside a related subdomain reporting interface
- Endpoint or file: `/exports/<export>.xls` (placeholder; multiple exports under separate subdomains)
- Version: `Not disclosed`

## 4. Root Cause Analysis

The root cause is the storage and delivery model of generated exports rather than an application-layer parsing or authorization-logic defect:

1. **Exports placed in a web-served directory.** Finished spreadsheet files were written to a location the web server delivers statically, instead of private storage.
2. **No access control on retrieval.** Static file serving bypasses any application session or role check, so a request for the path returns the file.
3. **Reliance on path obscurity.** One export used an unusual filename, while another used a predictable one; obscurity does not prevent access.
4. **Historical files remained retrievable.** The captures show exports from different periods still reachable long afterwards.

The original report does not include source code, and the exact generation code was not available; the above describes the deployment pattern evidenced by the captures.

## 5. Prerequisites and Attack Scenario

- **Access required:** None beyond outbound Internet access to the target host.
- **Knowledge required:** The path of an export. This can be obtained from public web archives, search-engine indexing, directory listings, or guessing common report names.
- **Conditions:** The export exists in a web-served directory and no server-side authentication is enforced for that path.

A realistic attack starts with passive discovery: an attacker searches public web archives or search engines for spreadsheet files on the target's subdomains. After downloading one, the attacker parses the rows and filters applicants by course or award amount, then sends application- or fee-themed messages that quote real application details. Because mobile numbers and locations are also present, the same data supports messaging and voice-based social engineering.

```mermaid
flowchart LR
    A[Attacker] -->|finds archived or indexed path| B[Public export directory]
    B -->|retrievable file| C[Spreadsheet with applicant data]
    C --> D[Parse records]
    D --> E[Targeted phishing / impersonation]
```

## 6. Steps to Reproduce

These steps follow the historical method used in the original report.

1. Search public web archives or search indexing for spreadsheet files associated with the target's reporting subdomains.
2. Identify candidate export paths, including both predictable and unusual filenames.
3. Retrieve the archived copy of one candidate path.
4. Open the workbook and confirm that it contains applicant records with the field categories listed in Section 8.
5. Repeat for the other export paths to enumerate the exposed files.
6. Compare the retrieved artifacts to confirm they are distinct exports.

## 7. Proof of Concept

```bash
# Retrieve an archived copy of a candidate export (placeholder URL)
curl -sS '<ARCHIVED_CAPTURE_URL>' -o export-a.xls
file export-a.xls
```

```text
export-a.xls: Microsoft Excel spreadsheet data
```

```text
# Observed workbook structure (values redacted)
Columns: full_name | email | mobile | city | state | course |
         academic_marks | award_percent | award_amount |
         tuition_fee | development_fee | ip_address | submitted_on
Rows returned: several thousand
Sample row: [REDACTED] | [REDACTED] | [REDACTED] | ... | [REDACTED]
```

A second and third export were retrieved in the same manner from separate paths and contained overlapping field categories with different volumes.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Located an export path through a public historical web archive | A spreadsheet file was archived and publicly retrievable |
| E-02 | Located a second export with an unusual filename | The file was archived and publicly retrievable, showing obscurity was the only barrier |
| E-03 | Located a third export path on a related subdomain | A spreadsheet was archived and publicly retrievable |
| E-04 | Downloaded and inspected the workbooks | Each contained applicant personal, academic, and financial fields |
| E-05 | Compared the artifacts | The files were distinct datasets with different row and column structures |
| E-06 | Checked archived responses for access controls | No authentication challenge or session requirement was present in the captures |

Field categories present across the exports: full name, email address, mobile number, city/state, course, academic marks, award percentage, award amount, and fee figures, applicant IP address (in two exports), and submission date (in two exports).

## 9. Impact

- **Confidentiality:** High. Applicant names, contact details, academic records, and award and fee information were exposed; two exports also included network-origin IP addresses and submission dates.
- **Integrity:** Low. The finding is read-only disclosure; no modification was demonstrated.
- **Availability:** None demonstrated.
- **Business impact:** Exposure enables targeted application- and fee-themed phishing, impersonation of organization representatives, and financial fraud using real fee and award figures. It also creates regulatory and reputational exposure, including possible data-protection notification obligations.

## 10. Severity Justification

The finding is rated **High** with an estimated CVSS v3.1 score of **7.5**.

- `AV:N` — the files are reachable over the network.
- `AC:L` — no special conditions are needed once the path is known or guessed.
- `PR:N` — no privileges are required; access is unauthenticated.
- `UI:N` — no user interaction is required on the target side.
- `S:U` — impact stays within the affected component's security scope.
- `C:H` — a large volume of sensitive personal and financial data is disclosed.
- `I:N` / `A:N` — no integrity or availability impact was demonstrated.

The score reflects unauthenticated disclosure of a rich personal-data set; it is not Critical because no account takeover or code execution was shown. The original report supplied no score, so this value is estimated from the described exposure.

## 11. Remediation

1. **Immediate fix:** Remove applicant and award exports from web-accessible directories and stop serving reports as static files.
2. **Enforce authorization:** Generate exports on demand and stream them only after server-side authentication and role checks.
3. **Store privately:** Keep generated reports outside the document root, in private storage with restrictive permissions.
4. **Stop relying on obscurity:** Treat unusual filenames as cosmetic only; never as an access control.
5. **Add retention and cleanup:** Delete exports automatically after a defined retention period.
6. **Audit and notify:** Inventory other generated reports across subdomains and assess notification duties under applicable data-protection law.

```diff
- store export under the web root: /public/exports/report.xls
- serve it directly as a static file
+ store export in private storage: /app/private/exports/report.xls
+ authorize the request, then stream the file and delete it after sending
```

## 12. Key Takeaways for Learners

- **Root cause can be deployment, not code logic.** A static file in the web root bypasses application-level controls; naming the placement as the cause makes the report actionable.
- **Obscurity is a red flag, not a mitigation.** An unusual filename suggests the data was known to be sensitive but protected with the wrong control.
- **Evidence can be historical.** Archived captures validly demonstrate past public accessibility, provided the report states that current access was not confirmed.
- **Do not over-quantify.** Approximate volumes support the impact claim without fingerprinting a specific dataset.
- **Scope the impact to the data.** Naming the fields and the concrete abuse cases makes the impact statement convincing.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | Not provided in the original report. |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-200: Exposure of Sensitive Information to an Unauthorized Actor — https://cwe.mitre.org/data/definitions/200.html
- CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory — https://cwe.mitre.org/data/definitions/538.html
- OWASP Top 10 2021 – A01:2021 Broken Access Control — https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- OWASP: Insecure Direct Object Reference Prevention Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
