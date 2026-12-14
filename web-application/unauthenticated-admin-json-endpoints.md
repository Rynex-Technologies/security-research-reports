# Unauthenticated Administrative JSON Endpoints Expose Applicant Records

| Field | Details |
|---|---|
| **Report ID** | RPT-WEB-003 |
| **Category** | Web Application |
| **Severity** | High |
| **CVSS v3.1** | 7.5 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`) |
| **CWE** | CWE-862: Missing Authorization |
| **OWASP** | A01:2021 – Broken Access Control |
| **Affected Component** | Administrative data-loading endpoints returning JSON records |
| **Status** | Reported |

---

## 1. Executive Summary

Multiple administrative JSON endpoints on the target web portal returned applicant enquiry records without any demonstrated authentication in historical captures. The responses contained names, personal email addresses, mobile numbers, course interests, location data, enquiry messages, and submission dates across several programme-specific datasets. Because the data is structured and exportable, it supports bulk collection, targeted phishing, and impersonation of admissions staff.

## 2. Vulnerability Description

The affected endpoints follow a common administrative path pattern and return JSON arrays of enquiry records. The archived responses were obtained by requesting the endpoints directly, without an authenticated session, and contained complete datasets rather than a login challenge or error.

The issue is a missing server-side authorization check. Hiding administrative links or restricting the front-end interface does not protect the underlying data handlers, because the JSON endpoints can be requested independently. If the handlers do not verify a session and role, any external visitor can retrieve administrative data directly.

The original report is explicit that historical captures establish past responses; current accessibility and the absence of authentication in the original requests require independent verification.

## 3. Affected Component

- Application / module: Administrative data-loading layer of a web portal
- Endpoint or file: `/admin/<programme>/loadData.php` (placeholder; several programme-specific variants)
- Version: `Not disclosed`

## 4. Root Cause Analysis

The likely cause is missing or insufficient server-side authentication and authorization in the administrative data-loading handlers. The endpoints appear to serve data to administrative interfaces, but they do not enforce the same access boundary at the handler level.

The exact implementation-level cause was not established from the archived responses, which contain output only and no server code. The report therefore treats this as a likely missing-authorization weakness rather than a confirmed code defect.

## 5. Prerequisites and Attack Scenario

- **Access required:** None beyond network access, assuming the endpoints remain as captured.
- **Knowledge required:** The common administrative path pattern or an endpoint linked from an administrative page.
- **Conditions:** The handler returns data without validating a session or role.

An attacker enumerates programme-specific paths under the administrative directory. For each path that returns JSON, the attacker records the dataset and moves to the next. The structured format makes the records easy to parse, filter by course or location, and merge across endpoints. The attacker then uses the contact details and stated interests to craft admission-themed phishing or fraudulent offers attributed to the institution.

## 6. Steps to Reproduce

These steps reflect the historical verification method described in the original report.

1. Identify a programme-specific administrative endpoint path.
2. Request the endpoint directly with no session cookie or credentials.
3. Inspect the HTTP response status and content type.
4. Observe whether the body is a JSON object containing a `data` array.
5. Confirm whether the array includes applicant enquiry records.
6. Repeat for other programme-specific paths to determine the breadth of exposure.
7. Compare against expected secure behavior: HTTP 401 or 403 for unauthenticated requests, and role-limited data for authenticated users.

## 7. Proof of Concept

```http
GET /admin/<programme>/loadData.php HTTP/1.1
Host: target.example.com
User-Agent: Mozilla/5.0
Accept: application/json

HTTP/1.1 200 OK
Content-Type: application/json

{
  "data": [
    [
      1,
      "[REDACTED]",
      "[REDACTED]",
      "[REDACTED]",
      "<course>",
      "<city>",
      "",
      "",
      "<submission_date>"
    ]
  ]
}
```

Expected secure behavior:

```text
Unauthenticated request -> HTTP 401 or 403
Authenticated user       -> only records permitted by role
Response shape           -> only fields required by the interface
```

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Requested a programme-specific administrative endpoint via a public historical capture | HTTP 200 with a JSON body |
| E-02 | Inspected the JSON structure | The body contained a `data` array of enquiry records |
| E-03 | Requested additional programme-specific endpoints | Similar JSON datasets were returned for multiple programmes |
| E-04 | Checked the archived requests for session or credentials | No authentication requirement was reported for the captures |
| E-05 | Reviewed the record fields | Names, emails, mobile numbers, course, city/state, messages, and dates were present |
| E-06 | Assessed the data format | Structured JSON allowed automated parsing across endpoints |

## 9. Impact

- **Confidentiality:** High. Applicant names, contact details, educational interests, and enquiry content were exposed across several datasets.
- **Integrity:** None demonstrated. No modification was shown.
- **Availability:** None demonstrated.
- **Business impact:** The data supports targeted phishing, fraudulent admission offers, impersonation of institutional staff, and bulk collection of prospective-applicant records. The report does not claim that misuse occurred; these are potential consequences.

## 10. Severity Justification

The original report assigns **7.5 (High)** with the vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`.

- `AV:N` — endpoints are reachable over HTTP/HTTPS.
- `AC:L` — a direct request is sufficient.
- `PR:N` — access is assumed unauthenticated.
- `UI:N` — no victim interaction is required.
- `S:U` — impact stays within the affected application.
- `C:H` — substantial applicant records are disclosed.
- `I:N` / `A:N` — no modification or availability impact was demonstrated.

The score is conditional on the reported absence of authentication; it describes the historical finding and does not establish that the issue persists.

## 11. Remediation

1. **Immediate fix:** Enforce mandatory server-side authentication on every administrative data endpoint.
2. **Authorize per dataset:** Apply role-based authorization to each programme-specific handler.
3. **Block bypasses:** Ensure direct requests cannot skip the administrative authentication layer.
4. **Minimize fields:** Return only the fields the administrative interface requires, and mask contact data where full values are unnecessary.
5. **Constrain responses:** Add server-side pagination and response-size limits.
6. **Monitor:** Rate-limit and alert on unusual or sequential access patterns.
7. **Audit the surface:** Review all administrative endpoints for the same missing-authorization weakness.
8. **Assess notification duties:** Determine whether the historical exposure triggers applicant-data notification obligations.

```diff
- // handler returns data before checking the session
- $rows = $model->all();
- echo json_encode(['data' => $rows]);
+ // require an authenticated session with the correct role first
+ require_authenticated_session();
+ require_role('admin');
+ $rows = $model->paginate(50);
+ echo json_encode(['data' => $rows]);
```

## 12. Key Takeaways for Learners

- **Front-end hiding is not authorization.** The report explains why restricting the admin UI is irrelevant if the data handler is directly reachable.
- **One pattern implies many endpoints.** A shared naming scheme suggests the weakness affects a whole family of handlers, which broadens impact and remediation scope.
- **State the evidence limitation.** Noting that the archived output cannot prove the server-side cause keeps the root-cause wording appropriately cautious.
- **CVSS must be conditional when access is unverified.** The score is qualified rather than presented as a live, confirmed vulnerability.
- **Quantify without fingerprinting.** Describing approximate volumes preserves the impact argument while avoiding dataset-identifying numbers.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 (historical captures) |
| Reported | Not provided in the original report. |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-862: Missing Authorization — https://cwe.mitre.org/data/definitions/862.html
- CWE-200: Exposure of Sensitive Information to an Unauthorized Actor — https://cwe.mitre.org/data/definitions/200.html
- OWASP Top 10 2021 – A01:2021 Broken Access Control — https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- OWASP: Authorization Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
