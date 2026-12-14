# Publicly Exposed Environment File Discloses Database Credentials and Application Key

| Field | Details |
|---|---|
| **Report ID** | RPT-WEB-002 |
| **Category** | Web Application |
| **Severity** | Medium |
| **CVSS v3.1** | 5.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`) |
| **CWE** | CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory |
| **OWASP** | A05:2021 – Security Misconfiguration |
| **Affected Component** | Web root of a production web application serving a framework environment file |
| **Status** | Disclosed |

---

## 1. Executive Summary

A production environment configuration file was publicly accessible without authentication on the target web application and was preserved in a public web archive. The file exposed the application encryption key, database host, database name, database username, database password in plaintext, and a production debug setting. Exposure of these secrets could compromise encrypted application data and, if still valid, the database itself.

## 2. Vulnerability Description

The web server returned the application's environment configuration file when it was requested directly at the site root. The response had status `200 OK` with `Content-Type: text/plain`, so the file was served as a static resource rather than handled by the application.

The file contained framework-level configuration: an application encryption key, a production database connection block with plaintext credentials, a production environment marker, and debug mode enabled. Because the file sat inside the publicly served document root, no authentication was involved in retrieving it.

The historical response is the basis of this finding. A later non-invasive assessment of the same hostnames found the application serving a placeholder page and the environment path returning `404`, with the historical database hostname no longer resolving. That follow-up shows the historical disclosure but does not establish whether the credentials remain valid.

## 3. Affected Component

- Application / module: Production web application deployment
- Endpoint or file: `/.env` (placeholder environment configuration file)
- Version: `Not disclosed`

## 4. Root Cause Analysis

The underlying cause is a deployment misconfiguration: the environment configuration file was placed inside the web server's document root, where static file serving exposes it to any client. Framework environment files are intended to live outside the public directory and to be read only by the application process.

Two supporting conditions made the exposure worse: the file stored the database password in plaintext, and the application ran with debug mode enabled in production, which can leak internal details through error output.

No application source code was available in the original report, and the exact framework version was not disclosed.

## 5. Prerequisites and Attack Scenario

- **Access required:** None. Only outbound access to the target host.
- **Knowledge required:** The conventional location of the environment file, which is a standard, well-known path.
- **Conditions:** The environment file is present in the document root and the web server serves dotfiles.

An attacker requests the environment path directly. If the server returns the file, the attacker reads the application key and database credentials, then uses them according to the application's design: decrypting protected data with the application key, or connecting to the database if the host is reachable and the account still exists. The attacker may also probe error responses while debug mode is enabled to learn more about the deployment. In this case, the original report did not test the credentials, so validity was not established.

## 6. Steps to Reproduce

These steps follow the historical method used in the original report.

1. Request the environment configuration path on the target host.
2. Observe that the server returns HTTP `200 OK` with a text content type rather than redirecting or denying access.
3. Inspect the response and confirm the presence of framework configuration variable names.
4. Confirm that secret-bearing variables are populated, without retaining their values.
5. Corroborate the archived response against the web archive's capture index.
6. In a separate follow-up, request the same path and common configuration variants to determine current status.

## 7. Proof of Concept

```http
GET /.env HTTP/1.1
Host: target.example.com
User-Agent: Mozilla/5.0
Accept: */*

HTTP/1.1 200 OK
Content-Type: text/plain

APP_ENV=production
APP_DEBUG=true
APP_KEY=[REDACTED]
DB_HOST=[REDACTED]
DB_DATABASE=[REDACTED]
DB_USERNAME=[REDACTED]
DB_PASSWORD=[REDACTED]
```

```text
# Follow-up observation against the same host (non-invasive)
GET /.env                  -> HTTP 404
GET /.env.example          -> HTTP 404
Historical DB host lookup  -> no result (NXDOMAIN)
```

The original report recorded the archived response's digest and matched it against the archive's capture record; the digest and capture identifiers are omitted here.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Requested the environment file path via a public historical capture | The archived response returned HTTP 200 with a text content type |
| E-02 | Inspected the archived body | It contained an application key, database connection settings, and debug configuration |
| E-03 | Checked the archive capture metadata | The archived response matched the archive's recorded digest |
| E-04 | Requested the path during a later non-invasive assessment | The response was HTTP 404 |
| E-05 | Requested common environment file variants | Variants also returned HTTP 404 |
| E-06 | Resolved the historical database hostname | It returned NXDOMAIN |

## 9. Impact

- **Confidentiality:** Medium. Application and database secrets were disclosed, though the data they protect was not directly retrieved.
- **Integrity:** Potential. If the application key or database credentials remained valid, an attacker could alter or decrypt protected data; this was not demonstrated.
- **Availability:** None demonstrated.
- **Business impact:** A leaked application key can undermine encrypted data and sessions, and leaked database credentials can lead to data breach if still valid. The original report treats these as potential consequences, not confirmed exploitation.

## 10. Severity Justification

The original report assigns **5.3 (Medium)** with the vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`.

- `AV:N`, `AC:L`, `PR:N`, `UI:N` — the file was directly reachable over the network without credentials or interaction.
- `S:U` — impact stays within the affected application.
- `C:L` — secrets were disclosed, but the protected data and database were not accessed.
- `I:N`, `A:N` — no modification or availability impact was demonstrated.

The score is consistent with the described disclosure; the follow-up `404` and unresolvable host further limit demonstrated impact but do not change the historical rating.

## 11. Remediation

1. **Immediate fix:** Move the environment file outside the document root and confirm the web server does not serve dotfiles.
2. **Rotate secrets:** Rotate the database password and the application encryption key; invalidate sessions and re-encrypt data as required after key rotation.
3. **Remove the account if unused:** Verify whether the historical database account still exists and revoke it when unnecessary.
4. **Disable production debug.** Set debug mode off in production and return generic error pages.
5. **Review logs.** Examine retained database and application logs for suspicious activity during the exposure window.
6. **Prevent recurrence.** Add deployment checks that block `.env` files and other configuration artifacts from the public directory.

```diff
- docroot/
-   .env                  # served publicly as text/plain
+ docroot/
+   index.php
+ app/
+   .env                  # outside the docroot, readable only by the app
```

## 12. Key Takeaways for Learners

- **Configuration files are a classic public-root mistake.** The highest-value finding here came from requesting one well-known path.
- **Separate confirmed disclosure from unverified exploitation.** The report explicitly notes that credentials were not tested, which keeps the impact claim honest.
- **Follow-up matters.** A later `404` and an unresolvable database host help the reader judge current risk without erasing the historical finding.
- **Keep the vendor out of the title.** Describing "an environment file" rather than a named framework keeps the case study generic while preserving the technical lesson.
- **Remediation has two halves.** Fix the placement and rotate the secrets; either alone leaves residual risk.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 (historical capture identified) |
| Reported | Not provided in the original report. |
| Fixed | Not provided in the original report. (Follow-up showed HTTP 404) |

## 14. References

- CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory — https://cwe.mitre.org/data/definitions/538.html
- CWE-798: Use of Hard-coded Credentials — https://cwe.mitre.org/data/definitions/798.html
- OWASP Top 10 2021 – A05:2021 Security Misconfiguration — https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
- OWASP: Secrets Management Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
