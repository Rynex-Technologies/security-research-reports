<div align="center">

<img src="assets/banner.svg" alt="Security Research Reports" width="100%">

<br>

![Reports](https://img.shields.io/badge/Reports-54-00E5FF?style=for-the-badge&labelColor=0B1220)
![Web](https://img.shields.io/badge/Web_Application-18-00B4FF?style=for-the-badge&labelColor=0B1220)
![Source Code](https://img.shields.io/badge/Source_Code-35-0077FF?style=for-the-badge&labelColor=0B1220)
![Mobile](https://img.shields.io/badge/Mobile_Application-1-7DF9FF?style=for-the-badge&labelColor=0B1220)
![Format](https://img.shields.io/badge/Format-Markdown_%2B_PDF-A78BFA?style=for-the-badge&labelColor=0B1220)
![Sanitized](https://img.shields.io/badge/Status-Fully_Sanitized-3DDC97?style=for-the-badge&labelColor=0B1220)
![License](https://img.shields.io/badge/License-MIT-FFD23F?style=for-the-badge&labelColor=0B1220)

<br>

**A curated, fully anonymized library of real-world vulnerability reports.**
**Read them to learn how professional security findings are discovered, proven, and written up.**

<br>

[About](#about) &nbsp;|&nbsp;
[Structure](#repository-structure) &nbsp;|&nbsp;
[Report Anatomy](#anatomy-of-a-report) &nbsp;|&nbsp;
[Catalogue](#report-catalogue) &nbsp;|&nbsp;
[Templates](#templates) &nbsp;|&nbsp;
[How to Learn](#how-to-use-this-repository) &nbsp;|&nbsp;
[Ethics](#sanitization-and-ethics) &nbsp;|&nbsp;
[Contributing](#contributing) &nbsp;|&nbsp;
[Contributors](#contributors)

</div>

<img src="assets/divider.svg" alt="" width="100%">

<div align="center">
<img src="assets/stats.svg" alt="Repository statistics" width="100%">
</div>

<img src="assets/divider.svg" alt="" width="100%">

## About

Writing a good vulnerability report is a skill of its own. Finding the bug is only half of the job: the other half is explaining the root cause clearly, proving impact without overstating it, and giving the reader a fix they can act on.

This repository is a study collection built from real bug bounty and security research work done by the **Rynex Security** team. Every report has been rewritten and stripped of anything that could identify the original target, so you can focus on **how the report is built** rather than who it was written for.

| | |
|---|---|
| **Goal** | Teach what a professional security report looks like, section by section |
| **Scope** | Web application, source code review, and mobile application reports |
| **Formats** | Markdown reports (text-only evidence) and PDF reports (formal documents) |
| **Audience** | Bug bounty hunters, pentesters, students, and teams building their own reporting standard |

<img src="assets/divider.svg" alt="" width="100%">

## Repository Structure

```text
security-research-reports/
├── README.md
├── CONTRIBUTING.md                 # how to add or improve a report
├── LICENSE
├── templates/                      # Markdown and PDF report templates
├── web-application/                # 3 Markdown + 15 PDF reports
├── source-code/                    # 32 Markdown + 3 PDF reports
├── mobile-application/             # 1 PDF report
└── assets/                         # banner, dividers and logo used by this README
```

| Folder | Markdown | PDF | Total | What you will find |
|---|---:|---:|---:|---|
| [`web-application/`](web-application/) | 3 | 15 | **18** | Misconfiguration, access control, exposure, injection, authentication |
| [`source-code/`](source-code/) | 32 | 3 | **35** | Injection, symlinks and temp files, TLS, credentials, sandbox escapes, DoS |
| [`mobile-application/`](mobile-application/) | 0 | 1 | **1** | Mobile application findings |
| | **35** | **19** | **54** | |

<img src="assets/divider.svg" alt="" width="100%">

## Anatomy of a Report

Every **Markdown report** follows the **same 14 sections in the same order**. Once you know the layout, you can read any report quickly, and you can reuse the structure for your own submissions. The **PDF reports** are formal documents with the same building blocks: summary, description, evidence, impact, severity, and remediation.

| # | Section | What it answers |
|---|---|---|
| 1 | **Executive Summary** | What was found and why a non-technical reader should care |
| 2 | **Vulnerability Description** | What the flaw is and why it exists |
| 3 | **Affected Component** | Where it lives, described generically |
| 4 | **Root Cause Analysis** | The underlying defect, with a trimmed code snippet for source reviews |
| 5 | **Prerequisites and Attack Scenario** | Who can exploit it and under what conditions |
| 6 | **Steps to Reproduce** | A minimal, numbered, repeatable path |
| 7 | **Proof of Concept** | Redacted requests, commands, or code that demonstrate the issue |
| 8 | **Evidence** | Observations written as text, in an ID-based table |
| 9 | **Impact** | Confidentiality, integrity, availability, and business impact |
| 10 | **Severity Justification** | Why the CVSS metrics were chosen |
| 11 | **Remediation** | Immediate and long-term fixes, often as a diff |
| 12 | **Key Takeaways for Learners** | The lesson this report teaches |
| 13 | **Timeline** | Relative days only, never real dates |
| 14 | **References** | Generic public references such as CWE and OWASP |

Each Markdown report also opens with a metadata table: Report ID, category, severity, CVSS v3.1 vector, CWE, OWASP mapping, affected component, and status.

```mermaid
%%{init: {'theme':'base','themeVariables':{'primaryColor':'#0B1530','primaryTextColor':'#E6F7FF','primaryBorderColor':'#00E5FF','lineColor':'#00B4FF','secondaryColor':'#0B1530','tertiaryColor':'#060B16','fontFamily':'Segoe UI, Arial, sans-serif'}}}%%
flowchart LR
    A([Discover]) --> B([Validate])
    B --> C([Document])
    C --> D([Sanitize])
    D --> E([Peer review])
    E --> F([Publish])
```

<img src="assets/divider.svg" alt="" width="100%">

## Report Catalogue

```mermaid
%%{init: {'theme':'base','themeVariables':{'pie1':'#00B4FF','pie2':'#0077FF','pie3':'#7DF9FF','pieTitleTextColor':'#00B4FF','pieSectionTextColor':'#061018','pieLegendTextColor':'#9DB4D6','pieStrokeColor':'#060B16','pieOuterStrokeColor':'#060B16'}}}%%
pie showData title Reports by category
    "Web application" : 18
    "Source code review" : 35
    "Mobile application" : 1
```

### Markdown reports

Open any group below to see its reports.

<details>
<summary><b>Web Application</b> &nbsp;(3 reports)</summary>

<br>

| Report | Focus |
|---|---|
| [Exposed Environment File Discloses Credentials](web-application/exposed-env-file-discloses-credentials.md) | Information disclosure |
| [Public Spreadsheet Exports Expose Applicant PII](web-application/public-spreadsheet-exports-expose-applicant-pii.md) | Broken access control |
| [Unauthenticated Administrative JSON Endpoints](web-application/unauthenticated-admin-json-endpoints.md) | Missing authentication |

</details>

<details>
<summary><b>Source Code: Symlink and Path Handling</b> &nbsp;(8 reports)</summary>

<br>

| Report | Focus |
|---|---|
| [PID Record Writer Follows Symlink in Temp File](source-code/pid-record-writer-symlink-following-temp-file.md) | Insecure temp file |
| [Predictable Lock File Followed Through Symlink](source-code/predictable-lock-file-symlink-following.md) | Symlink following |
| [Predictable Log Path Followed Through Symlink](source-code/predictable-log-path-symlink-following.md) | Symlink following |
| [Symlink Followed at Predictable Update-State Temp Path](source-code/symlink-followed-at-predictable-update-state-temp-path.md) | Arbitrary file overwrite |
| [Symlink Following in Auth Record Temp Writer](source-code/symlink-following-auth-record-temp-writer.md) | Insecure temp file |
| [Tracked Symlink Writes Outside the Worktree](source-code/tracked-symlink-write-outside-worktree.md) | Arbitrary file write |
| [Path Traversal in Multi-Process Model Save](source-code/path-traversal-in-multi-process-model-save.md) | Path traversal |
| [Shared Kubeconfig Context Overwrite](source-code/shared-kubeconfig-context-overwrite.md) | Unauthorized configuration change |

</details>

<details>
<summary><b>Source Code: Injection and Code Generation</b> &nbsp;(8 reports)</summary>

<br>

| Report | Focus |
|---|---|
| [Hex Literal Code Generation Injection](source-code/ada-hex-literal-codegen-injection.md) | Code injection |
| [C Include Injection via ASN.1 Filename](source-code/c-include-injection-via-asn1-filename.md) | Code injection |
| [C Source Injection via String Literals](source-code/c-source-injection-via-string-literals.md) | Code injection |
| [Comment Injection via Unicode Line Separators](source-code/comment-injection-via-unicode-line-separators.md) | Code injection |
| [Shell Injection via Model Filename in Makefile](source-code/shell-injection-via-model-filename-in-makefile.md) | Command injection |
| [Argument Injection in CLI Environment Name](source-code/argument-injection-in-cli-environment-name.md) | Argument injection |
| [Command Injection in Backup and Restore Cmdlets](source-code/command-injection-in-backup-restore-cmdlets.md) | Command injection |
| [Option Injection from Sibling Config File](source-code/option-injection-from-sibling-config-file.md) | Option injection |

</details>

<details>
<summary><b>Source Code: Credentials and TLS</b> &nbsp;(8 reports)</summary>

<br>

| Report | Focus |
|---|---|
| [Auth Token Logged in Cleartext at Info Level](source-code/auth-token-logged-in-cleartext-at-info-level.md) | Sensitive data in logs |
| [Backup Extraction Writes Plaintext Credentials](source-code/backup-extraction-plaintext-credentials.md) | Cleartext storage |
| [Credential Leak in URL Masking](source-code/credential-leak-in-url-masking.md) | Credential exposure |
| [Digest Auth Credentials Leak on Cross-Origin Redirect](source-code/digest-auth-credentials-leak-on-cross-origin-redirect.md) | Credential exposure |
| [Module-Global TLS Validation Bypass](source-code/module-global-tls-validation-bypass.md) | Improper certificate validation |
| [TLS Verification Disabled for Proxy and Console](source-code/tls-verification-disabled-proxy-console.md) | Improper certificate validation |
| [Token-Bearing Referer Written to Server Log](source-code/token-bearing-referer-written-to-server-log.md) | Sensitive data in logs |
| [Session Replay Leaks Hidden Input Values](source-code/session-replay-leaks-hidden-input-values.md) | Sensitive data capture |

</details>

<details>
<summary><b>Source Code: Client-Side, Sandbox and DoS</b> &nbsp;(8 reports)</summary>

<br>

| Report | Focus |
|---|---|
| [Hyperlink Scheme Gate HTML Injection](source-code/hyperlink-scheme-gate-html-injection.md) | HTML injection |
| [OIDC Login State Parameter Forced Same-Origin POST](source-code/oidc-login-state-parameter-forced-same-origin-post.md) | Unvalidated input |
| [Unsanitized Markdown HTML in Schema Rendering](source-code/unsanitized-markdown-html-in-schema-rendering.md) | Cross-site scripting |
| [WebSocket Scan Subscription Missing Ownership Check](source-code/websocket-scan-subscription-missing-ownership-check.md) | Broken authorization |
| [Remote Script Bypasses Local File Origin Check](source-code/remote-script-bypasses-local-file-origin-check.md) | Sandbox escape |
| [Sandboxed Script Reads Local Files via Error String](source-code/sandboxed-script-reads-local-files-via-error-string.md) | Sandbox information leak |
| [Quadratic Regex DoS in Commit Message Parsing](source-code/quadratic-regex-dos-in-commit-message-parsing.md) | Denial of service |
| [Unbounded Recursion in Delta Object Resolution](source-code/unbounded-recursion-in-delta-object-resolution.md) | Denial of service |

</details>

### PDF reports

Formal report documents. GitHub previews a PDF when you open it, and you can download it from the file page.

| Folder | PDF reports | Browse |
|---|---:|---|
| Web application | 15 | [`web-application/`](web-application/) |
| Source code review | 3 | [`source-code/`](source-code/) |
| Mobile application | 1 | [`mobile-application/`](mobile-application/) |

<img src="assets/divider.svg" alt="" width="100%">

## Templates

Two ready-to-use templates live in [`templates/`](templates/). Pick the one that fits how the report will be shared.

| Template | Format | Use it for |
|---|---|---|
| [`report-template.md`](templates/report-template.md) | Markdown | A single finding written up in the 14-section layout, ready to add to this repository |
| [`vapt-engagement-report-template.pdf`](templates/vapt-engagement-report-template.pdf) | PDF | A full, client-style VAPT report: cover, scope, methodology, findings summary, detailed findings, conclusion |

<img src="assets/divider.svg" alt="" width="100%">

## How to Use This Repository

**If you are new to reporting**

1. Read the [Markdown template](templates/report-template.md) once to learn the 14 sections.
2. Open one web report and one source code report and compare how each section is written.
3. Pay attention to the **Key Takeaways for Learners** section at the end of each Markdown report.
4. Open a PDF report and the [PDF template](templates/vapt-engagement-report-template.pdf) to see how a finding looks inside a formal deliverable.

**If you already write reports**

- Use the catalogue to find the vulnerability class you are working on and compare how root cause, impact, and severity are justified.
- Borrow the evidence table pattern (E-01, E-02, ...) to present proof clearly.
- Check how the remediation section pairs an immediate fix with long-term hardening.

**If you lead a team**

- Adopt the templates as your internal standard so every report reads the same way.

<img src="assets/divider.svg" alt="" width="100%">

## Sanitization and Ethics

All content here is written for **education and professional development**.

- Targets, organizations, vendors, products, and people are **anonymized**.
- Domains, hostnames, IP addresses, and endpoints are replaced with placeholders.
- Real dates, version numbers, and exact record counts are removed.
- Credentials, tokens, keys, and personal data are replaced with `[REDACTED]`.
- Proof of concept code is minimal and illustrative, never a ready-to-use weapon.

> [!WARNING]
> Do not use the techniques described here against systems you do not own or do not have explicit written permission to test. Always follow the rules of the program or the scope of your engagement.

<img src="assets/divider.svg" alt="" width="100%">

## Contributing

Contributions are welcome, from new reports to wording fixes. The short version:

1. Fork or branch from `main`.
2. Copy a template from [`templates/`](templates/) and fill in every section.
3. Sanitize before you commit (see the checklist in [CONTRIBUTING.md](CONTRIBUTING.md)).
4. Name the file in lowercase with hyphens, for example `exposed-env-file-discloses-credentials.md`.
5. Open a pull request using a clear commit prefix such as `docs(web):`, `docs(src):`, or `docs(mobile):`.

Report IDs:

| Folder | Pattern |
|---|---|
| `web-application/` | `RPT-WEB-###` |
| `source-code/` | `RPT-SRC-###` |
| `mobile-application/` | `RPT-MOB-###` |

<img src="assets/divider.svg" alt="" width="100%">

## Roadmap

- [x] Web application reports
- [x] Source code review reports
- [x] PDF reports and PDF template
- [x] Mobile application reports (first report added)
- [ ] More mobile application reports (Android and iOS)
- [ ] Severity and CWE index across all reports
- [ ] CVSS and report-writing cheat sheet

<img src="assets/divider.svg" alt="" width="100%">

## Contributors

<div align="center">

<table>
  <tr>
    <td align="center" width="200">
      <a href="https://github.com/msaadraj">
        <img src="https://github.com/msaadraj.png?size=120" width="100" alt="Muhammad Saad"><br>
        <b>Muhammad Saad</b>
      </a><br>
      <sub>Maintainer and researcher</sub>
    </td>
    <td align="center" width="200">
      <a href="https://github.com/MuhammadZain2038">
        <img src="https://github.com/MuhammadZain2038.png?size=120" width="100" alt="Muhammad Zain"><br>
        <b>Muhammad Zain</b>
      </a><br>
      <sub>Contributor and moderator</sub>
    </td>
    <td align="center" width="200">
      <a href="https://github.com/ben-slates">
        <img src="https://github.com/ben-slates.png?size=120" width="100" alt="Benjamin Andrew Slates"><br>
        <b>Benjamin Andrew Slates</b>
      </a><br>
      <sub>Contributor</sub>
    </td>
    <td align="center" width="200">
      <a href="https://github.com/rynexsecurity">
        <img src="https://github.com/rynexsecurity.png?size=120" width="100" alt="Rynex Security"><br>
        <b>Rynex Security</b>
      </a><br>
      <sub>Organization</sub>
    </td>
  </tr>
</table>

Want to see your name here? Add a report or improve one and open a pull request.

</div>

<img src="assets/divider.svg" alt="" width="100%">

## Contact

| | |
|---|---|
| **Website** | [rynexsecurity.com](https://rynexsecurity.com) |
| **Email** | info@rynexsecurity.com |
| **Based in** | Pakistan |

Found a mistake, or something in a report that still looks identifying? Please open an issue or email us so it can be fixed quickly.

## License

Released under the [MIT License](LICENSE).

<br>

<img src="assets/footer.svg" alt="Hack ethically. Report responsibly." width="100%">
