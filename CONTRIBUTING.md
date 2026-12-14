<div align="center">

# Contributing to Security Research Reports

**Help us build the clearest library of professional, anonymized vulnerability reports.**

</div>

<img src="assets/divider.svg" alt="" width="100%">

Thank you for wanting to contribute. This repository only works if every report is **consistent, accurate, and safe to share**, so this guide is strict on purpose. Read it once before you open your first pull request.

## Table of Contents

- [Ways to Contribute](#ways-to-contribute)
- [Ground Rules](#ground-rules)
- [Contribution Workflow](#contribution-workflow)
- [Writing a Report](#writing-a-report)
- [Naming and IDs](#naming-and-ids)
- [Sanitization Checklist](#sanitization-checklist)
- [Style Guide](#style-guide)
- [Pull Request Checklist](#pull-request-checklist)
- [Review Process](#review-process)
- [What We Will Not Accept](#what-we-will-not-accept)
- [Licensing and Contact](#licensing-and-contact)

<img src="assets/divider.svg" alt="" width="100%">

## Ways to Contribute

| Type | Examples |
|---|---|
| **New report** | A sanitized web application or source code review finding written with the template |
| **Improve a report** | Clearer root cause, better remediation, corrected CVSS vector, fixed typos |
| **Sanitization fix** | You spotted something that could still identify a target, person, or program |
| **Template and docs** | Improvements to the template, README, or this guide |
| **Index and tooling** | Severity index, CWE mapping, scripts that validate report structure |

If you are unsure whether something fits, open an issue first and describe the idea.

## Ground Rules

1. **Education first.** Reports exist to teach how a professional finding is written, not to expose anyone.
2. **Nothing identifying, ever.** No real organizations, products, domains, people, dates, programs, or report IDs.
3. **Nothing sensitive, ever.** No credentials, tokens, keys, personal data, or working exploit chains.
4. **Only write what is true.** Do not invent technical detail, evidence, or impact that the original work did not support.
5. **Responsible disclosure.** Only contribute findings that are fixed, publicly disclosed, or that you have explicit permission to share. If you are unsure, ask a maintainer before opening a pull request.
6. **Be respectful.** Review comments should be specific, kind, and about the work.

<img src="assets/divider.svg" alt="" width="100%">

## Contribution Workflow

1. **Branch** from an up-to-date `main`:

   ```bash
   git checkout main && git pull
   git checkout -b reports/<short-topic>
   ```

   Branch prefixes: `reports/` for reports, `docs/` for documentation, `fix/` for corrections.

2. **Add or edit files** following the rules in this guide.
3. **Commit** with a clear prefix:

   | Prefix | Use for |
   |---|---|
   | `docs(web):` | Web application reports |
   | `docs(src):` | Source code review reports |
   | `docs:` | README, template, this guide |
   | `fix:` | Corrections to an existing report |
   | `chore:` | Housekeeping, indexes, tooling |

   Example: `docs(web): add exposed environment file report`

4. **Push** and **open a pull request** against `main`. Group related reports in one PR and keep it small enough to review (about 8 reports at most).
5. **Respond to review.** Push follow-up commits to the same branch.

> [!TIP]
> One report per commit makes review and history much easier.

<img src="assets/divider.svg" alt="" width="100%">

## Writing a Report

1. Copy [`templates/report-template.md`](templates/report-template.md).
2. Put it in `web-application/` or `source-code/`.
3. Fill in **every one of the 14 sections**, in order. If a section does not apply, keep the heading and write `Not applicable.`
4. If something is unknown, write `Not provided in the original report.` Never guess.

Quality bar for each section:

| Section | What good looks like |
|---|---|
| Executive Summary | 2 to 4 plain sentences a non-technical reader understands |
| Root Cause Analysis | Names the actual defect, not just the symptom |
| Steps to Reproduce | Minimal, numbered, uses placeholders only |
| Proof of Concept | Matches the method really used, redacted, no live targets |
| Evidence | Text only, ID-based table (E-01, E-02, ...), no exact counts |
| Severity Justification | Explains each CVSS metric chosen |
| Remediation | A short-term fix and a long-term fix, with a `diff` when useful |
| Key Takeaways | 3 to 5 bullets on what a learner gains from this report |

**No screenshots.** Express evidence as redacted HTTP requests and responses, command output, short code excerpts, and evidence tables. Mermaid diagrams are welcome for attack flows.

If you add an illustrative code example that did **not** come from the original work, label it directly above the block:

```text
Illustrative example (not from the affected system):
```

<img src="assets/divider.svg" alt="" width="100%">

## Naming and IDs

**File names**

- Lowercase, words separated by hyphens, ASCII only, `.md` extension, 60 characters at most.
- Describe the **vulnerability class and context**, never a product, company, or person.
- Good: `symlink-following-in-temp-file-writer.md`, `unauthenticated-admin-json-endpoints.md`
- Bad: anything containing a real product name, domain, version number, or person name.

**Report IDs**

| Folder | Pattern | Example |
|---|---|---|
| `web-application/` | `RPT-WEB-###` | `RPT-WEB-004` |
| `source-code/` | `RPT-SRC-###` | `RPT-SRC-033` |

Take the next free number. Do not reuse or renumber existing IDs.

**Metadata values**

| Field | Allowed values |
|---|---|
| Severity | Critical, High, Medium, Low |
| CVSS | CVSS v3.1 score and full vector; the score must match the vector |
| Status | Fixed, Reported, Disclosed |
| Timeline | Relative days only (`Day 0`, `Day 14`), never real dates |

<img src="assets/divider.svg" alt="" width="100%">

## Sanitization Checklist

Check **every item** before you open a pull request. This is the most important part of this guide.

**Remove or replace**

- [ ] Organization, client, vendor, university, and team names
- [ ] Product, tool, library, and project names that identify the real target
- [ ] Domains, subdomains, hostnames, URLs, IP addresses, ports (use `target.example.com`, `203.0.113.10`, `<PORT>`)
- [ ] Real file paths, package, class, function, and variable names that identify the project (rename them but keep the bug logic intact)
- [ ] Dates, timestamps, version numbers, and build numbers tied to the target
- [ ] Bug bounty platform names, program names, report or ticket IDs, bounty amounts, triager names
- [ ] CVE or advisory IDs and links that point to a specific product
- [ ] Researcher names, handles, and signatures
- [ ] Credentials, API keys, tokens, cookies, JWTs, private keys, certificates, encryption keys, connection strings
- [ ] Personal data values (names, emails, phone numbers, ID numbers, addresses); keep field names only
- [ ] Exact record counts, row counts, and sizes that could fingerprint a dataset
- [ ] Image syntax, screenshot references, and evidence file or folder names
- [ ] Sector or institution-type wording where it is not needed to understand the bug

**Verify with search**

Run a case-insensitive search on your new file for every identifying term from the original work (organization, product, domain, handle) and for secret-like patterns:

```bash
# replace the terms with the identifiers from the ORIGINAL work (do not commit this command with real names)
grep -niE "<org>|<product>|<domain>|<handle>" your-report.md

grep -niE "password|secret|token|api[_-]?key|BEGIN .* KEY" your-report.md
grep -nE "([0-9]{1,3}\.){3}[0-9]{1,3}" your-report.md
grep -nE "!\[|<img" your-report.md
```

Anything the search returns must be either removed or clearly a placeholder.

> [!IMPORTANT]
> Check commit history and file metadata too. A secret removed in a later commit is still in the history. If you committed something sensitive by mistake, tell a maintainer **immediately** so the history can be cleaned.

<img src="assets/divider.svg" alt="" width="100%">

## Style Guide

- **Tone:** neutral, professional, technical. No boasting, no blame.
- **Language:** clear English, active voice, short sentences.
- **Headings:** use the template headings exactly, same wording and order.
- **Code fences:** always add a language (`http`, `bash`, `text`, `diff`, `python`, ...).
- **Placeholders:** `[REDACTED]`, `<TARGET_HOST>`, `target.example.com`, `203.0.113.10`.
- **Tables:** use them for metadata and evidence, keep cells short.
- **Diagrams:** Mermaid only, generic labels.
- **Links:** only generic public references (CWE, OWASP, RFCs, standards).

<img src="assets/divider.svg" alt="" width="100%">

## Pull Request Checklist

Copy this into your pull request description and tick every box.

```markdown
- [ ] Uses `templates/report-template.md` with all 14 sections in order
- [ ] File name follows the naming rules and the Report ID is the next free number
- [ ] Sanitization checklist completed and verified with search
- [ ] No screenshots, images, or references to evidence files
- [ ] Proof of concept matches the method actually used and is minimal
- [ ] No invented facts; unknowns are marked "Not provided in the original report."
- [ ] CVSS score matches its vector and severity is justified
- [ ] Illustrative code (if any) is labeled as such
- [ ] The finding is fixed, disclosed, or I have permission to share it
- [ ] README catalogue and counts updated (maintainers can help)
```

<img src="assets/divider.svg" alt="" width="100%">

## Review Process

1. A maintainer reviews every pull request, first for **safety** (sanitization), then for **accuracy**, then for **clarity and style**.
2. At least one maintainer approval is required before merging.
3. Maintainers may ask for changes or remove content that still looks identifying, even after merge.
4. Once merged, the report is added to the README catalogue and the contributors list.

## What We Will Not Accept

- Reports on active, unpatched issues without permission to share them
- Content that names or targets a real organization, product, or person
- Working exploits, weaponized payloads, or attack tooling
- Real credentials, personal data, or anything copied from a live system
- Content you do not have the right to share
- Reports with invented evidence or unverifiable claims
- Offensive, discriminatory, or harassing content

## Licensing and Contact

By contributing, you agree that your contribution is released under the repository's [MIT License](LICENSE).

Questions, or something that still looks identifying? Open an issue or email **info@rynexsecurity.com**.

<br>

<img src="assets/footer.svg" alt="Hack ethically. Report responsibly." width="100%">
