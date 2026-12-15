# Contributing to Security Research Reports

Thank you for wanting to contribute. This repository only works if every report is **consistent, accurate, and safe to share**, so this guide is strict on purpose. Read it once before you open your first pull request.

## Table of Contents

- [Ways to Contribute](#ways-to-contribute)
- [Ground Rules](#ground-rules)
- [Roles](#roles)
- [Contribution Workflow](#contribution-workflow)
- [Where Reports Go](#where-reports-go)
- [Writing a Markdown Report](#writing-a-markdown-report)
- [Contributing a PDF Report](#contributing-a-pdf-report)
- [Naming and IDs](#naming-and-ids)
- [Sanitization Checklist](#sanitization-checklist)
- [Validate Before You Push](#validate-before-you-push)
- [Style Guide](#style-guide)
- [Updating the README](#updating-the-readme)
- [Pull Request Checklist](#pull-request-checklist)
- [Review Process](#review-process)
- [Reporting a Sanitization Problem](#reporting-a-sanitization-problem)
- [What We Will Not Accept](#what-we-will-not-accept)
- [Code of Conduct](#code-of-conduct)
- [Licensing and Contact](#licensing-and-contact)

## Ways to Contribute

| Type | Examples |
|---|---|
| **New report** | A sanitized web application, source code review, or mobile application finding, as Markdown or PDF |
| **Improve a report** | Clearer root cause, better remediation, corrected CVSS vector, fixed typos |
| **Sanitization fix** | You spotted something that could still identify a target, person, or program |
| **Templates and docs** | Improvements to the templates, README, or this guide |
| **Index and tooling** | Severity index, CWE mapping, scripts that validate report structure |

If you are unsure whether something fits, open an issue first and describe the idea.

## Ground Rules

1. **Education first.** Reports exist to teach how a professional finding is written, not to expose anyone.
2. **Nothing identifying, ever.** No real organizations, products, domains, people, dates, programs, or report IDs.
3. **Nothing sensitive, ever.** No credentials, tokens, keys, personal data, or working exploit chains.
4. **Only write what is true.** Do not invent technical detail, evidence, or impact that the original work did not support.
5. **Responsible disclosure.** Only contribute findings that are fixed, publicly disclosed, or that you have explicit permission to share. If you are unsure, ask a maintainer before opening a pull request.
6. **Be respectful.** Review comments should be specific, kind, and about the work.

## Roles

| Role | What they do |
|---|---|
| **Maintainers** | Own the repository, approve and merge pull requests, manage access and settings |
| **Moderators** | Review contributions for safety and quality, help contributors, keep discussions on track |
| **Contributors** | Add or improve reports, templates, and documentation through pull requests |

Nobody pushes directly to `main`. Every change goes through a pull request.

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
   | `docs(mobile):` | Mobile application reports |
   | `docs:` | README, templates, this guide |
   | `fix:` | Corrections to an existing report |
   | `chore:` | Housekeeping, indexes, tooling |

   Example: `docs(web): add exposed environment file report`

4. **Push** and **open a pull request** against `main`. Group related reports in one PR and keep it small enough to review (about 8 reports at most).
5. **Respond to review.** Push follow-up commits to the same branch.

> [!TIP]
> One report per commit makes review and history much easier.

## Where Reports Go

| Folder | What belongs here | Report ID |
|---|---|---|
| `web-application/` | Web application findings | `RPT-WEB-###` |
| `source-code/` | Source code review findings | `RPT-SRC-###` |
| `mobile-application/` | Mobile application findings (Android and iOS) | `RPT-MOB-###` |
| `templates/` | Report templates only, not finished reports | none |

Both Markdown (`.md`) and PDF (`.pdf`) reports are accepted in the three report folders.

## Writing a Markdown Report

1. Copy [`templates/report-template.md`](templates/report-template.md).
2. Put it in the correct folder from the table above.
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

**No screenshots in Markdown reports.** Express evidence as redacted HTTP requests and responses, command output, short code excerpts, and evidence tables. Mermaid diagrams are welcome for attack flows.

If you add an illustrative code example that did **not** come from the original work, label it directly above the block:

```text
Illustrative example (not from the affected system):
```

## Contributing a PDF Report

PDF reports are formal documents. Use [`templates/vapt-engagement-report-template.pdf`](templates/vapt-engagement-report-template.pdf) as the reference for layout and structure.

**Content**

- Same sanitization rules as Markdown reports (see the checklist below). A PDF is not exempt.
- Findings need a severity, CVSS v3.1 score with vector, description, business impact, evidence, and recommendation.
- Number figures sequentially and give every figure a caption that matches its content.
- Use placeholders for assets and contacts (`target.example.com`, `203.0.113.10`, `Company Name`). Do not include personal phone numbers or personal email addresses.

**Screenshots (PDF only)**

- Blur or cover URLs, hostnames, IP addresses, usernames, emails, tokens, cookies, and personal data **inside the image itself**.
- Re-export the image after redacting so the original pixels are not recoverable. Do not rely on a removable overlay.
- Prefer a redacted text block over a screenshot when the evidence is text.

**File and metadata**

- Name the file by the same rules as Markdown reports, with a `.pdf` extension.
- Keep it under about 10 MB.
- Remove metadata before committing. It often contains author names, company names, and local file paths:

  ```bash
  exiftool -all= -overwrite_original your-report.pdf
  exiftool your-report.pdf      # confirm Author, Creator, Producer, and Title are clean
  ```

- Export from the source document to PDF, do not commit the editable source (`.docx`) of unsanitized work.

## Naming and IDs

**File names**

- Lowercase, words separated by hyphens, ASCII only, `.md` or `.pdf` extension, 60 characters at most.
- Describe the **vulnerability class and context**, never a product, company, or person.
- Good: `symlink-following-in-temp-file-writer.md`, `unauthenticated-admin-json-endpoints.md`
- Bad: anything containing a real product name, domain, version number, or person name.

**Report IDs**

| Folder | Pattern | Example |
|---|---|---|
| `web-application/` | `RPT-WEB-###` | `RPT-WEB-019` |
| `source-code/` | `RPT-SRC-###` | `RPT-SRC-036` |
| `mobile-application/` | `RPT-MOB-###` | `RPT-MOB-002` |

Take the next free number for that category. Do not reuse or renumber existing IDs. If you are unsure which number is free, ask a maintainer.

**Metadata values**

| Field | Allowed values |
|---|---|
| Severity | Critical, High, Medium, Low (Informational for PDF reports) |
| CVSS | CVSS v3.1 score and full vector; the score must match the vector |
| Status | Fixed, Reported, Disclosed |
| Timeline | Relative days only (`Day 0`, `Day 14`), never real dates |

## Sanitization Checklist

Check **every item** before you open a pull request. This is the most important part of this guide.

**Remove or replace**

- [ ] Organization, client, vendor, university, and team names
- [ ] Product, tool, library, and project names that identify the real target
- [ ] Domains, subdomains, hostnames, URLs, IP addresses, ports (use `target.example.com`, `203.0.113.10`, `<PORT>`)
- [ ] Real file paths, package, class, function, and variable names that identify the project (rename them but keep the bug logic intact)
- [ ] Application and package identifiers for mobile apps (bundle IDs, package names, app store links)
- [ ] Dates, timestamps, version numbers, and build numbers tied to the target
- [ ] Bug bounty platform names, program names, report or ticket IDs, bounty amounts, triager names
- [ ] CVE or advisory IDs and links that point to a specific product
- [ ] Researcher names, handles, and signatures
- [ ] Credentials, API keys, tokens, cookies, JWTs, private keys, certificates, encryption keys, connection strings
- [ ] Personal data values (names, emails, phone numbers, ID numbers, addresses); keep field names only
- [ ] Exact record counts, row counts, and sizes that could fingerprint a dataset
- [ ] Evidence file or folder names and references to attachments that are not in the repository
- [ ] Sector or institution-type wording where it is not needed to understand the bug
- [ ] Document metadata (PDF author, company, file paths) and image metadata (EXIF)

**Verify with search**

Run a case-insensitive search on your new Markdown file for every identifying term from the original work (organization, product, domain, handle) and for secret-like patterns:

```bash
# replace the terms with the identifiers from the ORIGINAL work (do not commit this command with real names)
grep -niE "<org>|<product>|<domain>|<handle>" your-report.md

grep -niE "password|secret|token|api[_-]?key|BEGIN .* KEY" your-report.md
grep -nE "([0-9]{1,3}\.){3}[0-9]{1,3}" your-report.md
grep -nE "!\[|<img" your-report.md
```

For a PDF, extract its text and run the same searches:

```bash
pdftotext your-report.pdf - | grep -niE "<org>|<product>|<domain>|<handle>|password|secret|token|api[_-]?key"
```

Anything the search returns must be either removed or clearly a placeholder.

> [!IMPORTANT]
> Check commit history and file metadata too. A secret removed in a later commit is still in the history. If you committed something sensitive by mistake, tell a maintainer **immediately** so the history can be cleaned.

## Validate Before You Push

A quick structure check for Markdown reports. Each report should have exactly 14 numbered sections:

```bash
for f in web-application/*.md source-code/*.md mobile-application/*.md; do
  [ -e "$f" ] || continue
  n=$(grep -cE '^## [0-9]+\. ' "$f")
  [ "$n" -eq 14 ] || echo "CHECK: $f has $n numbered sections (expected 14)"
done
```

Also confirm that only the files you meant to add are staged:

```bash
git status --short
git diff --cached --stat
```

## Style Guide

- **Tone:** neutral, professional, technical. No boasting, no blame.
- **Language:** clear English, active voice, short sentences.
- **Headings:** use the template headings exactly, same wording and order.
- **Code fences:** always add a language (`http`, `bash`, `text`, `diff`, `python`, ...).
- **Placeholders:** `[REDACTED]`, `<TARGET_HOST>`, `target.example.com`, `203.0.113.10`.
- **Tables:** use them for metadata and evidence, keep cells short.
- **Diagrams:** Mermaid only, generic labels.
- **Links:** only generic public references (CWE, OWASP, RFCs, standards).

## Updating the README

The README shows counts and a catalogue, so it must change when reports are added. Maintainers can do this for you, but if you do it yourself:

- **Report count badge** and the **Repository Structure** table (Markdown, PDF, and total per folder).
- **Catalogue:** add each new Markdown report to the matching group (or create a new group) with a link and a short focus label. PDF reports only change the counts.
- **Roadmap:** tick items that your contribution completes.
- **Contributors:** add yourself with your GitHub username and role.

## Pull Request Checklist

Copy this into your pull request description and tick every box.

```markdown
- [ ] Uses the right template (`report-template.md` for Markdown, the PDF template for PDF)
- [ ] File is in the correct folder, named by the naming rules, with the next free Report ID
- [ ] Sanitization checklist completed and verified with search
- [ ] Markdown: all 14 sections in order, no screenshots or image syntax
- [ ] PDF: screenshots redacted inside the image, metadata removed, figures numbered and captioned
- [ ] Proof of concept matches the method actually used and is minimal
- [ ] No invented facts; unknowns are marked "Not provided in the original report."
- [ ] CVSS score matches its vector and severity is justified
- [ ] Illustrative code (if any) is labeled as such
- [ ] The finding is fixed, disclosed, or I have permission to share it
- [ ] README counts and catalogue updated (maintainers can help)
- [ ] Commit message uses the right prefix (`docs(web):`, `docs(src):`, `docs(mobile):`)
```

## Review Process

1. A maintainer or moderator reviews every pull request, first for **safety** (sanitization), then for **accuracy**, then for **clarity and style**.
2. At least one maintainer approval is required before merging.
3. Maintainers may ask for changes or remove content that still looks identifying, even after merge.
4. Once merged, the report is added to the README catalogue and the contributors list.

## Reporting a Sanitization Problem

If you find something in the repository that still identifies a target, person, or program, or a secret that should not be there:

1. **Do not quote the sensitive value** in a public issue or comment.
2. Email **info@rynexsecurity.com** with the file path and a short description, or open an issue that only names the file.
3. A maintainer will remove it and, if needed, clean the Git history.

## What We Will Not Accept

- Reports on active, unpatched issues without permission to share them
- Content that names or targets a real organization, product, or person
- Working exploits, weaponized payloads, or attack tooling
- Real credentials, personal data, or anything copied from a live system
- Content you do not have the right to share
- Reports with invented evidence or unverifiable claims
- PDFs with unredacted screenshots or identifying metadata
- Offensive, discriminatory, or harassing content

## Code of Conduct

Be professional and respectful. Give feedback on the work, not the person. Harassment, discrimination, and personal attacks are not tolerated, and maintainers may remove content or access when needed.

## Licensing and Contact

By contributing, you agree that your contribution is released under the repository's [MIT License](LICENSE).

Questions, or something that still looks identifying? Open an issue or email **info@rynexsecurity.com**.
