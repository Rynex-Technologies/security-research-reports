# Shell Injection in a Generated Build File via a Model-Controlled Data Filename

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-031 |
| **Category** | Source Code Review |
| **Severity** | High |
| **CVSS v3.1** | 8.6 (`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H`) |
| **CWE** | CWE-78: Improper Neutralization of Special Elements used in an OS Command |
| **OWASP** | Not applicable |
| **Affected Component** | Code-generation pipeline that emits build recipes from modelling-language source |
| **Status** | Reported |

---

## 1. Executive Summary

A model-based code generator reads a data-file name declared inside a modelling-language source file and interpolates it into the shell recipes of a generated build file without quoting. A crafted model can therefore place shell metacharacters in that name so that, when a developer or build runner executes the generated build, an attacker-chosen command runs with the victim's privileges. Execution was demonstrated with a marker file created during a build of the generated recipe.

## 2. Vulnerability Description

The generator converts a diagram model into source code plus a build file that drives an external ASN.1 compiler. The model can declare which ASN.1 data file it uses:

```text
use dv comment 'model-data.asn';
```

When the model is saved, the generator emits recipes that reference that filename. The filename is joined into the recipe as free text, with no quoting and no character filtering, and the generated file is then executed by a shell. Shell metacharacters such as `;` (command separator) and `#` (comment) are therefore interpreted by the shell at build time rather than being treated as part of a filename.

The ASN.1 backend only rejects filenames that begin with a dash or that do not exist on disk; it does not reject shell metacharacters, so a well-formed but hostile filename passes validation.

## 3. Affected Component

- Application / module: model parser and build-file generator; ASN.1 backend validation
- Endpoint or file: `/src/generator.py` (recipe emission) and `/src/model_parser.py` (filename extraction)
- Version: `Not disclosed`

## 4. Root Cause Analysis

Model-derived ASN.1 filenames are collected by the parser and forwarded to the generator, which joins them with spaces and interpolates the result into a recipe template:

```python
asn1_files = " ".join(model.asn1_filenames)
recipe = (
    f"asn1gen -fp AUTO -typePrefix Asn1 -o code -equal -Ada "
    f"{asn1_files} code/datamodel.asn"
)
```

- `asn1_files` is built from values taken verbatim out of the model.
- No `shlex.quote()` or equivalent is applied to each token.
- The resulting string is written into the generated build file, where the shell — not Python — decides how to split and interpret it.

The only validation performed downstream rejects filenames that start with `-` and filenames that are not present on disk. A filename such as `x; touch injected.marker #.asn` can therefore be both rejected-free and satisfiable by shipping a file with that literal name alongside the model.

When the victim runs the build, the shell reads the recipe as two commands: a failing invocation of the ASN.1 compiler followed by the attacker's command. The trailing `#` comments out the remainder of the recipe so the output looks unremarkable.

## 5. Prerequisites and Attack Scenario

- The victim opens an untrusted model in the tool and saves it, which generates the build file.
- The victim then runs the generated build with the standard build tool.
- The attacker supplies both the model and a sibling ASN.1 file whose literal name matches the injected string, so the backend's existence check passes.
- No account or access to the victim's machine is required.

Attack narrative: an attacker distributes a model that looks like an ordinary source file, with an odd but plausible data filename. The victim loads and saves it, producing a build file that contains the unquoted payload, and later runs the build as part of normal development or continuous integration. The injected command executes with the victim's privileges during that build.

## 6. Steps to Reproduce

1. In an isolated environment with the pinned generator toolchain and an offscreen display driver, create a clean working directory.
2. Copy a genuine sample model and its ASN.1 data file into the directory, and confirm the model's `use dv` line references the original data filename.
3. Edit the model's `use dv` line so the declared filename becomes `x; touch injected.marker #.asn`.
4. Create a real file on disk whose literal name is `x; touch injected.marker #.asn`, so the backend's existence check succeeds.
5. Invoke the real application save routine headlessly (load the model through the application's own load function, then call its save function) so the build file is produced by the genuine code path.
6. Inspect the generated build file and confirm the payload appears unquoted inside the recipes.
7. Remove any previous marker, execute one generated recipe through a real shell with a no-op ASN.1 compiler stub on `PATH`, and confirm the recipe is echoed without error.
8. List the marker file and confirm it exists and was created by the injected command.

## 7. Proof of Concept

Payload placed in the model's data-file declaration:

```text
use dv comment 'x; touch injected.marker #.asn';
```

A matching file is created on disk so the ASN.1 backend's existence check passes:

```bash
cp model-data.asn 'x; touch injected.marker #.asn'
ls -1b *.asn
```

Generated recipe (line 4 of the generated build file):

```text
asn1gen -fp AUTO -typePrefix Asn1 -o code -equal -Ada x; touch injected.marker #.asn code/datamodel.asn
```

Executing that recipe through a real shell:

```bash
rm -f injected.marker
sh -c "$(sed -n '4p' Makefile.generated | cut -f2-)"
ls -l injected.marker
```

Observed result:

```text
-rw-r--r-- 1 user user 0 <timestamp> injected.marker
```

The marker was created by the attacker-controlled `touch` command embedded in the generated recipe, not by the generator or the ASN.1 compiler.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Confirmed the unmodified sample model declared the original data filename | `use dv` line referenced the benign filename |
| E-02 | Replaced the declared filename with a semicolon/comment payload | Model text contained the injected command |
| E-03 | Created a file with that literal name beside the model | File listing showed the special-character filename |
| E-04 | Ran the real application save routine headlessly | Save reported success and a build file was generated |
| E-05 | Inspected the generated build file | The payload appeared unquoted in the generated recipes |
| E-06 | Executed one recipe through a real shell with a no-op compiler stub | Recipe ran with no error output and exit status 0 |
| E-07 | Listed the marker file | Marker existed, created by the injected command |

## 9. Impact

- **Confidentiality:** Arbitrary commands run with the victim's privileges, so any file the victim can read can be read.
- **Integrity:** Arbitrary commands run with the victim's privileges, so files, build outputs, and local configuration can be modified.
- **Availability:** The build can be disrupted or replaced with arbitrary behaviour.
- **Business impact:** Opening and building an untrusted model is enough to execute code on a developer workstation or a continuous-integration runner, with the trust boundary of the build environment.

## 10. Severity Justification

| Metric | Value | Justification |
|---|---|---|
| Attack Vector | Local (L) | The malicious model is opened and built locally. |
| Attack Complexity | Low (L) | A single crafted filename token is sufficient. |
| Privileges Required | None (N) | No privileges are needed to supply a model. |
| User Interaction | Required (R) | The victim must open or build the model. |
| Scope | Changed (C) | Execution occurs in the build toolchain, a separate component from the generator. |
| Confidentiality | High (H) | Arbitrary command execution with victim privileges. |
| Integrity | High (H) | Arbitrary command execution with victim privileges. |
| Availability | High (H) | Arbitrary command execution with victim privileges. |

The vector reflects a local attack requiring victim interaction, with a scope change because the effect is realised in the build toolchain rather than inside the generator, and high impact across all three properties.

## 11. Remediation

1. Shell-quote every model-derived token with `shlex.quote()`, or emit a build variable that is referenced quoted, so filenames can never be interpreted as shell syntax.
2. Reject filenames containing shell metacharacters or control characters at parse time, and reject names that are not simple relative filenames.
3. Add a regression test that saves a model with a hostile filename and asserts the generated recipe contains a quoted token.

Illustrative example (not from the affected system):

```diff
-asn1_files = " ".join(model.asn1_filenames)
+asn1_files = " ".join(shlex.quote(name) for name in model.asn1_filenames)
 recipe = (
     f"asn1gen -fp AUTO -typePrefix Asn1 -o code -equal -Ada "
     f"{asn1_files} code/datamodel.asn"
 )
```

Illustrative example (not from the affected system):

```diff
+if any(c in name for c in ";|&$`()<>#\n\r"):
+    raise ValueError("unsupported character in ASN.1 filename")
```

## 12. Key Takeaways for Learners

- Any value interpolated into a generated build file is shell input; quoting must happen at emission time, not later.
- Validating only for leading dashes and file existence leaves shell metacharacters completely unhandled.
- A payload that also exists as a real file defeats existence checks; test that combination.
- Demonstrate impact with a harmless marker rather than a destructive command, and keep the stub compiler clearly separate from the vulnerable behaviour.
- Generated artefacts are code: review them the same way you would review hand-written build scripts.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-78: Improper Neutralization of Special Elements used in an OS Command — https://cwe.mitre.org/data/definitions/78.html
- CWE-116: Improper Encoding or Escaping of Output — https://cwe.mitre.org/data/definitions/116.html
- Python `shlex` documentation — https://docs.python.org/3/library/shlex.html
- GNU Make manual: recipe execution — https://www.gnu.org/software/make/manual/make.html
