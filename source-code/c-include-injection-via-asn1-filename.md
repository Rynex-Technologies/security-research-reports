# C Preprocessor Include Injection via a Model-Controlled ASN.1 Filename

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-005 |
| **Category** | Source Code Review |
| **Severity** | High |
| **CVSS v3.1** | 8.6 (`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H`) |
| **CWE** | CWE-94: Improper Control of Generation of Code ('Code Injection') |
| **OWASP** | Not applicable. |
| **Affected Component** | C code-generation backend of a model-driven software development tool |
| **Status** | Reported |

---

## 1. Executive Summary

A model-driven code generator builds `#include` directive names for generated C by slicing filenames supplied through the model, without validating their characters. A malicious model can therefore register an ASN.1 file whose name contains quotes and newlines, causing arbitrary C declarations or statements to be emitted at file scope in the generated code. When the victim compiles the project, the injected code is built into the application with the victim's privileges.

## 2. Vulnerability Description

The C backend constructs include directives from the list of ASN.1 files associated with the model. It takes each filename and wraps it in `#include "..."` by string slicing, without checking for quote characters or newlines. A separate ASN.1 integration step rejects only filenames that begin with a dash or that do not exist, so a real file whose name contains embedded quotes and line breaks survives into the generated C.

The result is that a filename such as one containing `"` and newline characters can terminate the include directive early and place attacker-chosen text on its own line in the generated source, at file scope.

## 3. Affected Component

- Application / module: C code-generation backend and its ASN.1 filename handling
- Endpoint or file: `c_generator` module (`build_include_directives()` and the header generator), `asn1_tool` validation helper
- Version: `Not disclosed`

## 4. Root Cause Analysis

Illustrative example (not from the affected system):
```python
# Simplified representation of the include generation
for asn_file in process.dataview.asn1_files:
    self.write('#include "%s"\n' % asn_file)
```

- `asn_file` comes from model-controlled input and is not escaped for the C preprocessor.
- A `"` in the filename closes the include path early; a newline starts a new source line.
- The header generator uses the same unvalidated slicing, so the injection appears in more than one output.
- The ASN.1 validation helper only checks for a leading dash and file existence, not for quotes, newlines, or other control characters.

## 5. Prerequisites and Attack Scenario

The attacker supplies a model (and may also supply a sibling configuration file and an ASN.1 file with a crafted name). The victim opens or builds the model with the vulnerable generator, and then compiles the generated C in the normal workflow.

Attack narrative: the attacker creates a real ASN.1 file whose name embeds a closing quote, a newline, and a C declaration, then references it from the model's `USE` clause. The generator accepts the model with no errors and emits the declaration between include directives. The victim compiles the project; the injected declaration becomes part of the build and can be referenced or executed by generated code.

## 6. Steps to Reproduce

1. Prepare an isolated build environment containing the code generator, the ASN.1 compiler, and a C compiler.
2. Create a real ASN.1 file whose filename contains quote and newline characters, and record the filename in a side file.
3. Rewrite the model's `USE` clause to reference that crafted filename.
4. Run the generator in C output mode against the modified model; confirm parsing completes with zero errors.
5. Inspect the generated C source around its include directives and confirm an attacker-chosen declaration appears on a bare line between `#include` directives.
6. Generate the dataview C support files with the ASN.1 compiler, using a simple copy of the crafted filename if needed.
7. Compile the generated C to an object file; confirm the compile exits successfully.
8. Inspect undefined symbols in the object file and confirm the attacker-named symbol is present.

## 7. Proof of Concept

Representative reconstruction of the crafted filename and resulting generated C (identifiers generalized):

Illustrative example (not from the affected system):
```text
Crafted ASN.1 filename (conceptual):
  dataview".asn\n extern int injected_symbol;\n "x

Generated C excerpt:
  #include "dataview"
  extern int injected_symbol;
   ".asn"
  ...
```

Build and symbol check:

```bash
gcc -Wall -c model.c -o model.o
nm -u model.o | grep injected_symbol
```

The compile exited successfully (warnings about the malformed macro tail were acceptable), and `nm` showed the attacker-named undefined symbol, confirming the declaration reached the object file.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Created a real ASN.1 file with quotes and newlines in its name | File creation succeeded |
| E-02 | Referenced the crafted filename from the model and ran the generator | Parsing completed with zero errors |
| E-03 | Inspected generated C include area | Attacker-chosen declaration appeared on a bare line between includes |
| E-04 | Generated dataview support files with the ASN.1 compiler | Support files produced |
| E-05 | Compiled the generated C | Compilation exited successfully |
| E-06 | Checked undefined symbols with `nm` | Attacker-named symbol present in the object file |

## 9. Impact

- **Confidentiality:** High — injected code is compiled into the target application and runs with the victim's privileges.
- **Integrity:** High — arbitrary declarations or statements can alter the built application.
- **Availability:** High — injected code can disrupt or terminate the application.
- **Business impact:** An untrusted model can compromise developer or CI build environments, turning normal code generation into execution of attacker-controlled code.

## 10. Severity Justification

The vector `AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H` (8.6) reflects a local build of a malicious model (`AV:L`), a single crafted filename (`AC:L`), no privileges to supply the model (`PR:N`), and a victim who must build (`UI:R`). Scope is Changed because the injected declarations compile into the generated binary, a separate component (`S:C`). All three impact metrics are High because arbitrary code is compiled with the victim's privileges; a real `nm` symbol confirmed the injection.

## 11. Remediation

1. Derive header names only from validated ASN.1 module identifiers using an allowlist (for example `[A-Za-z0-9_.-]`).
2. Reject quotes, newlines, and control characters in every filename that reaches generated output.

```diff
- self.write('#include "%s"\n' % asn_file)
+ safe_name = validate_asn1_identifier(asn_file)   # allowlist; reject quotes/newlines
+ self.write('#include "%s"\n' % safe_name)
```

Longer term, map module names to headers through a controlled lookup table used by both the source and header generators, so raw filenames never appear in generated C.

## 12. Key Takeaways for Learners

- Filenames are attacker-controlled data and must be treated as such when placed into source code.
- Validate for the *target* language's special characters (quotes, newlines), not just path traversal.
- Check every code path that builds an include or import directive; header and source generators can share the flaw.
- `#include` injection can place arbitrary code at file scope, which the compiler happily accepts.
- Confirm injection with `nm` or similar symbol inspection to prove the declaration reached the object file.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | Not provided in the original report. |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-94: Improper Control of Generation of Code ('Code Injection')
- CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')
- OWASP: Injection Prevention Cheat Sheet
