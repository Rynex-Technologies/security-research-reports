# Source Injection into Generated Ada Code via Unescaped Hex-String Literals

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-001 |
| **Category** | Source Code Review |
| **Severity** | High |
| **CVSS v3.1** | 8.6 (`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H`) |
| **CWE** | CWE-94: Improper Control of Generation of Code ('Code Injection') |
| **OWASP** | Not applicable. |
| **Affected Component** | Ada code-generation backend of a model-driven software development tool |
| **Status** | Reported |

---

## 1. Executive Summary

A model-driven code generator translates an abstract model file into Ada source code. The Ada backend emits a print statement by placing decoded octet-string (hex) literal content directly between double quotes without escaping embedded double-quote characters. Because of this, a model that is trusted as ordinary input can break out of the generated string literal and inject arbitrary Ada statements into the output. When the victim compiles and runs the generated program, the injected statements execute with the victim's privileges.

## 2. Vulnerability Description

The generator accepts model files that may contain octet-string literals, written as a sequence of hex digits followed by an `H` suffix. During parsing, the tool decodes these bytes to text (for example with a `bytes.fromhex(...).decode("utf-8")` style conversion). The Ada backend then writes a print statement of the form `Put ("<decoded text>");`.

The decoded text is interpolated verbatim. A decoded value that contains a double quote prematurely closes the generated string literal, and any following characters are emitted as real Ada code. A trailing `--` (the Ada comment marker) can suppress the generator's own closing characters, keeping the injected line syntactically valid. The adjacent plain-string branch of the same generator does correctly double embedded quotes, but the octet-string branch does not.

## 3. Affected Component

- Application / module: Ada code-generation backend of a model-driven development tool
- Endpoint or file: `ada_generator` module, octet-string literal emission path
- Version: `Not disclosed`

## 4. Root Cause Analysis

The generator builds an Ada string literal by direct string interpolation and performs no escaping.

Illustrative example (not from the affected system):
```python
# Simplified representation of the vulnerable emission
self.write('      Put ("%s");\n' % param.printable_string)
```

- `param.printable_string` is derived from attacker-controlled model content that was hex-decoded.
- No escaping doubles embedded `"` characters, so the value can terminate the literal.
- The trailing generator characters (`");`) are then outside the literal and can be neutralized with a comment.

The plain-string branch nearby escapes quotes (doubling them), which confirms the intended safe behavior exists but was not applied to the octet-string branch.

## 5. Prerequisites and Attack Scenario

Any party who can supply a model file to a victim who generates, compiles, and runs Ada output can exploit this. The victim only needs to follow the normal build workflow:

1. The attacker replaces a benign print statement in the model with an octet-string literal whose decoded bytes contain a closing quote and an Ada statement.
2. The victim runs the normal Ada generation step. The generator reports no warnings or errors.
3. The victim compiles and links the generated source with the standard Ada toolchain.
4. The injected statement executes when the program runs.

No account, elevated privilege, or access to the victim's machine is required.

## 6. Steps to Reproduce

1. Prepare an isolated build environment containing the code generator CLI, the ASN.1 support-package compiler, and an Ada compiler toolchain.
2. Copy a genuine bundled test model into a scratch directory, together with its ASN.1 dataview file and the project's small C startup file.
3. Identify an ordinary `writeln('...')` line in the model and replace it with an octet-string literal whose decoded value is `"); Put("INJECTED_MARKER"); --`.
4. Run the generator in Ada output mode against the modified model. Observe that parsing completes with zero warnings and zero errors and that the Ada source file is produced.
5. Inspect the generated Ada source and confirm the emitted print line contains two `Put` calls and a trailing comment.
6. Generate the ASN.1 support packages (Ada and C variants) with the ASN.1 compiler.
7. Compile the generated Ada sources, compile the C startup file, bind, and link an executable.
8. Run the executable and observe the attacker-chosen marker in the output.

## 7. Proof of Concept

The original demonstration used a local, real toolchain (not a mocked generator) inside an isolated container. Representative reconstruction of the modified model line and the resulting generated Ada:

Illustrative example (not from the affected system):
```text
Model line after replacement:
  call writeln('22293b205075742822494e4a45435445445f4d41524b455222293b202d2d'H)

Decoded payload:
  "); Put("INJECTED_MARKER"); --
```

Generated Ada excerpt:

```ada
      --  COMMENT string with single quotes,
      --  embedding double quotes
      Put (""); Put("INJECTED_MARKER"); --");
      New_Line;
```

The first `"` closes the generator's literal immediately, producing an empty string. The second `Put` call is attacker-supplied code, and `--` comments out the generator's remaining `");`.

The successful build and run produced:

```text
$ ./demo 2>&1 | grep -n "INJECTED"
11:INJECTED_MARKER
```

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Replaced one model print line with a hex literal decoding to a quote-led statement | Generator accepted the model with zero warnings and zero errors |
| E-02 | Inspected the generated Ada source | A single source line contained two `Put` calls and a trailing `--` comment |
| E-03 | Compiled and linked with the real Ada toolchain | Compilation and linking succeeded without warnings about the injected statement |
| E-04 | Ran the produced executable | The attacker-chosen marker was printed at runtime |

## 9. Impact

- **Confidentiality:** High — arbitrary Ada statements execute with the victim's privileges and can read data available to that user.
- **Integrity:** High — attacker-chosen statements are compiled into the victim's executable and can modify files or behavior.
- **Availability:** High — injected code can terminate or disrupt the generated program.
- **Business impact:** A malicious model can turn a normal build into execution of attacker-controlled code in developer or CI environments, undermining trust in the entire generation pipeline.

## 10. Severity Justification

The vector `AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H` (8.6) reflects a local build of a supplied model (`AV:L`), a single crafted literal (`AC:L`), no privileges required to supply the model (`PR:N`), and a victim who must build and run (`UI:R`). Scope is Changed because the malicious effect is realized in a separate generated executable (`S:C`). Confidentiality, Integrity, and Availability are High because arbitrary Ada runs with the victim's privileges; runtime execution was confirmed.

## 11. Remediation

1. Apply an Ada string-escaping routine to the decoded value before emission: double every `"` and safely encode control characters.
2. Add a regression test that feeds an octet-string literal decoding to a double quote and asserts that the generated output remains a single, correctly escaped literal.

```diff
- Put ("%s");
+ Put ("%s");   # value passed through escape_ada_string(): " -> "", control chars encoded
```

Longer term, centralize literal emission behind a single escaping helper used by every branch (crafted string, plain string, octet string) so a safe path cannot be bypassed.

## 12. Key Takeaways for Learners

- A code generator is an injection surface: any model value interpolated into generated source must be escaped for the target language.
- Compare sibling branches: if one branch escapes correctly and another does not, the inconsistency is often the bug.
- A decoded/transformed value (hex to text) can reintroduce dangerous characters after validation that only checked the encoded form.
- Proving code injection is strongest when you show the generated source, a successful compile, and runtime execution of a harmless marker.
- Keep payloads minimal and harmless in reports; the injection slot, not the marker, is the finding.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | Not provided in the original report. |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-94: Improper Control of Generation of Code ('Code Injection')
- CWE-78: Improper Neutralization of Special Elements used in an OS Command
- OWASP: Injection Prevention Cheat Sheet (context-aware output encoding)
