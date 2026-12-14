# Layout-Engine Option Injection from a Sibling Configuration File

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-027 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 5.5 (`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N`) |
| **CWE** | CWE-88: Improper Neutralization of Argument Delimiters in a Command ('Argument Injection') |
| **OWASP** | Not applicable. |
| **Affected Component** | Statechart rendering module of an SDL modeling toolchain; configuration-file parsing and graph-layout invocation |
| **Status** | Reported |

---

## 1. Executive Summary

When rendering a statechart, the modeling tool reads a sibling configuration file next to the model and passes any three-token `cfg` line through to the graph layout engine as a command-line option. Because an option string is accepted without an allow-list, a bundled configuration file can supply an output-file directive. A model shipped with a crafted sibling file therefore causes the tool to create or overwrite a file at an attacker-chosen path when the victim renders the diagram.

## 2. Vulnerability Description

The statechart renderer builds its layout invocation by concatenating user-controlled option strings into a single argument string, which is then handed to the layout engine. Configuration lines beginning with `cfg` and containing exactly three tokens are stored verbatim as options. An option such as `-o<path>` is interpreted by the layout engine as an output-file directive rather than a graph attribute, so the renderer writes the generated DOT source to the path named in the configuration file, anywhere the victim's account can write.

Two factors bound the impact: the malicious file must be present in the local model directory, and the tool appends a `=value` suffix to the concatenated option, which constrains the exact filename that can be produced.

## 3. Affected Component

- Application / module: statechart rendering (`statechart_render.py`) — configuration read, option concatenation, and argv assembly
- Endpoint or file: `<model>.cfg` sibling file, `statechart_render.py`
- Version: `Not disclosed`

## 4. Root Cause Analysis

```python
# Configuration read: any three-token 'cfg' line becomes an option
for line in config_lines:
    tokens = line.split()
    if len(tokens) == 3 and tokens[0] == "cfg":
        options.append(tokens[1] + " " + tokens[2])     # stored verbatim

# Option concatenation into one string
options_string = " ".join(options)

# Passed to the layout engine as a single argument string
render(options_string, ...)
```

Risky line by line:

- `tokens[1] + " " + tokens[2]` — the configuration file controls option text with no allow-list of permitted graph settings.
- `" ".join(options)` — string concatenation instead of an argument list means any token that begins with `-` is interpreted as a flag by the layout engine.
- `render(options_string, ...)` — no filtering of file-affecting or execution-affecting options such as `-o`, so the configuration can redirect the output path.
- The appended `=value` suffix is not validated either; it is what limits the reachable filenames and keeps this at Medium.

## 5. Prerequisites and Attack Scenario

- The attacker can supply a model together with a sibling `<model>.cfg` file in the same directory.
- The victim opens the model and renders the statechart (the normal diagram-export action).
- The victim's account must have write permission on the target path.

Attack narrative: a model bundle is shared as a normal project directory. Alongside the model sits a small configuration file that looks like ordinary rendering settings. When the victim exports a PNG, the layout engine honours an output directive from that file and writes the DOT source to the attacker's chosen location, which can overwrite an existing file owned by the victim.

## 6. Steps to Reproduce

1. Start an isolated, network-disabled container from the prebuilt image with the pinned toolchain; the workspace is mounted at `/work` and the original source tree is read-only.
2. Copy a genuine multi-file sample model, its system-structure file and its ASN.1 data-view file into a fresh working directory inside the container.
3. **Attacker step.** Write the sibling configuration file in the same directory:
   `printf 'cfg -o<MARKER>.dot x\n' > model.cfg`
4. **Victim step.** Render the statechart in headless mode:
   `QT_QPA_PLATFORM=offscreen <tool> --png model.pr system_structure.pr`
5. Verify the result: list and read the file named in the configuration. A DOT-format graph file is present at the attacker-selected path.
6. Confirm the file was written by the render step (not pre-existing) and that no parse error was raised.

## 7. Proof of Concept

```sh
# attacker-supplied sibling file, same directory as the model
printf 'cfg -o<MARKER>.dot x\n' > model.cfg

# victim action: normal statechart render
QT_QPA_PLATFORM=offscreen <tool> --png model.pr system_structure.pr

# observed: the layout engine honoured the output directive
ls -l <MARKER>.dot=x
head -5 <MARKER>.dot=x
# digraph ... { ... }   <- generated DOT content at the attacker-chosen path
```

The `<MARKER>` string is a harmless placeholder; the option syntax around it is what matters. Note the trailing `=x` in the created filename: the tool appends the configuration value to the option, so the effective path includes that suffix.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Rendered the sample model without a sibling configuration file | Normal diagram generated; no unexpected files created |
| E-02 | Added a `cfg` line containing an output directive | Render completed without a parse error |
| E-03 | Listed the attacker-selected path after the render | A DOT file had been created at that path |
| E-04 | Read the created file | It contained the generated DOT source |

## 9. Impact

- **Confidentiality:** None — the path writes data and does not read it back out.
- **Integrity:** High — an arbitrary file at a constrained attacker-chosen path can be created or overwritten with DOT content, inside directories the victim can write.
- **Availability:** Low — overwriting a file the victim depends on can disrupt their work; no broader service impact was shown.
- **Business impact:** A model from an untrusted source can clobber files in the victim's working tree simply by being rendered, which undermines the assumption that opening a diagram is a read-only action.

## 10. Severity Justification

- `AV:L` — the sibling configuration file must already be present in the local model directory.
- `AC:L` — a single `cfg` line is sufficient.
- `PR:N` — no privileges are needed to bundle a configuration file with a model.
- `UI:R` — the victim must render the statechart.
- `S:U` — the effect stays within the filesystem authority of the vulnerable tool.
- `C:N/I:H/A:N` — arbitrary file creation or overwrite through the output directive; no confidentiality impact, and control is limited by the appended `=value` suffix.

The original reported 5.9 for this vector; the vector's arithmetic yields 5.5, so the score was corrected to match the stated metrics while the severity band (Medium) is unchanged.

## 11. Remediation

1. Allow-list the graph settings a configuration file may set; reject any option beginning with `-o` and any other file- or execution-affecting flag.
2. Pass an argument list to the layout engine instead of a concatenated string, so configuration tokens cannot become flags.
3. Render into a dedicated temporary directory and never accept an output path from model-adjacent files.

```diff
- if len(tokens) == 3 and tokens[0] == "cfg":
-     options.append(tokens[1] + " " + tokens[2])
+ if len(tokens) == 3 and tokens[0] == "cfg":
+     if tokens[1] in ALLOWED_GRAPH_ATTRIBUTES:
+         options.append(tokens[1] + "=" + tokens[2])
...
- render(" ".join(options), input, output)
+ render(argv=[*options, input], output=temp_output_path)
```

## 12. Key Takeaways for Learners

- Configuration files next to an input document are attacker-controlled input, even when they look like innocuous rendering settings.
- String concatenation of options is argument injection: build argv lists, and allow-list flags rather than block-listing them.
- Layout and rendering engines commonly accept output and input directives on the command line; check what a "graph attribute" parser will actually accept.
- Bound the impact honestly: the `=value` suffix and the local-file prerequisite are why this is Medium, not High.
- When a reported CVSS score does not match its own vector, recalculate and say so rather than copying the number forward.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` |

## 14. References

- CWE-88: Improper Neutralization of Argument Delimiters in a Command ('Argument Injection') — https://cwe.mitre.org/data/definitions/88.html
- CWE-73: External Control of File Name or Path — https://cwe.mitre.org/data/definitions/73.html
