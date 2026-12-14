# Path Traversal in Multi-Process Model Save Writes Files Outside the Model Directory

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-011 |
| **Category** | Source Code Review |
| **Severity** | High |
| **CVSS v3.1** | 8.6 (`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H`) |
| **CWE** | CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') |
| **OWASP** | Not applicable. |
| **Affected Component** | Model-context-protocol server component of a model editor |
| **Status** | Reported |

---

## 1. Executive Summary

A model editor exposes an MCP server that lets a client add elements to a model and save it. The add-element tool stores the supplied text verbatim as an element name, and the multi-process save routine uses that text as the output filename without resolving or confining the path. A client can therefore supply a name containing `../` or an absolute path and cause the editor to write a model file outside the model directory, with the editor's privileges. Because writable startup and configuration files can be reached this way, the flaw can support persistence or code execution.

## 2. Vulnerability Description

For split multi-process models, the editor saves each process to its own file inside the model directory. The save routine derives the output basename directly from the process's stored text and joins it to the model directory with `os.path.join`.

`os.path.join` returns the second argument unchanged when it is absolute, and it does not normalize `..` components. A process name such as `../MARKER` therefore produces a path outside the model directory, and the file is created there when the model is saved. The element text is accepted verbatim by the add-element tool, with no character or path validation.

The server is local, but the model text and the client driving it may come from an untrusted source. A malicious client, or an agent influenced by untrusted model text, can invoke the two tools in sequence: add an element whose name is a traversal path, then trigger a save.

## 3. Affected Component

- Application / module: MCP server component of the model editor, element-addition and multi-process save routines
- Endpoint or file: `model_editor/mcp_server.py` (placeholder path), functions `add_element()` and `save_multi_process()`
- Version: `Not disclosed`

## 4. Root Cause Analysis

```python
def add_element(self, text):
    # element text is stored exactly as supplied
    self.elements.append(text)

def save_multi_process(self):
    for process in self.processes:
        name = str(process)
        output_path = os.path.join(self.model_dir, name + ".mdl")
        with open(output_path, "w", encoding="utf-8") as handle:
            handle.write(render(process))
```

- `add_element()` accepts arbitrary text and stores it without validation, so path separators, `..` segments, and absolute paths are preserved.
- `str(process)` returns that stored text, which becomes the output basename.
- `os.path.join(self.model_dir, name + ".mdl")` discards `model_dir` entirely when `name` is absolute, and does not collapse `..` when it is relative.
- `open(output_path, "w")` creates or truncates the resolved file, so the write lands outside the model directory.

The model loader and factory accept the same file family, which means a written file can later be loaded and acted upon.

## 5. Prerequisites and Attack Scenario

- **Access required:** The attacker can call the editor's MCP tools, either as a malicious local client or by influencing an agent that has access to the tools.
- **Victim action:** A developer or CI runner opens and builds a model with the editor, which exposes the MCP server, and then saves the model.
- **Conditions:** The model uses the split multi-process layout so the multi-process save path is taken.

An attacker supplies a model or a sibling configuration file and drives the MCP client to add an element named `../MARKER_TRAVERSAL`, then requests a save. The editor writes `MARKER_TRAVERSAL.mdl` in the parent of the model directory. On a real workstation, the same technique can target a startup script or configuration file the editor or shell will read, turning the write into persistence or code execution under the victim's account. The write is confined only by the victim's own filesystem permissions.

## 6. Steps to Reproduce

These steps follow the method used in the original report: the real MCP server and client were run inside an isolated container with the model workspace mounted.

1. Start the isolated container with the workspace mounted and the model source tree available read-only.
2. Launch the real MCP server subprocess with the offscreen display setting, using the server launcher from the evidence set.
3. Run the MCP client, which performs the initialization handshake.
4. Confirm the tools list includes the element-addition and save tools.
5. Call the element-addition tool with text `../MARKER_TRAVERSAL`.
6. Call the save tool.
7. List the parent of the model directory and confirm that `MARKER_TRAVERSAL.mdl` was created outside the model directory.
8. Read the first lines of that file and confirm it contains the traversal reference `process ../MARKER_TRAVERSAL;`.
9. Confirm that the model directory itself still contains only its original files.

If any step reports a parse error or the marker file is missing, the reproduction did not succeed.

## 7. Proof of Concept

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"<VERSION>","capabilities":{}}}
```

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call",
 "params":{"name":"add_element","arguments":{"text":"../MARKER_TRAVERSAL"}}}
```

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call",
 "params":{"name":"save_model","arguments":{}}}
```

Observed result:

```text
initialize response: ok
tools list: includes add_element, save_model
add_element response: text: "../MARKER_TRAVERSAL"
save_model response: ok

$ ls -l /workspace/MARKER_TRAVERSAL.mdl
-rw-r--r-- ... /workspace/MARKER_TRAVERSAL.mdl

$ head -5 /workspace/MARKER_TRAVERSAL.mdl
process ../MARKER_TRAVERSAL;
```

The model directory under the evidence workspace contained only its original model files, confirming that the new file was written outside it.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Launched the real MCP server subprocess | The server started and completed the initialization handshake |
| E-02 | Requested the tools list | It contained the element-addition and save tools |
| E-03 | Called the element-addition tool with a `../` name | The server accepted and stored the traversal text verbatim |
| E-04 | Called the save tool | The server reported success |
| E-05 | Listed the parent of the model directory | A new model file existed outside the model directory |
| E-06 | Read the new file | It contained `process ../MARKER_TRAVERSAL;` |
| E-07 | Listed the model directory | Only the original model files were present |

## 9. Impact

- **Confidentiality:** High. Arbitrary file write can overwrite data the user can read, and the written model can influence later builds.
- **Integrity:** High. Files outside the model directory, including configuration and startup files, can be created or truncated with attacker-influenced content.
- **Availability:** High. Overwriting startup or configuration files can break the editor or the surrounding environment.
- **Business impact:** A malicious model or client can achieve persistence or code execution with the developer's or CI runner's privileges, and can compromise any workspace the editor can write to.

## 10. Severity Justification

The original report assigns **8.6 (High)** with the vector `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H`.

- `AV:L` — the MCP server runs locally and has no remote surface.
- `AC:L` — a single tool call with `../` text is sufficient.
- `PR:N` — no privileges are needed to call the tool.
- `UI:R` — the victim must load a model and use the editor that exposes the server.
- `S:C` — the write target is outside the vulnerable component's directory and affects other files.
- `C:H`, `I:H`, `A:H` — arbitrary file write can overwrite startup and configuration files and lead to code execution; an on-disk artifact was confirmed.

The score and vector are consistent with the demonstrated out-of-directory write and are retained.

## 11. Remediation

1. **Immediate fix:** Derive output filenames only from validated identifier tokens. Reject absolute paths and any `..` component before building the path.
2. **Confinement:** Resolve the final path with `os.path.realpath()` and verify that it remains under the resolved model directory before opening the file.
3. **Long-term fix:** Add regression tests that submit absolute paths, `..` segments, encoded separators, and symlinked directories, and assert that no write occurs outside the model directory.
4. **Defense in depth:** Treat all model text received through the MCP interface as untrusted input and validate element names at the tool boundary rather than at save time.

```diff
- name = str(process)
- output_path = os.path.join(self.model_dir, name + ".mdl")
+ name = validate_identifier(str(process))
+ output_path = os.path.realpath(
+     os.path.join(self.model_dir, name + ".mdl")
+ )
+ if os.path.commonpath([output_path, self.model_dir]) != self.model_dir:
+     raise ValueError("output path escapes the model directory")
```

## 12. Key Takeaways for Learners

- **`os.path.join` is not a confinement control.** Absolute paths and `..` segments bypass it.
- **Validate names where they enter, not where they are used.** The element-addition tool is the right boundary.
- **Local tools still cross a trust boundary.** Model text from an untrusted repository can drive a local agent into writing files.
- **Confirm the artifact on disk.** Showing the file outside the model directory proves the escape without speculation.
- **`realpath` plus `commonpath` is a simple, auditable containment check.** Use it before any file creation driven by model data.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` (no upstream fix identified for this sink) |

## 14. References

- CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') — https://cwe.mitre.org/data/definitions/22.html
- CWE-73: External Control of File Name or Path — https://cwe.mitre.org/data/definitions/73.html
- Python documentation: `os.path.commonpath` — https://docs.python.org/3/library/os.path.html#os.path.commonpath
- OWASP: Path Traversal — https://owasp.org/www-community/attacks/Path_Traversal
