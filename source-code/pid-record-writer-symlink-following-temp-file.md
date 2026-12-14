# Predictable temporary file path in a PID-record writer allows symlink-based file overwrite

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-014 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 4.4 (`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L`) |
| **CWE** | CWE-59: Improper Link Resolution Before File Access ('Link Following') |
| **OWASP** | Not applicable. |
| **Affected Component** | Backend server launcher of a Python command-line toolkit that writes a runtime PID record |
| **Status** | Reported |

---

## 1. Executive Summary

The backend launcher of a Python command-line toolkit writes a small JSON record containing the host, port, and process ID to a predictable file under the user's home directory. The write is performed through a deterministic temporary sibling file using a writer that follows symbolic links and without restrictive permissions. A local attacker who can create that temporary path as a symlink can make the launcher overwrite an arbitrary file writable by the victim, and the resulting PID record is world-readable.

## 2. Vulnerability Description

When the backend starts, the launcher records its host, bind port, and process ID in `~/.app/run/server-<port>.json`. To make the update atomic, it first writes the record to the neighbouring path `~/.app/run/server-<port>.tmp` and then renames that file over the final path.

The temporary name is fully predictable and is written with a high-level helper that follows symlinks. There is no exclusive creation, no `O_NOFOLLOW`, no ownership or link check, and no `chmod`. If an attacker pre-creates the temporary path as a symlink, the record content is written through the link into the attacker-selected target and the symlink is then renamed onto the record path. The record is created with the process umask, leaving it readable by other local users.

## 3. Affected Component

- Application / module: backend server launcher in a Python CLI toolkit (`/app/cli/server_launcher.py`)
- Endpoint or file: runtime record `~/.app/run/server-<port>.json`, temporary sibling `~/.app/run/server-<port>.tmp`
- Version: `Not disclosed`

## 4. Root Cause Analysis

```python
def write_pid_record(*, host: str, port: int, pid: int) -> None:
    path = pid_file_path(port=port)            # ~/.app/run/server-<port>.json
    temporary_path = path.with_suffix(".tmp")  # deterministic sibling path
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path.write_text(
            json.dumps({"host": host, "port": port, "pid": pid}),
            encoding="utf-8",
        )
        temporary_path.replace(path)
    except OSError as exc:
        ...
```

Risky elements:

- `path.with_suffix(".tmp")` produces a name an attacker can compute in advance; there is no randomness and no per-process component.
- `Path.write_text()` opens the file with normal semantics and therefore follows an existing symlink at that path.
- There is no `O_EXCL`/`O_NOFOLLOW` equivalent, so a pre-existing link is silently reused instead of causing an error.
- No `chmod`/`0600` is applied, so the final record inherits the process umask and is typically `0664` (world-readable).
- `replace()` then renames the link target path name onto the record path, leaving the launcher's state file as a symlink when the write is performed once.

## 5. Prerequisites and Attack Scenario

- The attacker can create files in the victim's `~/.app/run/` directory: either the same local user, or another account when the home directory is group- or world-writable.
- The victim starts the backend through the normal CLI command.
- No interaction beyond the normal start command is required.

Attack narrative: a local attacker plants `~/.app/run/server-<port>.tmp` as a symlink to a file the victim can write, such as a configuration file or a state file consumed by another tool. When the victim starts the backend, the launcher writes its JSON record through the link and overwrites the target. The victim sees no error, and the record path either points at the attacker's target or is a regular file whose content is the attacker-planted record.

## 6. Steps to Reproduce

1. Create the predictable temporary path under the victim's runtime directory as a symlink to a chosen victim-writable file.
2. Start the backend with the normal CLI start command on the matching port.
3. Read the chosen victim file. Confirm that it now contains the launcher's JSON record instead of its original content.
4. Inspect the record file and its permissions. Confirm that it is a regular file with mode `0664` (world-readable).
5. To observe the single-write behaviour, call the installed record writer once with a second port whose temporary path has also been planted as a symlink. Confirm that the record path is left as a symlink to the attacker's target.
6. Clean up by stopping the backend and removing the planted links and record files.

## 7. Proof of Concept

```bash
ln -s "$VICTIM_HOME/victim-config.txt" \
      "$VICTIM_HOME/.app/run/server-<PORT>.tmp"

<CLI> start-server
# output:
#   Starting server at http://localhost:<PORT>...
#   Server ready (PID <PID>).

cat "$VICTIM_HOME/victim-config.txt"
# output:
#   {"host": "localhost", "port": <PORT>, "pid": <PID>}

stat -c '%a' "$VICTIM_HOME/.app/run/server-<PORT>.json"
# output: 664
```

Single call to the installed writer with a second planted link:

```text
server-<PORT2>.json -> <VICTIM_HOME>/<TARGET_FILE>
<TARGET_FILE>: {"host": "localhost", "port": <PORT2>, "pid": <PID2>}
```

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Created `server-<PORT>.tmp` as a symlink to a victim-owned file | Link present in the runtime directory before startup |
| E-02 | Started the backend with the real CLI | Startup completed normally and the victim saw no error |
| E-03 | Read the victim file after startup | Original content replaced by the launcher's JSON record |
| E-04 | Checked the record file mode | Regular file with mode `0664`, readable by other local users |
| E-05 | Called the installed writer once with a planted link | Record path left as a symlink to the attacker's target |
| E-06 | Reviewed the PID validation path | A planted record whose process ID does not match the live listener is discarded, so `os.kill` cannot be redirected |

## 9. Impact

- **Confidentiality:** None directly. The writer does not read victim data, although the world-readable record exposes the backend process ID and bind address to other local users.
- **Integrity:** Low. An attacker can overwrite any file the victim can write with a small JSON record, and can leave the launcher's state file as a symlink.
- **Availability:** Low. The previous content of the overwritten file is destroyed, and a tool that consumes the record path may fail when it follows the link.
- **Business impact:** Local integrity compromise of configuration or state files used by the tooling or by other tools on the same host; limited because the attacker needs write access to the victim's runtime directory and the written content is a fixed JSON structure.

## 10. Severity Justification

- **AV:L** — the attacker must create a file in the victim's runtime directory on the same host.
- **AC:L** — the temporary name is fully deterministic, so no race or timing condition is needed.
- **PR:L** — some local write privilege is required.
- **UI:N** — the victim only performs the normal backend start.
- **S:U** — the effects remain on the local host.
- **C:N / I:L / A:L** — the overwrite targets a victim-writable file with fixed JSON content; there is no confidentiality primitive and only limited integrity and availability impact.

## 11. Remediation

1. Create the temporary file with `tempfile.mkstemp()` in the destination directory, so the name is unique and the file is opened exclusively.
2. Set owner-only permissions (`0600`) before writing the record.
3. Write the content, then atomically replace the final path with `os.replace()`.
4. Defence in depth: open the final path with `O_NOFOLLOW` where the platform allows it, and reject a record path that is a symlink.

```diff
- temporary_path = path.with_suffix(".tmp")
- temporary_path.write_text(json.dumps(record), encoding="utf-8")
- temporary_path.replace(path)
+ fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
+ os.chmod(tmp, 0o600)
+ with os.fdopen(fd, "w", encoding="utf-8") as fh:
+     fh.write(json.dumps(record))
+ os.replace(tmp, path)
```

## 12. Key Takeaways for Learners

- "Atomic write via temp file plus rename" is safe only when the temporary file is created exclusively and unpredictably.
- High-level file helpers such as `Path.write_text()` follow symlinks; security-sensitive writes need explicit flags.
- Predictable paths in a user-writable directory are a local privilege boundary, not an implementation detail.
- File permissions are part of the vulnerability: an unset `chmod` leaves runtime state readable by other users.
- Validate the impact claim by checking whether the written data can be redirected into a dangerous sink (for example, process signalling).

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` |

## 14. References

- CWE-59: Improper Link Resolution Before File Access ('Link Following') — https://cwe.mitre.org/data/definitions/59.html
- CWE-377: Insecure Temporary File — https://cwe.mitre.org/data/definitions/377.html
- CWE-732: Incorrect Permission Assignment for Critical Resource — https://cwe.mitre.org/data/definitions/732.html
- Python documentation: `tempfile.mkstemp` and `os.replace`
- POSIX `open(2)`: `O_EXCL` and `O_NOFOLLOW`
