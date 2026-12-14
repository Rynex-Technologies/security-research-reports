# Backend Log Written to a Predictable Temp Path with Symlink-Following Open

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-003 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 5.3 (`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L`) |
| **CWE** | CWE-59: Improper Link Resolution Before File Access ('Link Following'); CWE-377: Insecure Temporary File |
| **OWASP** | Not applicable. |
| **Affected Component** | Server-launcher component of a Python command-line tool |
| **Status** | Reported |

---

## 1. Executive Summary

A command-line tool launches a backend server process and redirects that process's standard output and error to a fixed log file in the system temporary directory. The file name is deterministic and the file is opened with a truncating, symlink-following mode. Any local user who can create a file in the temporary directory can pre-plant a symbolic link, causing the backend's output to be captured in, or to overwrite, a file of the attacker's choosing.

## 2. Vulnerability Description

The launcher computes its log path as `<temp directory>/backend.log`. The temporary directory is world-writable, and the file name never changes between runs. The path is opened with a mode that truncates the target and follows symbolic links, and the resulting descriptor is handed to the child process as its standard output and error stream.

Because no unique name, exclusive creation flag, or no-follow flag is used, a local attacker can create that exact path in advance as a symbolic link. When the victim starts the backend, the launcher follows the link, truncates the link target, and writes all backend diagnostics there. The same predictable path is also used later to read the log tail, so a planted file influences what the operator sees after a failed start.

## 3. Affected Component

- Application / module: server launcher (`server_launcher`) in the tool's command-line package
- Endpoint or file: `<temp directory>/backend.log`
- Version: `Not disclosed`

## 4. Root Cause Analysis

```python
# Log path is fixed and predictable, inside a world-writable directory
self._log_path = os.path.join(tempfile.gettempdir(), "backend.log")
...
# "w" truncates and follows symlinks; no O_EXCL / O_NOFOLLOW / mkstemp
with open(log_path, "w", encoding="utf-8") as log_handle:
    return subprocess.Popen(
        command,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        start_new_session=start_new_session,
    )
```

- `tempfile.gettempdir()` is typically `/tmp`, mode 1777, where any local user may create entries.
- The literal name `backend.log` is identical on every run, so it can be predicted and pre-planted.
- `open(..., "w")` truncates and follows symlinks, giving an attacker control of both the target file and its prior contents.
- No `mkstemp`, `O_CREAT | O_EXCL`, or `O_NOFOLLOW` is used, and no per-user private directory is created.

The log-read helper (`_read_log_tail`) reads the same predictable path, extending the impact to the operator's diagnostics view.

## 5. Prerequisites and Attack Scenario

- Any local user on the same host who can create files in the system temporary directory.
- The victim runs a command that starts the backend through the launcher.

Attack narrative: the attacker creates `/tmp/backend.log` as a symlink to a file the victim can write. The victim starts the backend normally. The launcher follows the link, truncates that file, and directs the backend's standard output and error into it. The attacker then reads the captured startup diagnostics or destroys the victim's prior file contents.

## 6. Steps to Reproduce

1. Install the tool from source in a virtual environment so the real command-line entry point is available.
2. In one terminal acting as the attacker, create a target file, make it writable by the victim, remove any existing log path, and create a symbolic link at the predictable log path pointing to the target file.
3. Make the backend fail to start so it emits diagnostics: occupy the backend's default port with a listener.
4. In a second terminal acting as the victim, run the normal backend start command.
5. As the attacker, read the target file and confirm it contains the backend's error output.
6. Confirm the predictable path is still a symbolic link to the attacker's target.

## 7. Proof of Concept

Attacker setup and victim run (paths and the port generalized):

```bash
# attacker
echo "ORIGINAL TARGET" > /tmp/victim-output.txt
chmod 666 /tmp/victim-output.txt
rm -f /tmp/backend.log
ln -s /tmp/victim-output.txt /tmp/backend.log

# victim
tool start-server --startup-timeout 60
```

The CLI reported the failure and pointed at the predictable path:

```text
Error: Server process exited with code 3 during startup. See logs: /tmp/backend.log
```

The attacker's chosen file received the backend's error stream:

```text
ERROR:    error while attempting to bind on address ('<loopback>', <port>): address already in use
No default environment files found. Using system environment variables only.
WARNING: Frontend not found!
```

The predictable path remained a symlink to the attacker's file after the run.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Pre-created the predictable log path as a symlink to a victim-writable file | Link created successfully in the world-writable temp directory |
| E-02 | Started the backend as the victim with the port occupied | Backend failed to start and pointed to the predictable log path |
| E-03 | Read the attacker-chosen target file | Contained the backend's standard error output |
| E-04 | Re-checked the predictable path | Still a symlink to the attacker's target |

## 9. Impact

- **Confidentiality:** Low — backend startup diagnostics (paths, configuration warnings, provider errors) are disclosed to the attacker.
- **Integrity:** Low — the log file is truncated and can be redirected into another file the victim can write.
- **Availability:** Low — prior diagnostics are destroyed and the log may be redirected.
- **Business impact:** Local users can read or destroy operational diagnostics and redirect backend output, complicating incident response and leaking configuration details.

## 10. Severity Justification

The vector `AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L` (5.3) reflects a local attacker (`AV:L`), no race condition needed because the symlink can be planted in advance (`AC:L`), an ordinary local account (`PR:L`), and no victim interaction beyond starting the backend (`UI:N`). Scope is Unchanged because effects stay on the local host. Confidentiality, Integrity, and Availability are all Low, matching the limited diagnostic disclosure and file truncation.

## 11. Remediation

1. Create the log with a unique name and restrictive permissions, then pass that exact path to the child and store it for later reads.
2. Alternatively, open with `O_CREAT | O_EXCL | O_NOFOLLOW` in a private per-user directory.

```python
fd, log_path = tempfile.mkstemp(prefix="backend-", suffix=".log")
os.chmod(log_path, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as log_handle:
    process = subprocess.Popen(command, stdout=log_handle, stderr=subprocess.STDOUT, ...)
```

Also update `self._log_path` to the unique path so `_read_log_tail` reads the correct file.

## 12. Key Takeaways for Learners

- A deterministic filename inside a shared temporary directory is a classic local attack surface.
- `open(path, "w")` both truncates and follows symlinks; neither behavior is usually intended for logs.
- `mkstemp` plus `0600` removes predictability and protects contents.
- Check every consumer of the same path: a log reader that trusts the path inherits the flaw.
- Local low-severity bugs still matter in multi-user or shared build hosts.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | Not provided in the original report. |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-59: Improper Link Resolution Before File Access ('Link Following')
- CWE-377: Insecure Temporary File
- OWASP: Insecure Temporary File
