# Predictable lock-file path followed through symlinks when a model is opened

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-015 |
| **Category** | Source Code Review |
| **Severity** | Low |
| **CVSS v3.1** | 3.5 (`CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:N/I:L/A:L`) |
| **CWE** | CWE-59: Improper Link Resolution Before File Access ('Link Following') |
| **OWASP** | Not applicable. |
| **Affected Component** | Model monitor and model-open path in an SDL/ASN.1 model compiler |
| **Status** | Reported |

---

## 1. Executive Summary

An SDL/ASN.1 model compiler stores a per-model lock file at a predictable path next to the model and accesses it with ordinary file opens. Because the open call follows symbolic links and does not verify ownership, a local attacker who can write to the model directory can pre-plant a link so that the lock write lands on a different writable file and overwrites it with a small JSON record. The impact is limited to local integrity and availability, because the attacker needs local write access and the victim must open the model.

## 2. Vulnerability Description

When a model is opened or built, the toolchain creates or checks a lock file derived from the model path. The derived path is deterministic: a hidden file in the model's directory whose name is based on the model file name plus a fixed suffix. The lock helpers use plain file opens without exclusive creation, without refusing to follow symbolic links, and without checking that the existing path is a regular file owned by the expected user.

If an attacker pre-creates that path as a symlink to another file the victim can write, the lock record is written through the link into the attacker-chosen target. The attacker also controls the small structured payload written into the target. The lock operation reports success, so the victim has no indication that an unrelated file was modified.

## 3. Affected Component

- Application / module: model monitor and model loader of an SDL/ASN.1 model compiler (`/app/model_monitor.py`, opened from `/app/compiler.py`)
- Endpoint or file: lock file `<model-dir>/.<model>.lock`, derived from the model path
- Version: `Not disclosed`

## 4. Root Cause Analysis

The original report describes the vulnerable helpers rather than quoting them. The lock path is computed deterministically from the model path, and both the existence check and the acquisition use plain `open()` calls with no `O_NOFOLLOW`, no `O_EXCL`, and no symlink or ownership validation. The following sketch reproduces that logic only:

Illustrative example (not from the affected system):

```python
def lock_path(model_dir, model_name):
    # deterministic, attacker-predictable path next to the model
    return os.path.join(model_dir, f".{model_name}.lock")

def acquire_lock(model_dir, model_name):
    path = lock_path(model_dir, model_name)
    with open(path, "w") as fh:  # follows symlinks; no O_EXCL / O_NOFOLLOW
        fh.write(json.dumps({"pid": os.getpid(), "user": getpass.getuser()}))
    return True
```

Risky elements:

- The path is fully predictable: same directory, same base name, fixed suffix.
- `open(path, "w")` follows a pre-existing symlink and truncates the link target.
- No exclusive creation means an existing file or link is accepted instead of rejected.
- No ownership or link check distinguishes the tool's own lock file from an attacker-planted link.
- The written payload is a small JSON record, so the attacker controls the content written to the target.

## 5. Prerequisites and Attack Scenario

- The attacker can write to the directory that contains the model, either as the same local user or through a group/world-writable location.
- The attacker supplies the model, or a sibling file such as a configuration file, and can plant the lock path before the victim opens the model.
- The victim opens or builds the model with the toolchain, in a normal local or CI workflow.
- The attacker must plant a link with plausible lock content before the open occurs.

Attack narrative: an attacker delivers a model together with a planted hidden lock symlink pointing at another writable file in the victim's workspace. When the victim opens the model, the toolchain writes its lock record through the link and overwrites the target, then continues normally.

## 6. Steps to Reproduce

1. Start the isolated verification container from the workspace root with networking disabled, so the pinned toolchain is used unchanged.
2. Prepare a model under test in the mounted workspace and plant a symlink at the predictable lock path pointing to a file outside the model directory.
3. Run the supplied reproduction driver inside the container; it calls the real model-open and lock-acquisition code paths.
4. Observe the printed lock path, the state of the path before acquisition, the return value of the lock acquisition, the state after acquisition, and the content of the outside file.
5. Confirm that the driver reports that the outside file was overwritten.

## 7. Proof of Concept

Expected driver output:

```text
LOCK_PATH=<WORKSPACE>/.victim.mdl.lock
BEFORE: is_symlink=True
acquire_lock() -> True
AFTER: is_symlink=True
AFTER outside content: {"pid": <PID>, "user": "root"}
OUTSIDE_FILE_OVERWRITTEN=True
```

The synthetic marker used by the driver is a harmless placeholder and can be replaced with any benign string, provided the surrounding syntax is unchanged.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Reviewed the lock helpers in the model monitor module | Deterministic lock path and plain `open()` with no `O_NOFOLLOW`/`O_EXCL` |
| E-02 | Ran the reproduction driver in the isolated container | Lock path resolved inside the model directory and was already a symlink before acquisition |
| E-03 | Called the lock acquisition on the planted path | Returned success and the path remained a symlink afterwards |
| E-04 | Inspected the linked target file | Contained the tool's JSON lock record (`pid`, `user`) instead of its original content |
| E-05 | Searched for an upstream fix or a duplicate for the same sink | No matching upstream fix or duplicate found for this sink |

## 9. Impact

- **Confidentiality:** None. The lock content is a small process record and the operation does not read victim data.
- **Integrity:** Low. An arbitrary victim-writable file can be overwritten with a small JSON record controlled by the attacker.
- **Availability:** Low. The overwritten file's previous content is lost, which can break a configuration or state file consumed by another tool.
- **Business impact:** Local corruption of configuration or state inside a developer workspace or CI runner. The impact is bounded by the need for local write access to the model directory, victim interaction, and the small fixed-shape payload.

## 10. Severity Justification

- **AV:L** — the attacker needs local write access to the model directory.
- **AC:H** — the attacker must plant a symlink with plausible lock content before the victim opens the model.
- **PR:L** — some local write privilege is required.
- **UI:R** — the victim must open the model.
- **S:U** — the effect stays within the local filesystem.
- **C:N / I:L / A:L** — an outside file is overwritten with a small JSON record; there is no confidentiality impact and only limited integrity and availability impact.

## 11. Remediation

1. Create lock files with `os.open(path, O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)` in a dedicated lock directory.
2. Verify that the path is not a symlink before reading an existing lock, and check ownership.
3. Validate the JSON structure before using lock content.
4. Defence in depth: place lock files outside attacker-writable model directories where possible, and fail closed on any unexpected path type.

```diff
- fh = open(path, "w")            # follows symlinks, truncates the target
+ fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
+ fh = os.fdopen(fd, "w", encoding="utf-8")
  fh.write(json.dumps({"pid": os.getpid(), "user": getpass.getuser()}))
```

## 12. Key Takeaways for Learners

- Predictable file names in shared or attacker-influenced directories are link-following targets even when the file content looks harmless.
- `O_EXCL` plus `O_NOFOLLOW` is the minimal safe pattern for creating a lock file.
- An operation that returns success can still have written to the wrong file; verify the path type, not just the return value.
- Model and configuration files delivered by third parties should be treated as untrusted input, including their sibling paths.
- A containerised, network-isolated reproduction keeps the test honest when the toolchain is complex.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` |

## 14. References

- CWE-59: Improper Link Resolution Before File Access ('Link Following') — https://cwe.mitre.org/data/definitions/59.html
- CWE-377: Insecure Temporary File — https://cwe.mitre.org/data/definitions/377.html
- POSIX `open(2)`: `O_CREAT`, `O_EXCL`, `O_NOFOLLOW`
- Python documentation: `os.open` and `os.fdopen`
