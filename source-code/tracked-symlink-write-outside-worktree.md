# Arbitrary File Write Outside the Working Tree via a Tracked Destination Symlink

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-002 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 6.5 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N`) |
| **CWE** | CWE-59: Improper Link Resolution Before File Access ('Link Following') |
| **OWASP** | Not applicable. |
| **Affected Component** | JavaScript git library, tree-apply path used by cherry-pick and stash-apply |
| **Status** | Reported |

---

## 1. Executive Summary

A JavaScript implementation of git resolves and writes tree entries without rejecting a tracked symbolic link at the destination path. When a victim applies a commit from an attacker-controlled repository, an entry whose path is a dangling symlink causes the library to write file content through the link, outside the cloned working tree. The attacker controls both the bytes written and the location, which can overwrite sensitive files on the victim's machine.

## 2. Vulnerability Description

When applying tree changes, the library's apply routine checks only the leading path components for symlinks, then handles the final path as follows: it tests whether the path exists, removes it if it does, and writes the new blob content.

The existence check follows symbolic links. If the final path is a *dangling* symlink (a link whose target does not exist), the existence check returns false, so the protective delete is skipped. The subsequent write also follows the link, so the blob content lands at the link target instead of replacing the link. Because the link target may be anywhere the victim can write, the write escapes the working tree.

The checkout code path uses a non-following stat (`lstat`) and removes an existing symlink before writing, so the flaw is specific to the tree-apply path used by cherry-pick and stash-apply.

## 3. Affected Component

- Application / module: tree-change application utility and the cherry-pick / stash commands that call it
- Endpoint or file: `tree_entry_applier` module, `apply_tree_changes` write branch
- Version: `Not disclosed`

## 4. Root Cause Analysis

The vulnerable logic is simplified below with neutral identifiers:

```js
if (await fs.exists(currentFilepath)) {   // stat() semantics: follows symlinks
  await fs.rm(currentFilepath)            // skipped when the link is dangling
}
await fs.write(currentFilepath, object)   // writeFile() semantics: follows symlinks
```

- `fs.exists` behaves like `stat` and follows symlinks; a dangling link is reported as absent.
- The removal that would replace the link is therefore skipped.
- `fs.write` follows the link and writes the blob to the link target.
- The leading-path symlink guard explicitly excludes the final segment, so the destination itself is never checked.

## 5. Prerequisites and Attack Scenario

The attacker publishes a repository with two commits:

- Commit A tracks a symbolic link whose target is a path outside the working tree.
- Commit B replaces that link with a regular blob of the attacker's choosing.

The victim clones the repository and runs a normal cherry-pick (or stash-apply) of commit B. No local modifications are needed; the repository is clean and the dangling, tracked symlink is not flagged as a local change. After the operation, the attacker's bytes exist at the link target on the victim's machine.

Realistic targets include shell profile files, scheduled-task drop-ins, application configuration, or authorized-key files, giving persistence or code execution as the victim.

## 6. Steps to Reproduce

1. On a machine with a current Node.js runtime and system git installed, obtain a copy of the library at a version that contains the vulnerable apply path.
2. Build a malicious repository with system git: commit A tracks a symbolic link named `link` pointing to a path outside the worktree; commit B replaces `link` with a regular file containing attacker-chosen text.
3. Serve the repository over a real smart-HTTP git server (for example, the standard git HTTP backend) on the loopback interface.
4. As the victim, clone the repository using the library into a scratch work directory.
5. As the victim, invoke the library's cherry-pick operation on commit B.
6. Inspect the symlink target path outside the cloned repository and confirm the attacker's content was written there.

The same result was obtained against a locally built source checkout and against a published package build.

## 7. Proof of Concept

Representative captured output from the local reproduction (hosts, ports, and commit identifiers generalized):

```text
[1] cloning http://<loopback>:<port>/M.git -> <work-dir>/victim
[2] resolved attacker commit refs/remotes/origin/evil = <commit>
[3] cherryPick returned
[4] external file exists = true
[4] external file content = "INJECTED-CONTENT"
RESULT: VULNERABLE - attacker-controlled file was written outside the working tree
```

Verification commands showing the file outside the repository and the still-present link:

```bash
ls -l <work-dir>/outside-target
cat  <work-dir>/outside-target
ls -l <work-dir>/victim/link
```

A fixed build would instead report `external file exists = false`, replacing the link with a regular file inside the working tree.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Served an attacker repository over a real smart-HTTP git server | Victim clone completed and contained the tracked symlink |
| E-02 | Ran the library's cherry-pick on the attacker commit | Operation returned normally with no error |
| E-03 | Checked the symlink target path outside the worktree | File existed and contained the attacker's chosen text |
| E-04 | Checked the repository entry after the operation | The path was still a symlink, confirming the write went through it |
| E-05 | Repeated the test against a published package build | Same vulnerable result |

## 9. Impact

- **Confidentiality:** Not directly affected by this write primitive (depends on the chosen target).
- **Integrity:** High — arbitrary attacker-chosen files can be created or overwritten outside the working tree.
- **Availability:** Not directly affected (depends on the chosen target).
- **Business impact:** A routine cherry-pick from an untrusted repository can modify files outside the project, enabling persistence or code execution under the victim's account in developer or CI environments.

## 10. Severity Justification

The vector `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N` (6.5) reflects a network-delivered repository (`AV:N`), a simple two-commit setup (`AC:L`), no privileges (`PR:N`), and a victim who performs the cherry-pick (`UI:R`). Scope is Unchanged because the effect stays within the victim's local account, and only Integrity is High because the attacker can write arbitrary files but no confidentiality or availability loss is inherent. In fully automated pipelines that cherry-pick without a human (`UI:N`), the same vector scores higher; follow-on code execution can add confidentiality and availability effects that are not counted here.

## 11. Remediation

1. Apply the same destination policy used by the checkout path: inspect the final path with `lstat`, remove an existing symlink (or refuse unsafe paths), then write.
2. Prefer delegating to the existing worktree writer so both code paths share one policy.

```diff
- if (await fs.exists(currentFilepath)) {
-   await fs.rm(currentFilepath)
- }
- await fs.write(currentFilepath, object)
+ // reject or replace symlinks at the destination before writing
+ await assertOrRemoveSymlink(currentFilepath)
+ await fs.write(currentFilepath, object)
```

Add regression tests for the symlink-to-blob shape for both cherry-pick and stash-apply.

## 12. Key Takeaways for Learners

- Path traversal protection that checks only leading components leaves the final component unchecked.
- `stat`/`exists` follows symlinks; use `lstat` when deciding whether to remove a path.
- Dangling symlinks are the key: they look "absent" to a following check but still redirect a following write.
- Compare security-sensitive code paths — checkout and apply should share one destination policy.
- A clean, tracked symlink can survive local-change detection, so "the tree is clean" is not a safety signal.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | Not provided in the original report. |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-59: Improper Link Resolution Before File Access ('Link Following')
- CWE-61: UNIX Symbolic Link (Symlink) Following
- OWASP: Path Traversal
