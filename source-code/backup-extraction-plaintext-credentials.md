# Backup Extraction Writes a Complete Credential Vault to a Persistent Plaintext File

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-004 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 5.5 (`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`) |
| **CWE** | CWE-312: Cleartext Storage of Sensitive Information; CWE-732: Incorrect Permission Assignment for Critical Resource |
| **OWASP** | Not applicable. |
| **Affected Component** | Backup-extraction cmdlet in a first-party PowerShell recovery module |
| **Status** | Reported |

---

## 1. Executive Summary

A PowerShell module used for instance recovery decrypts an operator-supplied backup and copies every recovered administrator credential and license key into a plaintext JSON file in the backup's parent folder. The file is created with default permissions, and the cleanup logic that would delete the decrypted archive and extracted tree is disabled. Any local user or process able to read that folder obtains the credentials needed to control the recovered environment.

## 2. Vulnerability Description

The extraction cmdlet decrypts the backup, extracts the credential vault, and loads its contents into a PowerShell object. It then serializes that object — including all passwords and license keys — to a plain JSON file using `ConvertTo-Json | Out-File`. No encryption is applied, no access-control list is hardened, and no warning is emitted. The command block that would remove the decrypted archive and extracted files is commented out, so the sensitive intermediates persist on disk after the cmdlet finishes.

All password parameters in the module are declared as plain `[String]` rather than `[SecureString]`.

## 3. Affected Component

- Application / module: first-party PowerShell module for instance recovery
- Endpoint or file: backup-extraction cmdlet; output file `extracted-recovery-data.json`
- Version: `Not disclosed`

## 4. Root Cause Analysis

```powershell
$recoveryDataObject | Add-Member -NotePropertyName 'passwords' -NotePropertyValue $credentialVaultObject
$recoveryDataObject | ConvertTo-Json -Depth 10 | Out-File "$parentFolder\extracted-recovery-data.json"

#Cleanup
<# Remove-Item -Path "$parentFolder\decrypted-backup.tar.gz" ...
   Remove-Item -Path "$parentFolder\$extractedBackupFolder" -Recurse #>
```

- The credential vault object is added wholesale to the serialized data, so every password and license key is written.
- `Out-File` creates the JSON file with inherited (default) permissions; on the tested platform this was group-readable.
- The cleanup block is inside a comment block, so the decrypted archive and extracted vault file are never deleted.
- Password parameters are plain strings, so secrets are handled without memory protection.

## 5. Prerequisites and Attack Scenario

- An administrator runs the documented extraction cmdlet against an encrypted backup on a recovery jump host.
- A low-privileged local user or process can read the backup's parent directory.

Attack narrative: during recovery, the administrator extracts the backup. The module writes `extracted-recovery-data.json` beside the backup with default permissions and leaves the decrypted tree behind. A local user then reads the JSON and obtains hypervisor root, management SSO administrator, network administrator, and appliance administrator credentials, plus license keys, enough to control the recovered environment.

## 6. Steps to Reproduce

1. Install PowerShell and the supporting utilities on a Linux host and confirm the PowerShell version.
2. From the repository root, build a synthetic encrypted backup fixture using the same encryption form the module expects.
3. Import the real, unmodified module and invoke the extraction cmdlet against the synthetic fixture.
4. Observe the cmdlet's task messages, including the creation of the JSON output file.
5. Inspect the generated JSON and its permissions; confirm the synthetic credential values appear in plaintext and the file is group-readable.
6. Confirm the decrypted archive and extracted vault file remain on disk.

## 7. Proof of Concept

Representative output from the real module execution (values redacted):

```text
=== REAL MODULE IMPORT ===
Imported module version: <version>
=== CALLING REAL CMDLET ===
[INFO] Decrypting Backup
[INFO] Extracting Backup
[INFO] Reading Password Vault
[INFO] Creating extracted-recovery-data.json
[NOTE] Completed Task Export-RecoveryData
```

Inspection of the generated file:

```text
mode=0664 owner=<operator> path=<backup-dir>/extracted-recovery-data.json
HYPERVISOR   root                [REDACTED]
MGMT_SSO     administrator       [REDACTED]
NETWORK      admin               [REDACTED]
APPLIANCE    admin               [REDACTED]
license keys: [REDACTED]
persisting decrypted file: <backup-dir>/credential_vault.json
```

The JSON `passwords` property and the file's group-readable mode were confirmed directly with a JSON query and a `stat`-style permission check.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Built a synthetic encrypted backup fixture | Fixture created with the expected archive layout and vault file |
| E-02 | Ran the real extraction cmdlet | Cmdlet completed and created the JSON output file |
| E-03 | Inspected the JSON output | All synthetic credentials and license keys present in plaintext |
| E-04 | Checked file permissions | Output file was group-readable with default inheritance |
| E-05 | Checked for cleanup | Decrypted archive and extracted vault file remained on disk |
| E-06 | Searched exported cmdlets for the output-file parameter | Many cmdlets consume the plaintext file, extending its lifetime |

## 9. Impact

- **Confidentiality:** High — all infrastructure administrator credentials and license keys are exposed to any local reader.
- **Integrity:** Not directly affected by this finding.
- **Availability:** Not directly affected by this finding.
- **Business impact:** Disclosure of full recovery-environment credentials during a disaster-recovery window; the file is also likely to be copied into tickets, shared folders, or backup locations, widening exposure.

## 10. Severity Justification

The vector `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` (5.5) reflects a local attacker (`AV:L`), default and predictable file handling (`AC:L`), an ordinary local account with read access to the workspace (`PR:L`), and no interaction beyond the administrator running the documented cmdlet (`UI:N`). Scope is Unchanged because the effect stays in the local workspace. Confidentiality is High because administrative credentials are fully exposed; Integrity and Availability are not affected.

## 11. Remediation

1. Do not persist recovered credentials. Keep them in memory, or store them only in an encrypted, access-restricted artifact (for example, platform data protection or an operator-held key).
2. Use `[SecureString]` for password parameters and avoid echoing source lines that contain secrets in error handling.
3. Re-enable and test the cleanup block so the decrypted archive and extracted vault are removed after use, or require explicit opt-in to retain them.
4. Apply restrictive permissions (`icacls` or `chmod 600`) to any credential file and emit a warning when plaintext output is created.

## 12. Key Takeaways for Learners

- Decrypting sensitive data is only half the problem; how it is written back to disk determines exposure.
- Default file permissions are often group- or world-readable in shared recovery workspaces.
- Commented-out cleanup code is a recurring source of persistent sensitive artifacts.
- Search for every sink that serializes a credential object, not just the first one.
- Prefer memory-only handling and secure string types for secret material.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | Not provided in the original report. |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-312: Cleartext Storage of Sensitive Information
- CWE-732: Incorrect Permission Assignment for Critical Resource
- OWASP: Sensitive Data Exposure
