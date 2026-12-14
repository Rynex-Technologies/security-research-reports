# Command Injection Through Backup-Derived Values in Recovery Deployment Cmdlets

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-009 |
| **Category** | Source Code Review |
| **Severity** | High |
| **CVSS v3.1** | 7.3 (`CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H`) |
| **CWE** | CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') (also CWE-94: Improper Control of Generation of Code) |
| **OWASP** | Not applicable. |
| **Affected Component** | Instance-recovery PowerShell module for a virtualization management platform |
| **Status** | Reported |

---

## 1. Executive Summary

An instance-recovery PowerShell module builds operating-system commands by concatenating values taken from a recovered management backup and from operator input, then executes the resulting text with `Invoke-Expression`. A crafted value in the backup, such as an appliance hostname, can break out of a quoted argument and append an arbitrary command that runs with the recovery administrator's privileges. Because recovery is a high-privilege, time-sensitive operation, a malicious backup can turn a routine restore into full compromise of the jump host.

## 2. Vulnerability Description

Several exported cmdlets in the recovery module construct a single command string from a template, interpolating values such as the appliance name, datastore, and management address. The data originates in an extracted recovery-data JSON file, which in turn is produced from a backup. The recovery workflow is: extract data from a backup, then deploy the appliance OVA using the extracted values.

The module passes the assembled string to `Invoke-Expression`, which parses and runs it as PowerShell code. No quoting, escaping, or argument-array separation is applied to the interpolated values. A value containing a double quote closes the intended argument, a semicolon starts a new command, and a comment character hides the leftover template text so the expression still parses. The injected command executes in the same job as the legitimate deployment command.

The same unescaped string-building pattern appears in several related cmdlets and in adjacent SSH and HTTP command builders, so the defect is not confined to a single deployment path.

## 3. Affected Component

- Application / module: Instance-recovery PowerShell module, exported OVA deployment and restore cmdlets
- Endpoint or file: Recovery-data extraction and deployment cmdlets (placeholder names `New-ExtractRecoveryData`, `New-ApplianceOvaDeployment`, `New-ManagerOvaDeployment`, `Invoke-Restore`)
- Version: `Not disclosed`

## 4. Root Cause Analysis

```powershell
$command = '"<install path>\ovf-tool.exe" ... --name="' +
           $applianceVmName + '" --datastore="' + $vmDatastore + '" ...'
$scriptBlock = { Invoke-Expression "& $using:command" }
```

- The command text is assembled with string concatenation. The values are placed inside double quotes in the template, but any double quote inside a value terminates the quoted region early.
- `$applianceVmName` is populated from the extracted recovery-data file, which is written during backup extraction. The extraction cmdlet copies the backup's `vmName` field into the JSON without constraining its characters.
- `Invoke-Expression` interprets the final string as code, so `;` starts a new statement and `#` comments out the remainder of the template.
- No validation, escaping, or allow-list check is applied to hostnames, IP addresses, or datastore names before interpolation.
- The same pattern is repeated in other deployment and restore cmdlets and in additional command builders in the module.

## 5. Prerequisites and Attack Scenario

- **Attacker position:** The attacker supplies the backup that the operator restores (for example through an untrusted remote backup source), or has local write access to the extracted recovery-data JSON on the jump host.
- **Victim action:** An administrator runs the documented recovery workflow: extract data from the backup, then deploy the appliance OVA.
- **Conditions:** The deployment cmdlet reads the crafted field and builds the command string without escaping it.

An attacker embeds a payload in the appliance hostname field of a backup's management address map. The backup may be encrypted and still carry the payload, because the value is copied into the extracted data after decryption. When the administrator runs the extraction cmdlet, the payload lands in the recovery-data JSON. When the administrator then runs the OVA deployment cmdlet, the module assembles the deployment command with the crafted name and passes it to `Invoke-Expression`; the injected command runs as the administrator. The attacker can also skip the backup step and edit the extracted JSON directly on the jump host.

## 6. Steps to Reproduce

These steps follow the two deterministic paths used in the original report. Both use the unmodified module and write only a harmless marker file.

1. Prepare a PowerShell 7 environment with the recovery module available, and a working directory for the reproduction.
2. **Path A — tamper with extracted data:**
   1. Inspect the appliance name field in a crafted copy of the extracted recovery-data JSON and confirm it contains the injection payload.
   2. Remove any previous marker file, run the real appliance-deployment cmdlet, and answer the prompt that selects the appliance.
   3. Observe that the marker file is created by the injected command. A missing external deployment utility produces an expected, harmless error.
   4. Repeat with clean data and confirm that no marker file is created.
3. **Path B — full chain from a malicious backup:**
   1. Build a synthetic encrypted backup whose management address map contains the payload in the appliance hostname field.
   2. Run the real backup-extraction cmdlet and confirm the payload appears in the extracted recovery-data JSON.
   3. Run the real OVA deployment cmdlet against that data and confirm the injected command executes.

## 7. Proof of Concept

```sh
# Inspect the attacker-controlled value in the extracted data
jq -r '.workloadDomains[0].applianceNodes[0].vmName' extracted-recovery-data.json

# Expected output:
# appliance" ; /bin/echo INJECTION_MARKER > /tmp/injection-marker ; #
```

```sh
# Run the real deployment cmdlet against the crafted data
rm -f /tmp/injection-marker
printf '1\n' | pwsh -NoProfile -File ./run-deployment.ps1
cat /tmp/injection-marker
```

Expected output excerpt:

```text
[INFO] Deploying appliance OVA
ObjectNotFound: The deployment utility was not found at the configured path ...
[NOTE] Completed deployment task
Command : Invoke-Expression "& $using:command"
INJECTION_MARKER
```

The final line is the attacker's command executing inside the module. A control run with clean data produces the same deployment-utility error but no marker file.

For the full chain, the synthetic backup carries the same payload in the management address map:

```text
Injected vmName: appliance" ; /bin/echo BACKUP_MARKER > /tmp/backup-marker ; #
[INFO] Creating extracted-recovery-data.json
[NOTE] Completed extraction task
[INFO] Deploying appliance OVA
[NOTE] Completed deployment task
BACKUP_MARKER
```

Two real module cmdlets — extraction and deployment — produced the second marker without any modification to the module.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Inspected the crafted recovery-data JSON | The appliance name field contained a quote, command separator, and comment payload |
| E-02 | Ran the real deployment cmdlet with crafted data | The injected marker file was created |
| E-03 | Ran the same cmdlet with clean data | No marker file was created; only the expected deployment-utility error appeared |
| E-04 | Built a synthetic encrypted backup with the payload in the management address map | The backup was created with synthetic data only |
| E-05 | Ran the real extraction cmdlet on that backup | The payload was copied into the extracted recovery-data JSON |
| E-06 | Ran the real deployment cmdlet on the extracted data | The injected command executed and created a second marker file |

## 9. Impact

- **Confidentiality:** High. The injected command runs with the recovery administrator's privileges and can read recovery credentials and platform secrets.
- **Integrity:** High. The attacker can modify files and platform state on the jump host and potentially interfere with the recovered environment.
- **Availability:** High. Arbitrary command execution can disrupt the recovery process or the recovered platform.
- **Business impact:** Full compromise of the jump host during a high-privilege recovery window, theft of recovery credentials, and potential interference with the restored management environment.

## 10. Severity Justification

The original report assigns **7.3 (High)** with the vector `CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H`.

- `AV:L` — the base case assumes a local user who can write the extracted recovery data, or supply the backup through a local workflow.
- `AC:L` — a single crafted value is sufficient; no race or unusual configuration is required.
- `PR:L` — the attacker needs low privileges to influence the recovery data.
- `UI:R` — the administrator must run the documented recovery cmdlet.
- `S:U` — execution stays within the operator's security context.
- `C:H`, `I:H`, `A:H` — arbitrary command execution as an administrator.

The original report also documents realistic uplift scenarios outside the base score: an attacker-supplied backup without local access would justify `PR:N` and a score of 7.8, and delivery over the network would justify `AV:N` and a score of 8.8. These are presented as plausible variants, not as the assigned base score. The base score and vector are retained.

## 11. Remediation

1. **Immediate fix:** Stop using `Invoke-Expression` for generated commands. Invoke the deployment utility with `Start-Process` and an argument array, or call it directly with separate arguments.
2. **Input validation:** Validate and escape every interpolated value, rejecting quotes, semicolons, ampersands, pipes, backticks, dollar signs, and newlines. Constrain hostnames and IP addresses to a strict allow-list pattern.
3. **Structured data:** Treat every backup-derived field as untrusted even when the backup is encrypted, and parse the extracted data with a schema rather than free-form string assembly.
4. **Consistency:** Apply the fix to every cmdlet and to the adjacent SSH and HTTP command builders that share the pattern, and add regression tests with hostile values.

```diff
- $command = '"<install path>\ovf-tool.exe" ... --name="' + $applianceVmName + '" ...'
- $scriptBlock = { Invoke-Expression "& $using:command" }
+ if ($applianceVmName -notmatch '^[A-Za-z0-9._-]{1,63}$') {
+     throw "Invalid appliance name"
+ }
+ Start-Process -FilePath $ovfToolPath -Wait -ArgumentList @(
+     '--name', $applianceVmName,
+     '--datastore', $vmDatastore
+ )
```

## 12. Key Takeaways for Learners

- **Treat backup-derived values as attacker-controlled.** Encryption protects the transport, not the integrity of the contents once an untrusted party can supply the backup.
- **`Invoke-Expression` turns data into code.** Any command constructed by concatenation is a code-generation sink.
- **Quotes are not escaping.** Placing a value inside double quotes does not neutralize embedded quotes or separators.
- **Demonstrate the full chain.** Showing both the direct local-tamper path and the backup-supply-chain path makes the prerequisite question concrete.
- **Keep the PoC harmless.** Writing a marker file proves execution without deploying a destructive payload.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` (no later release or fix identified in the repository) |

## 14. References

- CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') — https://cwe.mitre.org/data/definitions/78.html
- CWE-94: Improper Control of Generation of Code ('Code Injection') — https://cwe.mitre.org/data/definitions/94.html
- OWASP: Command Injection — https://owasp.org/www-community/attacks/Command_Injection
- OWASP: OS Command Injection Defense Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
