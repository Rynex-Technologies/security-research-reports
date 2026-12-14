# Module-wide TLS certificate validation bypass exposes administrative credentials to interception

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-012 |
| **Category** | Source Code Review |
| **Severity** | High |
| **CVSS v3.1** | 7.4 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`) |
| **CWE** | CWE-295: Improper Certificate Validation |
| **OWASP** | Not applicable. |
| **Affected Component** | A first-party PowerShell disaster-recovery module that manages a virtualization platform over HTTPS |
| **Status** | Reported |

---

## 1. Executive Summary

A PowerShell recovery module disables TLS peer-certificate validation for every HTTP client it uses, for the entire lifetime of the imported module. Because the same module builds HTTP Basic authentication headers from administrator credentials, anyone who can intercept the operator's network traffic can present any certificate and receive those credentials in reversible encoding. The module also weakens the certificate policy process-wide on one PowerShell edition, affecting unrelated HTTPS traffic in the same process.

## 2. Vulnerability Description

At import time the module turns off certificate checking unconditionally: on modern PowerShell it sets the default `SkipCertificateCheck` value for all `Invoke-RestMethod` and `Invoke-WebRequest` calls, and on Windows PowerShell it installs a trust-all certificate policy on the process' service point manager. The setting is module-global rather than per call or per appliance, and there is no trust store, thumbprint check, pinning, warning, or opt-in parameter.

Administrative cmdlets exported by the module send HTTP Basic credentials over this unverified channel. Basic authentication is only Base64-encoded, so interception is equivalent to credential disclosure. Additional bypasses exist for the module's auxiliary file-transfer and HTTP helper invocations. The Windows PowerShell branch is broader still, because it changes certificate handling for the whole host process rather than for the module's own clients.

## 3. Affected Component

- Application / module: a first-party PowerShell module used to recover and reconfigure a virtualization management platform
- Endpoint or file: module import script `modules/recovery/Recovery.psm1` (module-relative name); outbound HTTPS calls to the platform's management endpoints
- Version: `Not disclosed`

## 4. Root Cause Analysis

The module applies a global TLS policy at import time:

```powershell
If ($PSEdition -eq 'Core') {
    $Script:PSDefaultParameterValues = @{
        "invoke-restmethod:SkipCertificateCheck" = $true
        "invoke-webrequest:SkipCertificateCheck" = $true
    }
} else {
    # trust-all policy installed for the whole process
    [System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
}
```

Risky elements:

- The defaults are stored at script scope, so they apply to every call made after import, not just to the recovery operation in progress.
- `SkipCertificateCheck = $true` removes chain, hostname, and expiry validation for both common HTTP cmdlets.
- The legacy branch replaces `ServicePointManager::CertificatePolicy` with a policy that accepts any certificate, altering TLS behaviour for unrelated .NET clients in the same process.
- No compensating control exists: no configurable trust store, no thumbprint comparison, no pinning, and no warning when validation is bypassed.

The module's header helper (`New-AuthHeader`) constructs an HTTP Basic `Authorization` value from a plain username and password. Exported cmdlets such as `Add-ExtraManagerNode` and `Remove-UnresponsiveHosts` reuse that header when calling the platform endpoints. The same module also invokes an OVF deployment utility with `--noSSLVerify` and `curl` with `-k` in some paths, extending the bypass beyond the HTTP cmdlets.

## 5. Prerequisites and Attack Scenario

- The attacker must be positioned on the network path between the operator and the management endpoint (for example a rogue wireless network, ARP or DNS spoofing, or a compromised proxy).
- The operator runs a documented recovery cmdlet from the module, as part of a normal recovery workflow.
- No credentials, privileges, or additional interaction are required from the attacker.

Attack narrative: an operator on a jump host starts a recovery cmdlet that re-registers a management node. A network middleman answers the HTTPS connection with a self-signed certificate. The module accepts it silently, the cmdlet proceeds as if the call succeeded, and the attacker records the `Authorization` header, which contains the administrator username and password.

## 6. Steps to Reproduce

1. Generate a self-signed certificate with a subject alternative name for `127.0.0.1`.
2. Start a local HTTPS listener on `https://127.0.0.1:<PORT>` that logs every received request, including the `Authorization` header, and answers a simple management API path with JSON.
3. In a fresh PowerShell session that has **not** imported the module, issue an HTTPS request to the listener. Confirm that the request fails with an untrusted-root certificate error and that the listener log stays empty.
4. In a second session, import the unmodified module and call a real exported cmdlet, passing a backup-derived data file whose management host is set to `127.0.0.1:<PORT>`. Answer the cmdlet's interactive prompt for the node identifier.
5. Read the listener log. Confirm that the request succeeded and that the `Authorization` header contains a Base64 Basic credential.
6. Decode the header and confirm it contains the administrator username and password.
7. Optionally, have the listener answer with a realistic platform version so the cmdlet proceeds further and observe several credentialed API calls, all carrying the same header.

## 7. Proof of Concept

Baseline request from a session without the module imported:

```text
---> System.Security.Authentication.AuthenticationException:
     The remote certificate is invalid because of errors in the certificate chain: UntrustedRoot
```

Captured request after importing the unmodified module and calling the exported cmdlet:

```json
{"method":"GET","path":"/api/v1/node","authorization":"Basic [REDACTED]","accept":"application/json","peer":"127.0.0.1"}
```

Decoded credential:

```text
administrator:[REDACTED]
```

The listener also received a small number of follow-on requests to management paths (node status, cluster status, trust-management certificates, and a service start action), each carrying the same Basic credential.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Requested the local HTTPS listener from a clean PowerShell session | Request rejected with an untrusted-root certificate error; listener log remained empty |
| E-02 | Imported the unmodified module and queried the module default parameter values | `SkipCertificateCheck` defaults were set to `$true` for both HTTP cmdlets |
| E-03 | Called a real exported recovery cmdlet against the listener | Request completed successfully against the self-signed certificate |
| E-04 | Inspected the listener log | `Authorization: Basic` header present and reversible to the administrator credential |
| E-05 | Repeated the run with a realistic version response | Several credentialed API calls captured with the same header |
| E-06 | Statically reviewed the legacy PowerShell branch | Trust-all certificate policy assigned process-wide; not executed because that edition was unavailable in the test environment |

## 9. Impact

- **Confidentiality:** High. Administrator credentials for the management endpoints are disclosed in reversible form, granting full control of the platform.
- **Integrity:** High. The attacker can modify requests and responses inside the recovery workflow, influencing restore and reconfiguration operations.
- **Availability:** None directly, although tampering during a recovery window can disrupt the recovery itself.
- **Business impact:** Compromise of the management plane of a virtualization environment, potentially during a disaster-recovery event when monitoring and oversight are reduced. The legacy PowerShell branch additionally weakens TLS for unrelated HTTP clients in the same process.

## 10. Severity Justification

- **AV:N** — the attacker operates from the network path and needs no local access.
- **AC:H** — the attacker must obtain a man-in-the-middle position, which is not always achievable.
- **PR:N** — no privileges are required; the attacker only waits for the operator to run the tooling.
- **UI:N** — the operator performs the documented recovery action; no unusual user action is needed.
- **S:U** — the impact stays within the affected module and the credentials it handles.
- **C:H / I:H / A:N** — credentials and the integrity of recovery API traffic are exposed; there is no direct availability primitive.

## 11. Remediation

1. Remove both global bypasses. Validate certificates by default and fail closed when validation fails.
2. If appliances legitimately use self-signed certificates, support an explicit trust store or a `-TrustedCertificateThumbprint` parameter, plus an explicit `-SkipCertificateCheck` switch that defaults to `$false` and emits a warning when used.
3. Remove the `--noSSLVerify` flag from the OVF deployment utility and `-k` from `curl` unless the operator explicitly opts in for one specific call.
4. Replace Basic authentication with a token-based scheme where the platform supports it, and treat recovery credentials as secrets rather than plain strings.

```diff
- $Script:PSDefaultParameterValues["invoke-restmethod:SkipCertificateCheck"] = $true
- [System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
+ # certificates are validated by default; fail closed on an untrusted chain
+ param(
+     [switch]$SkipCertificateCheck = $false,
+     [string]$TrustedCertificateThumbprint
+ )
+ # when a thumbprint is supplied, compare it to the presented certificate
+ # and abort the call on mismatch
```

## 12. Key Takeaways for Learners

- Certificate validation is often disabled once, globally, "to make the tool work" — search module initialisation code, not just individual request sites.
- A security setting applied at import time silently changes the behaviour of every later call; scope matters as much as the setting itself.
- Basic authentication turns any TLS interception into full credential disclosure, because Base64 is encoding, not encryption.
- When reviewing recovery or deployment tooling, trace how credentials are built and which transport options (`--noSSLVerify`, `-k`) reach the wire.
- A trustworthy PoC shows both sides: a normal client rejecting the certificate and the affected client accepting it.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` |

## 14. References

- CWE-295: Improper Certificate Validation — https://cwe.mitre.org/data/definitions/295.html
- OWASP Transport Layer Security Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
- RFC 5280: Internet X.509 Public Key Infrastructure Certificate and CRL Profile
- RFC 6125: Representation and Verification of Domain-Based Application Service Identity
