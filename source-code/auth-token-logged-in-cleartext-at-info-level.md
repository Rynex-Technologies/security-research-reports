# Authentication Token Written Verbatim to an INFO-Level Log Line

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-032 |
| **Category** | Source Code Review |
| **Severity** | Low |
| **CVSS v3.1** | 3.5 (`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N`) |
| **CWE** | CWE-532: Insertion of Sensitive Information into Log File |
| **OWASP** | Not applicable |
| **Affected Component** | Credential-storage helper in a model-based code generator |
| **Status** | Reported |

---

## 1. Executive Summary

A code-generation tool stores credentials for a version-control server and, while doing so, writes the full authentication token into an informational log message. The default configuration attaches an informational console handler, so the token appears in terminal output, shared session transcripts, continuous-integration job logs, and any log excerpt pasted into a bug report. Anyone who can read those logs obtains the credential in clear text.

## 2. Vulnerability Description

The credential-storage helper builds a log message that concatenates the server URL with the login token. The message is emitted at INFO level, and the application installs a console handler at INFO level by default, so no special debug configuration is needed for the value to be printed.

The message exists to give a human-readable hint about which machine the credentials apply to. It includes the secret itself, which is not needed for that purpose.

## 3. Affected Component

- Application / module: symbol/credential helper; application logging setup
- Endpoint or file: `/src/symbols.py` (`store_credentials`) and `/src/app.py` (default console handler)
- Version: `Not disclosed`

## 4. Root Cause Analysis

The helper receives the server URL and the token, stores them, and logs the whole credential pair:

```python
def store_credentials(server_url, credential_token):
    ...
    logging.info(
        f"machine {server_url.url().strip()} login token password {credential_token}"
    )
```

- `credential_token` is interpolated directly into the message, so the secret becomes part of the log record.
- The call uses `logging.info`, and the application attaches a console INFO handler during startup, so the record is emitted by default rather than only under verbose settings.
- No redaction, truncation, or hashing is applied before formatting.

Because the log record is formatted as a `.netrc`-style line, it also leaks the credential *format* that the tool expects, making the captured value immediately usable.

## 5. Prerequisites and Attack Scenario

- A user or automated job enters or changes the token for a server.
- A second party can read the resulting process output or log: a shared terminal, a recorded session, a CI job log, or a report that quotes the log.
- The token is still valid at the time the log is read.

Attack narrative: a developer configures a new token during a pairing session or records a demonstration of the tool; the terminal output is captured or shared. A CI pipeline runs the same step and archives its job log. In both cases the token appears in clear text next to the server URL, and an attacker with access to either artefact can authenticate as the developer until the token is rotated.

## 6. Steps to Reproduce

1. Start the tool inside an isolated environment whose dependencies match the pinned build, using an offscreen display.
2. Run a small driver that invokes the real credential-storage helper with a synthetic token value and a placeholder server URL.
3. Capture standard error and standard output to a log file.
4. Search the captured log for the token string.
5. Confirm that the token appears verbatim in an INFO-level line, alongside the server URL.

## 7. Proof of Concept

Driver invocation:

```bash
DISPLAY_MODE=offscreen python3 /path/to/credential_driver.py 2>&1 | tee captured.log
```

Observed log line (token replaced):

```text
[INFO] machine https://vcs.example.com/team/project login token password [REDACTED]
```

Confirmation that the value is present in the captured log:

```text
$ grep -c 'login token password' captured.log
1
```

The line is emitted at INFO level with no additional configuration, and the credential appears in full.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Invoked the real credential-storage helper with a synthetic token | Helper completed and stored the credential |
| E-02 | Captured the process output | An INFO-level line contained the placeholder server URL |
| E-03 | Inspected the same line for the secret | The token value appeared verbatim in the log line |
| E-04 | Reviewed the logging configuration | A console INFO handler is attached by default |
| E-05 | Searched the captured log for the token string | One match, confirming disclosure rather than truncation |

## 9. Impact

- **Confidentiality:** The authentication token is disclosed to anyone able to read the process console or log.
- **Integrity:** No direct integrity impact, although the disclosed token may allow authenticated write actions on the server if it is still valid.
- **Availability:** No availability impact.
- **Business impact:** Logs are widely shared — in ticketing systems, CI archives, chat transcripts, and support bundles — so a single configuration step can scatter a live credential across systems with weaker access control than the credential store.

## 10. Severity Justification

| Metric | Value | Justification |
|---|---|---|
| Attack Vector | Local (L) | The log is read from the local process output or a local log file. |
| Attack Complexity | Low (L) | A token-change event is sufficient; no race or special condition is needed. |
| Privileges Required | None (N) | Reading shared or CI logs requires no privileges on the target. |
| User Interaction | Required (R) | A user must enter or change the token. |
| Scope | Unchanged (U) | Impact is confined to whatever can read the log. |
| Confidentiality | Low (L) | One secret is disclosed; its usefulness depends on validity and reach. |
| Integrity | None (N) | No integrity impact demonstrated. |
| Availability | None (N) | No availability impact demonstrated. |

The impact is limited to the disclosure of a single credential that requires log access plus a configuration event, which places it in the Low band.

## 11. Remediation

1. Never log secret values. If a human-readable hint is needed, log only the server URL and a fixed phrase such as "credentials updated".
2. Add a test that drives the credential helper with a sentinel token and asserts that the sentinel does not appear in captured logs.
3. Treat tokens exposed by earlier log output as compromised and rotate them.

Illustrative example (not from the affected system):

```diff
 logging.info(
-    f"machine {server_url.url().strip()} login token password {credential_token}"
+    f"machine {server_url.url().strip()} login credentials updated"
 )
```

Illustrative example (not from the affected system):

```diff
+def test_token_never_logged(caplog):
+    store_credentials(SERVER_URL, SENTINEL_TOKEN)
+    assert SENTINEL_TOKEN not in caplog.text
```

## 12. Key Takeaways for Learners

- Secrets leak through "helpful" informational messages far more often than through error paths.
- The default logging level matters: an INFO handler turns a debugging convenience into a disclosure.
- `.netrc`-style messages leak both the secret and the credential format, increasing exploitability.
- Prove log disclosure with a sentinel value and a grep, which is simple, reproducible, and unambiguous.
- Log hygiene needs a regression test, because redaction is easy to lose in later refactors.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-532: Insertion of Sensitive Information into Log File — https://cwe.mitre.org/data/definitions/532.html
- CWE-312: Cleartext Storage of Sensitive Information — https://cwe.mitre.org/data/definitions/312.html
- OWASP Logging Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
