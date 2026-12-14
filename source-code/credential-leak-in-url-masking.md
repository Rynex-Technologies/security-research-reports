# Credential Leakage in URL Masking When Userinfo Is Percent-Encoded

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-010 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 5.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`) |
| **CWE** | CWE-532: Insertion of Sensitive Information into Log File |
| **OWASP** | Not applicable. |
| **Affected Component** | URL masking function used for HTTP metric tags in a command-line load-testing tool |
| **Status** | Reported |

---

## 1. Executive Summary

A command-line load-testing tool masks credentials embedded in request URLs before writing them to metric tags. The masking function slices the raw URL using byte offsets derived from the decoded username and password. When those components contain percent-encoded characters, the offsets no longer line up with the raw string, and a suffix of the encoded password survives after the mask. The leaked fragment is written to the `name` and `url` tags of every HTTP metric and flows to JSON/CSV exports, telemetry backends, hosted metrics services, CI artefacts, and log pipelines.

## 2. Vulnerability Description

The tool's URL masker replaces the userinfo portion of a URL with `****:****`. It computes the start of the suffix to keep by adding the lengths of the decoded username and decoded password to a fixed offset. The raw URL, however, still contains percent-encoded characters, each of which occupies three bytes (`%XX`) while decoding to one.

For a URL such as `http://us%40er:p%40ss@host/`, the raw userinfo is longer than the decoded values. The computed suffix index lands before the raw `@`, so part of the encoded password remains after the fixed mask. The greater the number of encoded characters, the longer the leaked suffix.

The masked value populates the `name` and `url` system tags attached to HTTP metrics. Those tags are emitted when the user has not set a custom `name` tag. A second code path generates names from tagged templates. There is no secondary sanitization at the exporter boundary, so the leaked fragment propagates to every output.

## 3. Affected Component

- Application / module: HTTP metrics URL-masking helper and metric-tagging layer
- Endpoint or file: `internal/httpmetrics/url.go` (`maskURL`), with callers in the transport and request-handling files (placeholder paths)
- Version: `Not disclosed`

## 4. Root Cause Analysis

```go
if password, passwordOk := u.user.Password(); passwordOk {
    // 3 accounts for "://", 4 accounts for "://" plus the ":" before the password
    return u.rawURL[:len(u.scheme)+3] + "****:****" +
        u.rawURL[len(u.scheme)+4+len(u.user.Username())+len(password):]
}
```

- `u.rawURL` is the original, still-percent-encoded string.
- `u.user.Username()` and `Password()` return decoded values, so their lengths are shorter than the raw bytes whenever encoding is present.
- The suffix index is computed from those decoded lengths. It points into the middle of the encoded password rather than at its end.
- The fixed `****:****` prefix is prepended, and the remaining raw tail is appended, exposing the tail of the encoded password.

The primary sink recomputes the masked URL from the actual request URL and, when no custom `name` tag exists, assigns it to both the `name` and `url` tags:

```go
cleanURL := URL{raw: request.URL, text: request.URL.String()}.Mask()
nameTagValue, nameTagManuallySet := tags.Get("name")
if !nameTagManuallySet {
    tags.SetSystemTag("name", cleanURL)
    tags.SetSystemTag("url", cleanURL)
}
```

## 5. Prerequisites and Attack Scenario

- **Attacker position:** The attacker can read metric data produced by the tool — a shared observability backend, a CI log or artefact store, a hosted metrics account, an exported JSON/CSV file, or a log pipeline.
- **Victim action:** A user runs a load test against a URL that embeds percent-encoded credentials, which is the documented way to include reserved characters such as `@`, `:`, `/`, spaces, `#`, and `?`.
- **Conditions:** System tags are enabled (the default) and the request has a URL-derived name.

An attacker with read access to a shared metrics store notices the URL tag contains a fragment of an encoded password after the mask. Because encoded credentials are common in load-test scripts and the leak is silent and persistent, the attacker can collect fragments from many tests over time. The fragment reduces the search space for guessing, confirms the tail of a password obtained elsewhere, or exposes part of a service-account password in a store read by many teams.

## 6. Steps to Reproduce

These steps follow the method used in the original report: the tool was built from source and run against a local HTTP server, with real metric output inspected.

1. Build the tool from the verified source revision using its vendored dependencies.
2. Start a local HTTP server on a loopback port. The server does not validate the credentials; the goal is to observe the emitted metric tags.
3. Create a test script that issues one GET request to a URL with percent-encoded userinfo, for example `http://us%40er:p%40ss@127.0.0.1:8080/`.
4. Run the tool with the JSON metric exporter.
5. Inspect the first emitted metric point and compare the `name` and `url` tags with the expected fully masked form.
6. Repeat with the CSV exporter and inspect the `name` and `url` columns.
7. Run a variant matrix covering encoded password only, encoded username only, both encoded, an encoded space, and encoded reserved characters. Include a plain-credential control.

## 7. Proof of Concept

```js
import http from 'tool/http';

export const options = { vus: 1, iterations: 1 };

export default function () {
  const res = http.get('http://us%40er:p%40ss@127.0.0.1:8080/');
  console.log('status=' + res.status);
}
```

```bash
python3 -m http.server 8080 --bind 127.0.0.1
./loadtool run --out json=result.json script.js
```

Observed JSON metric point (abridged):

```json
{"metric":"http_reqs","type":"Point","data":{"value":1,"tags":{
  "method":"GET",
  "name":"http://****:****40ss@127.0.0.1:8080/",
  "status":"200",
  "url":"http://****:****40ss@127.0.0.1:8080/"
}}}
```

The expected mask is `http://****:****@127.0.0.1:8080/`, but the tail `40ss` of the encoded password remains. The same value appears in the CSV exporter in both columns.

Variant results:

| Credential input | Masked output | Leaked suffix |
|---|---|---|
| `user:p%40ss` | `http://****:****ss@host/` | `ss` |
| `us%40er:pass` | `http://****:****ss@host/` | `ss` |
| `us%40er:p%40ss` | `http://****:****40ss@host/` | `40ss` |
| `user:sp%20ace` | `http://****:****ce@host/` | `ce` |
| `user:p%2Fss%3Aword` | `http://****:****word@host/` | `word` |
| `user:plainpass` | `http://****:****@host/` | none (control) |

The plain-credential control masks correctly, confirming that percent-encoding is the trigger.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Built the tool from the verified source revision | The build completed using vendored dependencies |
| E-02 | Ran a test script with percent-encoded userinfo against a local server | The request succeeded and metrics were emitted |
| E-03 | Inspected the JSON metric point | The `name` and `url` tags contained `****:****40ss` instead of a full mask |
| E-04 | Inspected the CSV exporter output | The same leaked suffix appeared in the `name` and `url` columns |
| E-05 | Ran the encoded-variant matrix | Leaks scaled with the number of encoded characters |
| E-06 | Ran the plain-credential control | The credential was fully masked |
| E-07 | Confirmed the server-side request log | The requests were real and reached the local server |

## 9. Impact

- **Confidentiality:** Low. A constrained suffix of the URL-encoded credential is disclosed, not the complete secret.
- **Integrity:** None.
- **Availability:** None.
- **Business impact:** The disclosure reduces the search space for credential guessing, confirms the tail of a password harvested elsewhere, and can expose a service-account password fragment in an organisation-wide metrics store. The leak is silent and persists in retained data, so it can affect many records over time. It does not by itself yield account takeover.

## 10. Severity Justification

The original report assigns **5.3 (Medium)** with the vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`.

- `AV:N` — the leaked value is exported to remote metric and log systems and read over the network.
- `AC:L` — the leak occurs automatically whenever encoded credentials are used.
- `PR:N` — the attacker only needs read access to already-exported metrics.
- `UI:N` — normal test execution produces the data; no action is required at attack time.
- `S:U` — the vulnerable component and the impacted data are within the tool's output stream.
- `C:L` — only a suffix of the credential is disclosed.
- `I:N`, `A:N` — no modification or availability impact.

The score and vector are consistent with the described disclosure and are retained.

## 11. Remediation

1. **Immediate fix:** Mask by locating the raw userinfo delimiter. Find the authority start (`scheme://`) and the last `@` that terminates the userinfo in the raw URL, then replace the entire byte range between them with `****:****`.
2. **Regression tests:** Cover encoded usernames, encoded passwords, and both; assert that the returned string contains no raw credential bytes and that the `name` and `url` tags equal the expected masked form.
3. **Design hardening:** Consider rejecting credentials embedded in URLs and require explicit authentication or header configuration, so masking is not the only protection.
4. **Incident response:** Rotate or invalidate any credentials that may already be present in metrics backends; the code fix prevents future leaks but does not remove historical data.

```diff
- return u.rawURL[:len(u.scheme)+3] + "****:****" +
-     u.rawURL[len(u.scheme)+4+len(u.user.Username())+len(password):]
+ authorityStart := len(u.scheme) + 3
+ rest := u.rawURL[authorityStart:]
+ userinfoEnd := strings.LastIndex(rest, "@")
+ if userinfoEnd < 0 {
+     return u.rawURL
+ }
+ return u.rawURL[:authorityStart] + "****:****" + rest[userinfoEnd:]
```

## 12. Key Takeaways for Learners

- **Never mix decoded lengths with raw-string offsets.** This is the core bug class behind many masking and redaction failures.
- **Test with encoded input.** Plain credentials mask correctly, which is exactly why the flaw is easy to miss.
- **Trace the tag to every sink.** The same masked value reached JSON, CSV, telemetry backends, and hosted services.
- **Redaction is a security control.** Treat masking code as security-sensitive and test it like authentication code.
- **Historical data outlives the fix.** Remediation must include rotating exposed credentials, not just patching the function.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` |

## 14. References

- CWE-532: Insertion of Sensitive Information into Log File — https://cwe.mitre.org/data/definitions/532.html
- CWE-200: Exposure of Sensitive Information to an Unauthorized Actor — https://cwe.mitre.org/data/definitions/200.html
- RFC 3986: Uniform Resource Identifier (URI): Generic Syntax (userinfo) — https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1
- OWASP: Logging Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
