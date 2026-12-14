# Token-Bearing Referer Header Written to the Server Log on 5xx Responses

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-028 |
| **Category** | Source Code Review |
| **Severity** | High |
| **CVSS v3.1** | 7.1 (`CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H`) |
| **CWE** | CWE-532: Insertion of Sensitive Information into Log File |
| **OWASP** | Not applicable. |
| **Affected Component** | Request-logging routine of a notebook web service; 5xx diagnostic header block |
| **Status** | Reported |

---

## 1. Executive Summary

A notebook web service logs request headers for diagnostics when a request fails with a 5xx status. Unlike the normal request log line, the diagnostic block is written without scrubbing, so a `Referer` header that carries a bearer token is persisted to the server log in cleartext. Anyone who can read that log — another local user, a log collector, or a backup — can recover the token and act with the victim's permissions.

## 2. Vulnerability Description

The request logger has two paths:

- **Normal path (status ≥ 400):** the `Referer` value is passed through a scrubbing helper that replaces values of secret-bearing query parameters (`token`, `key`, `code`, and similar) with a placeholder.
- **Diagnostic path (status ≥ 500, excluding 502):** a fixed subset of headers (`Host`, `Accept`, `Referer`, `User-Agent`) is copied into a dictionary and serialised as JSON. The values are inserted raw; the scrubbing helper is never called.

Token-bearing URLs are common — password-reset links, shared links, SSO callbacks. When a page like that is open, subsequent requests carry the token in `Referer`. If any of those requests yields a 5xx, the token is written to disk. The 502 exclusion shows the diagnostic path is deliberately selective, but the remaining 5xx statuses still log unscrubbed values.

## 3. Affected Component

- Application / module: `notebook_server/log.py`, `log_request()` — 5xx header block
- Endpoint or file: `notebook_server/log.py`; dependency pinned by the consuming project's lockfile and container build
- Version: `Not disclosed`

## 4. Root Cause Analysis

```python
# notebook_server/log.py :: log_request
    if status >= 400:
        ns["referer"] = scrub_uri(request.headers.get("Referer", "None"), extra_param_keys)
        msg = msg + " referer={referer}"
    if status >= 500 and status != 502:
        headers = {}
        for header in ["Host", "Accept", "Referer", "User-Agent"]:
            if header in request.headers:
                headers[header] = request.headers[header]      # raw, not scrubbed
        log_method(json.dumps(headers, indent=2))
```

Risky line by line:

- `scrub_uri(...)` — the correct control exists and is applied to the normal log line, which is why the adjacent line in the log shows `token=[secret]`.
- `headers[header] = request.headers[header]` — the diagnostic block copies the raw header value, bypassing that control entirely.
- `json.dumps(headers, ...)` — the raw value is serialised straight to the log sink with no further filtering.
- `status != 502` — the branch is explicitly selective, but every other 5xx status takes the unscrubbed path.

## 5. Prerequisites and Attack Scenario

- A reachable notebook web service (a development environment or a container-based deployment that installs the dependency).
- The attacker can make a request that produces a 5xx response (for example starting a task from a non-existent specification).
- The victim's request carries a `Referer` containing a token, typically because the victim followed a link whose URL included one.
- The attacker can read the service log — a local file, a container log, or a shared aggregator.

Attack narrative: a user follows a shared link containing a token and continues working in the service. A later request that fails with a 500 causes the service to dump the diagnostic header block, which includes the token. The log is later read by another local user or harvested by a log pipeline, and the token is replayed.

## 6. Steps to Reproduce

1. Create a clean Python virtual environment and install the pinned, affected release of the notebook server package.
2. Confirm the installed version is the affected one.
3. Start the server locally on a non-public port, bound to loopback, with a self-generated access token and logging to a file.
4. Confirm the server is up by requesting a metadata endpoint with the generated token (expect 200).
5. **Trigger.** Send a POST that causes a 5xx — for example requesting a task from a specification that does not exist — with a `Referer` header containing a marker token and the access token in the authorization header.
6. Grep the server log for the marker token: the raw `Referer` value appears inside the JSON diagnostic block.
7. Inspect the surrounding lines: the normal request-log line on the same request shows the token replaced with `[secret]`, while the JSON block above it does not.
8. **Control.** Repeat with a request that produces a 400 and the same `Referer`: only the scrubbed form appears.
9. **Fixed-version control.** Install the later fixed release, repeat step 5, and confirm the marker token is absent from the log.

## 7. Proof of Concept

Server start (loopback only, self-generated token):

```bash
python3 -m venv venv
./venv/bin/pip install --quiet "notebook-server==<AFFECTED_VERSION>"
mkdir -p runtime
./venv/bin/notebook-server \
  --no-browser --port=<PORT> \
  --IdentityProvider.token=<SERVER_TOKEN> \
  --ServerApp.root_dir=./runtime \
  --ServerApp.log_level=INFO \
  > server.log 2>&1 &
```

Trigger the 5xx with a token-bearing referer:

```bash
curl -s -o /dev/null -w 'HTTP status: %{http_code}\n' \
  -X POST \
  -H 'Referer: https://portal.example.com/dashboard?token=<REDACTED_TOKEN>' \
  -H 'Content-Type: application/json' \
  -H 'Authorization: token <SERVER_TOKEN>' \
  -d '{"name":"no-such-spec"}' \
  http://127.0.0.1:<PORT>/api/resources
# HTTP status: 500
```

The log then contains the raw value:

```text
      "Host": "127.0.0.1:<PORT>",
      "Accept": "*/*",
      "Referer": "https://portal.example.com/dashboard?token=<REDACTED_TOKEN>",
      "User-Agent": "curl/<VERSION>"
    }
[E ...] 500 POST /api/resources (...) referer=https://portal.example.com/dashboard?token=[secret]
```

Control — the same header with a 400 response:

```text
... referer=https://portal.example.com/dashboard?token=[secret]
```

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Installed the pinned affected release and confirmed its version | Installed version matched the affected release |
| E-02 | Sent a request designed to return 500 with a marker token in `Referer` | Response status 500 |
| E-03 | Searched the server log for the marker token | Raw token present in the JSON diagnostic header block |
| E-04 | Inspected the adjacent normal log line for the same request | Token shown as `[secret]`, confirming the scrubber exists but was bypassed |
| E-05 | Sent a 400-producing request with the same `Referer` | Only the scrubbed form appeared |
| E-06 | Repeated the 500 request against the fixed release | Marker token absent; header block showed the scrubbed form |

## 9. Impact

- **Confidentiality:** High — a bearer token is written to the log in cleartext and is recoverable by anyone who can read that log.
- **Integrity:** High — the recovered token allows the reader to act with the victim's permissions.
- **Availability:** High — the same token can be used to disrupt the victim's sessions and resources.
- **Business impact:** Logs are widely copied, aggregated and retained, so a single 5xx response can turn a short-lived token into a long-lived exposure. In the consuming project, the affected component is the development environment and container-based deployments that install the dependency; the runtime package itself does not.

## 10. Severity Justification

- `AV:N` — the trigger is an HTTP request to the service.
- `AC:H` — the attacker must both cause a 5xx and have a token present in the victim's `Referer`.
- `PR:L` — any authenticated user of the service (a token is enough).
- `UI:R` — the victim must follow a link carrying a token that later becomes the `Referer`.
- `S:U` — the impact stays within the service component.
- `C:H/I:H/A:H` — the token is read from the log and then used with the victim's privileges.

## 11. Remediation

1. Update the dependency to the fixed release and rebuild container images and lockfiles.
2. Pin the package explicitly in the container build instead of installing an unpinned meta-package.
3. Rotate any token that may have been written to logs.
4. Upstream, scrub every header value in the 5xx block, or omit `Referer` from it entirely.

```diff
     if status >= 500 and status != 502:
         headers = {}
         for header in ["Host", "Accept", "Referer", "User-Agent"]:
             if header in request.headers:
-                headers[header] = request.headers[header]
+                headers[header] = scrub_uri(
+                    request.headers[header], extra_param_keys)
         log_method(json.dumps(headers, indent=2))
```

## 12. Key Takeaways for Learners

- Redaction applied on one logging path does not automatically apply to a second, diagnostic path added later — review every writer to the same sink.
- Error paths are high-value logging surfaces: they are frequently added for debuggability and rarely given the same review as normal traffic logs.
- Tokens travel in `Referer` more often than developers expect; treat every request header as potentially secret-bearing.
- A differential control (400 scrubbed versus 500 unscrubbed) isolates the defect precisely and makes the report much stronger.
- Verifying the fixed release with the identical request proves the fix and documents the upgrade path.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` |

## 14. References

- CWE-532: Insertion of Sensitive Information into Log File — https://cwe.mitre.org/data/definitions/532.html
- CWE-209: Generation of Error Message Containing Sensitive Information — https://cwe.mitre.org/data/definitions/209.html
- OWASP: Logging Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
