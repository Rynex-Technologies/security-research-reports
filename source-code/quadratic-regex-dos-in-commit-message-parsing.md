# CPU Exhaustion Denial of Service via Quadratic Regular Expression in Commit Message Parsing

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-007 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 4.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L`) |
| **CWE** | CWE-1333: Inefficient Regular Expression Complexity (also CWE-400: Uncontrolled Resource Consumption) |
| **OWASP** | Not applicable. |
| **Affected Component** | Commit and tag message normalization utility in a version-control library |
| **Status** | Reported |

---

## 1. Executive Summary

A library that reads version-control repositories strips trailing newline characters from commit and tag messages with a regular expression whose matching cost grows quadratically when a message contains a long run of newlines that is not at the very end of the string. An attacker who publishes a repository containing one crafted commit message can make the victim's history-reading call consume a CPU core for seconds to minutes, even though cloning the repository stays fast. The trap triggers exactly when a developer or CI job inspects the freshly fetched history.

## 2. Vulnerability Description

The library normalizes commit and tag text by removing trailing newline characters with `str.replace(/\n+$/, '')`. Although the expression is anchored at the end with `$`, its start is unanchored. For a long run of newline characters that is followed by other text, the regular-expression engine attempts a match starting at every position inside the run and, at each attempt, scans forward to the end of the string before failing. The work therefore grows with the square of the run length.

The normalization runs on the entire message of every commit and tag the application parses, so a single small commit message can dominate the cost of reading history. The clone and fetch operations themselves do not perform this normalization, which is why the repository downloads quickly and the delay appears only when history is read.

## 3. Affected Component

- Application / module: Message-normalization helper in the library's utility layer, consumed by the commit and tag model parsers
- Endpoint or file: `src/utils/normalize-line-endings.js` (placeholder path)
- Version: `Not disclosed`

## 4. Root Cause Analysis

```js
function normalizeLineEndings(str) {
  return str.replace(/\n+$/, '');
}
```

- `\n+$` matches a run of newlines at the end of the string, but the engine may start that match at any offset.
- For a run of N newlines followed by non-newline text, every offset inside the run is tried; each attempt advances to the end of the string and then fails, producing roughly N² character comparisons.
- The helper is invoked on the full message for every parsed commit and tag, so attacker-controlled message text reaches the expensive expression directly.
- The commit model applies the helper through several message accessors (raw message, cleaned message, and signature-stripped message), and the annotated-tag model uses it as well.

A static analysis engine independently flagged the same expression as a potentially super-linear regular expression.

## 5. Prerequisites and Attack Scenario

- **Access required:** The attacker must be able to publish or otherwise supply a repository that the victim clones. No account on the victim system is needed.
- **Knowledge required:** How to create a commit whose message contains a long run of newline characters, for example by committing with newline cleanup disabled so the exact run is preserved.
- **Conditions:** The victim clones the repository and then reads history through the library (for example a shallow log call or a history view). User interaction is required to clone or open the repository.

An attacker hosts a repository whose main branch contains one commit with a message consisting of a short prefix, a long run of newline characters, and a short suffix. A second branch holds an ordinary control commit. The victim clones the repository, which completes quickly, then opens the history view. The call that parses the hostile commit spends seconds to minutes of CPU, while the same call on the control commit returns in milliseconds. Multiple crafted commits multiply the cost, and each additional byte of newline run increases the time quadratically.

## 6. Steps to Reproduce

These steps follow the live reproduction method used in the original report.

1. Prepare a workstation with a current Node.js runtime and `git`.
2. Create an attacker repository with two branches. On the first branch, create a commit whose message is `x`, followed by a long run of newline characters (roughly one hundred thousand), followed by `y`, using the verbatim cleanup option so the newlines are preserved. On the second branch, create a normal control commit.
3. Serve the repository over smart HTTP using the standard Git HTTP backend, or make it reachable by the victim in an equivalent way.
4. As the victim, clone the repository and confirm the clone finishes quickly.
5. Time one shallow history read (depth 1) against the hostile commit and one against the control commit.
6. Compare the timings. The hostile commit should be thousands of times slower.
7. Optionally double the newline run and repeat; the hostile timing should roughly quadruple.

## 7. Proof of Concept

```bash
export REPO_DIR=/path/to/library-checkout
export WORK_DIR=/tmp/regex-repro
export NEWLINES=100000      # long newline run; increasing it grows cost quadratically

# The reproduction script:
#   1. builds an attacker repository with a hostile commit and a control commit
#   2. serves it over smart HTTP
#   3. clones it as the victim
#   4. times one shallow history read on each branch
./repro.sh
```

Observed result from the live run:

```text
[2] history read (hostile commit) took tens of seconds
[3] history read (control commit) took single-digit milliseconds
[4] ratio: thousands of times slower (newline run ≈ 100,000)
RESULT: VULNERABLE - one small commit message consumed unbounded CPU
```

A micro-benchmark through the real commit parser showed quadratic scaling: each doubling of the newline run roughly quadrupled the processing time, moving from a few seconds to tens of seconds. The same behavior was observed on the development checkout and on a build of the published package.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Created a repository with a commit message containing a long newline run and a control commit | Both commits were created and served normally |
| E-02 | Cloned the repository as the victim | The clone completed quickly, with no sign of the payload |
| E-03 | Timed a shallow history read on the hostile commit | The call occupied one CPU core for tens of seconds |
| E-04 | Timed the same call on the control commit | The call returned in milliseconds |
| E-05 | Repeated the micro-benchmark with doubled newline runs | Processing time grew roughly fourfold per doubling |
| E-06 | Repeated the test against a build of the published package | The same disproportionate timing was observed |

## 9. Impact

- **Confidentiality:** None.
- **Integrity:** None.
- **Availability:** Low in the base case. One crafted commit can stall a history-reading operation for seconds to minutes; repeated or larger hostile commits can sustain the load and make the operation effectively unrecoverable without restarting the process.
- **Business impact:** Developer workstations and CI jobs that inspect untrusted repositories can be stalled, delaying builds and reviews. Because the clone succeeds, the payload is not obvious until history is opened.

## 10. Severity Justification

The original report assigns **4.3 (Medium)** with the vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L`.

- `AV:N` — the repository is obtained over the network.
- `AC:L` — no special conditions beyond a crafted commit message are needed.
- `PR:N` — the attacker needs no privileges on the victim system.
- `UI:R` — the victim must clone and then read history.
- `S:U` — impact remains within the vulnerable process.
- `C:N`, `I:N` — no data exposure or modification.
- `A:L` — the base case degrades one parsing operation; a sustained outage would require repeated or much larger commits.

The original report labels the finding "Low-Medium" while using a 4.3 base score, which is Medium under CVSS v3.1. The score and vector are internally consistent and are retained. The report notes that an availability-high reading is possible for sustained multi-megabyte hostile commits (the same vector would score 6.5) but deliberately reports the conservative base score.

## 11. Remediation

1. **Immediate fix:** Replace the regular expression with linear code that scans backward from the end of the string and slices once.
2. **Long-term fix:** Add a regression test that feeds newline-heavy messages and asserts linear scaling, and review other regular expressions in the message-parsing path for similar unanchored-run behavior.
3. **Defense in depth:** Bound the message size accepted from untrusted repositories before normalization.

```diff
- function normalizeLineEndings(str) {
-   return str.replace(/\n+$/, '');
- }
+ function normalizeLineEndings(str) {
+   let end = str.length;
+   while (end > 0 && str.charCodeAt(end - 1) === 10) {
+     end -= 1;
+   }
+   return str.slice(0, end);
+ }
```

## 12. Key Takeaways for Learners

- **Anchors are not enough.** A regular expression anchored only at one end can still be quadratic when the repeated token can begin at many offsets.
- **Measure scaling, not just one input.** Doubling the input and observing a fourfold slowdown is strong evidence of quadratic behavior.
- **The trigger can be small.** A compact commit message was enough to stall history parsing; payload size is not a reliable indicator of denial-of-service risk.
- **Clone speed can hide the bug.** Testing only the fetch path would miss a flaw that lives in the parsing path.
- **Report the conservative score and explain the upside.** Documenting the sustained-load scenario without inflating the base score keeps the severity defensible.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` |

## 14. References

- CWE-1333: Inefficient Regular Expression Complexity — https://cwe.mitre.org/data/definitions/1333.html
- CWE-400: Uncontrolled Resource Consumption — https://cwe.mitre.org/data/definitions/400.html
- OWASP: Regular Expression Denial of Service — https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS
