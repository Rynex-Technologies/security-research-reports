# Argument Injection via Script-Controlled Environment Name Passed to an External CLI

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-030 |
| **Category** | Source Code Review |
| **Severity** | Low |
| **CVSS v3.1** | 3.3 (`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L`) |
| **CWE** | CWE-88: Improper Neutralization of Argument Delimiters in a Command ("Argument Injection") |
| **OWASP** | Not applicable |
| **Affected Component** | Environment-provisioning extension for a command-line load-testing tool; process-spawning helper |
| **Status** | Reported |

---

## 1. Executive Summary

An environment-provisioning extension for a command-line load-testing tool takes an environment name straight from the test script and concatenates it into the argument list of an external virtual-cluster command-line program. The name is never validated, so a name beginning with a dash is parsed by that program as an option instead of as the environment name. In the tested configuration this only corrupts or aborts the provisioning call, but the extension places full control of the spawned command line in the hands of whoever wrote the script.

## 2. Vulnerability Description

The extension exposes a constructor that accepts an environment name from JavaScript. That value is stored on the object and later passed to helper functions that create or delete an environment by spawning an external command-line program.

Because the value is passed as a separate argument (no shell is involved), shell metacharacters remain literal and there is no OS command injection. The weakness is argument injection: the downstream program uses a conventional flag parser, so any token starting with `-` is interpreted as an option. The environment name is placed in a position where the downstream program expects its single positional argument, so a dash-leading value consumes that slot as a flag.

The source carries a blanket scanner suppression annotation rather than an input check, so the pattern is accepted by static analysis.

## 3. Affected Component

- Application / module: environment-provisioning extension; virtual-cluster process helper
- Endpoint or file: `/src/internal/provisioner/exec.go` and `/src/internal/environment/environment.go`
- Version: `Not disclosed`

## 4. Root Cause Analysis

The environment name is accepted from the script without validation and then concatenated into a command line:

```go
func Create(ctx context.Context, name string) error {
    contextFlag := fmt.Sprintf("--config-context-name=%s", name)
    cmd := exec.CommandContext(ctx, "virtualcluster", "create", name, contextFlag) // #nosec G204
    ...
}

func Delete(ctx context.Context, name string) error {
    cmd := exec.CommandContext(ctx, "virtualcluster", "delete", name) // #nosec G204
    ...
}
```

- `name` is derived directly from the script-visible constructor option; no allow-list, length check, or character check is applied anywhere on the path.
- The value is passed as its own argv element, so the parser downstream sees `"create" "--context=whatever" "--config-context-name=--context=whatever"`.
- The trailing `#nosec G204` comment suppresses the scanner alert without changing runtime behaviour.

The downstream program requires exactly one positional environment name. When the injected value is consumed as an option, the program aborts with a "received 0 arguments, expected 1" error before running any provisioning logic. That positional requirement is the only reason the current impact stops at a failed operation.

Source-to-sink path:

1. **Source:** script-supplied constructor option `name`.
2. **Propagation:** stored on the environment object, read by the create/delete helpers.
3. **Transformation:** none.
4. **Sink:** the external program's argument vector.

A context-related helper only checks whether a referenced cluster context exists; it does not validate the name either.

## 5. Prerequisites and Attack Scenario

- The victim runs a test script that imports the environment-provisioning extension. A shared or downloaded script is sufficient; the script itself is the attack carrier.
- The external virtual-cluster program is installed and reachable on `PATH`.
- A cluster configuration file is present, which is a normal prerequisite for using this extension.

Attack narrative: an attacker publishes or shares a load-test script that includes an environment name such as `--context=missing-context`. The victim runs it on their own machine, where their cluster credentials are already available to the extension. The extension invokes the external program with the attacker-chosen token in the name position, and the program treats it as an option. In the tested version the call fails or prints help instead of provisioning, but the attacker determines the option set that the program parses.

## 6. Steps to Reproduce

1. Build a custom load-testing binary that bundles the extension from the tested source revision.
2. Start a local container-orchestration cluster and confirm one ready node.
3. Create a script that constructs the environment object with the name `--context=missing-context` and calls the extension's `init()` from the setup function.
4. Run the script and observe that initialization reports a non-zero exit status.
5. Confirm with the cluster CLI and the external program's list command that no environment was created.
6. Run the external program by hand with the same two arguments to observe the argument-parsing error directly.
7. Repeat with the name `--help` and observe that the program prints its help text and exits successfully without creating anything.

## 7. Proof of Concept

Script:

```js
import { TestEnvironment } from 'loadtest/x/testenv';

const env = new TestEnvironment({
  name: '--context=missing-context',
  implementation: 'virtualcluster',
});

export function setup() { console.log('INIT_RESULT=' + env.init()); }
export default function () {}
```

Run:

```bash
./loadtest run --vus 1 --iterations 1 env-arg.js
```

Observed tool output:

```text
level=info msg="INIT_RESULT=exit status 1"
```

Verification that nothing was provisioned:

```bash
clusterctl get ns --no-headers
virtualcluster list
```

Both commands show only the pre-existing default namespaces and an empty environment list.

The exact argument vector handed to the external program:

```text
$ virtualcluster create "--context=missing-context" "--config-context-name=--context=missing-context"
fatal virtualcluster create NAME [flags]
Invalid Args: received 0 arguments, expected 1, please specify missing: "NAME"
```

Second value, showing that the injected token changes program behaviour:

```text
$ virtualcluster create --help "--config-context-name=--help"; echo exit=$?
exit=0
```

Control observation using the name from the first script: the extension's initializer reports that the referenced cluster context does not exist.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Ran a script whose environment name began with `--context=` | Initialization returned a non-zero exit status; no environment was created |
| E-02 | Ran the external program by hand with the same two arguments | Program reported zero positional arguments and expected one name |
| E-03 | Ran the external program with `--help` in the name position | Program printed its help text and exited with status 0 |
| E-04 | Queried the cluster namespaces and the program's environment list | No environment or namespace attributable to the script existed |
| E-05 | Reviewed the create/delete helpers and the option-parsing helper in the source tree | Name reaches the argument vector unvalidated; the only runtime guard is the downstream positional-argument requirement |

## 9. Impact

- **Confidentiality:** No confidentiality impact was demonstrated.
- **Integrity:** The attacker controls the option set that the external program parses, so the extension's intended create or delete action is subverted and can be made to behave in unintended ways.
- **Availability:** Provisioning and teardown can be made to fail, affecting the reliability of test setup.
- **Business impact:** The current limit is functional: because the downstream program requires a positional name, the injected value occupies that slot and no cluster-level action runs. The underlying weakness is more serious than the observed effect, since the impact depends entirely on how the third-party program parses its arguments; if it ever accepted a name through an option or made the positional name optional, the same unsanitized value could supply options that deploy attacker-controlled configuration to the victim's cluster.

## 10. Severity Justification

| Metric | Value | Justification |
|---|---|---|
| Attack Vector | Local (L) | The victim must run the malicious script on their own machine. |
| Attack Complexity | Low (L) | A single dash-leading name value is enough to redirect parsing. |
| Privileges Required | None (N) | The attacker needs no access to the victim's host or cluster. |
| User Interaction | Required (R) | The victim must execute the shared script. |
| Scope | Unchanged (U) | Effects remain within the local invocation of the external program. |
| Confidentiality | None (N) | No data disclosure observed. |
| Integrity | None (N) | No modification of cluster state was achieved in the tested version. |
| Availability | Low (L) | Provisioning and deletion can be forced to fail. |

The score reflects a local, interaction-dependent denial of the extension's function with no demonstrated data or state compromise. It would rise if a downstream version allowed the injected value to supply functional options.

## 11. Remediation

1. Validate the environment name at the script boundary and again before spawning the process, using a strict allow-list such as `^[a-z0-9][a-z0-9-]{0,61}$`; reject values that start with `-`.
2. Use an invocation form that cannot be misparsed: pass the name after a `--` separator, or replace process spawning with a supported client library.
3. Remove the blanket scanner suppression and require justification for any residual suppression.

Illustrative example (not from the affected system):

```diff
 func Create(ctx context.Context, name string) error {
+    if !validEnvironmentName(name) {
+        return fmt.Errorf("invalid environment name")
+    }
     contextFlag := fmt.Sprintf("--config-context-name=%s", name)
-    cmd := exec.CommandContext(ctx, "virtualcluster", "create", name, contextFlag) // #nosec G204
+    cmd := exec.CommandContext(ctx, "virtualcluster", "create", "--", name, contextFlag)
     ...
 }
```

Illustrative example (not from the affected system):

```diff
+var environmentNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,61}$`)
+
+func validEnvironmentName(name string) bool {
+    return environmentNamePattern.MatchString(name)
+}
```

## 12. Key Takeaways for Learners

- Separate argument injection from command injection: with no shell, metacharacters are literal, but dash-leading values still change how the downstream parser behaves.
- A scanner suppression comment is not a fix; it only hides the alert from the tool.
- Impact analysis for argument injection must include the downstream program's parser and its positional requirements.
- Script-supplied configuration is attacker-controlled input even when the script is "just configuration".
- Test both a failing option and a benign option such as a help flag to characterise the parser's behaviour.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | Not provided in the original report. |

## 14. References

- CWE-88: Improper Neutralization of Argument Delimiters in a Command — https://cwe.mitre.org/data/definitions/88.html
- CWE-78: Improper Neutralization of Special Elements used in an OS Command — https://cwe.mitre.org/data/definitions/78.html
- OWASP: Command Injection — https://owasp.org/www-community/attacks/Command_Injection
