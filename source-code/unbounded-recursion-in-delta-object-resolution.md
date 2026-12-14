# Remote denial of service via unbounded recursion when resolving self-referential delta objects

| Field | Details |
|---|---|
| **Report ID** | RPT-SRC-016 |
| **Category** | Source Code Review |
| **Severity** | Medium |
| **CVSS v3.1** | 6.5 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H`) |
| **CWE** | CWE-674: Uncontrolled Recursion |
| **OWASP** | Not applicable. |
| **Affected Component** | Delta-base resolution in the packfile index reader of a JavaScript Git implementation |
| **Status** | Reported |

---

## 1. Executive Summary

A JavaScript Git implementation resolves delta-compressed packfile objects recursively, using a base offset taken from the remote packfile, without tracking visited offsets or limiting recursion depth. A malicious Git remote can return a very small packfile whose single delta object refers to itself as its own base, so a clone, fetch, or index operation never completes and the process becomes permanently unresponsive. Because the recursion is asynchronous, the call stack does not overflow; instead an unbounded promise chain starves the event loop.

## 2. Vulnerability Description

When the packfile reader encounters an `ofs_delta` entry, it reads a variable-length offset from the stream, subtracts it from the object's own start offset to locate the base object, and recursively calls the same reader for that base. The reader does not record which offsets it has already visited and does not enforce a maximum delta-chain depth.

If the encoded offset is zero, the computed base offset equals the object's own start offset, so the reader calls itself on the same position forever. The same happens for any cycle among offsets. Because each recursive call is awaited, the JavaScript call stack unwinds at every `await` and never overflows; the recursion instead produces an unbounded chain of pending promises that consumes the event loop, so timers, I/O callbacks, and unrelated work stop progressing.

## 3. Affected Component

- Application / module: packfile index reader of a JavaScript Git implementation
- Endpoint or file: `readSlice` in `src/models/PackIndex.js`; reached from `src/commands/fetch.js` and `src/commands/indexPack.js`
- Version: `Not disclosed`

## 4. Root Cause Analysis

```js
if (type === 'ofs_delta') {
  const offset = decodeVarInt(reader);
  const baseOffset = start - offset;
  ;({ object: base, type } = await this.readSlice({ start: baseOffset }));
}
```

Risky elements:

- `offset` is decoded from bytes controlled by the remote server and is not checked against zero or against the current position.
- `baseOffset = start - offset` can therefore equal `start`, making the object its own base.
- The recursive `readSlice({ start: baseOffset })` call has no visited-offset set, so a cycle is not detected.
- There is no maximum depth counter, so even a long acyclic chain is not bounded.
- The call is awaited, which prevents a stack overflow but not event-loop starvation: the promise chain grows without limit.

## 5. Prerequisites and Attack Scenario

- The attacker controls, or has compromised, a Git remote that the victim contacts.
- The victim application calls a fetch, clone, or index-pack operation against that remote. No authentication is required for public remotes.
- The victim must initiate the operation (user interaction), for example by opening or syncing a project.
- A man-in-the-middle position on a plain-HTTP remote is also sufficient.

Attack narrative: a victim clones or fetches from an attacker-controlled repository. The server answers the refs advertisement normally, then returns a tiny packfile containing one delta object whose base offset points at itself. The fetch never returns, the process stops responding, and it must be restarted.

## 6. Steps to Reproduce

1. Start a local Git server that answers the refs advertisement normally and, for the packfile request, returns a minimal structurally valid packfile containing a single `ofs_delta` object with a zero base-offset encoding.
2. Point the reproduction driver at a vulnerable checkout or installed package of the library.
3. Run the driver under a watchdog: it initialises a repository, configures the remote, and calls the real fetch operation against the local server.
4. Observe that the fetch call never returns and that the watchdog terminates the process after the configured wait.
5. As a control, run the same driver against a fixed version and observe that the fetch returns promptly with an error rejecting the corrupt delta.
6. Clean up the temporary working directory.

## 7. Proof of Concept

```text
[+] git.init finished (remote.origin.* configured)
[+] calling git.fetch(http://127.0.0.1:<PORT>/repo.git) - vulnerable versions never return from this
RESULT: VULNERABLE - git.fetch never completed; watchdog had to kill it after 30s
```

A unit-level probe against the same reader showed that a short timer scheduled before the call never fired, confirming total event-loop starvation rather than a slow parse. On a fixed build the fetch returns immediately and the self-referential delta is rejected.

## 8. Evidence

| ID | What was done | What was observed |
|---|---|---|
| E-01 | Reviewed the delta-resolution branch in the packfile reader | Base offset taken from remote bytes with no visited set and no depth limit |
| E-02 | Served a crafted packfile containing a self-referential delta from a local server | Server answered refs normally, then returned the crafted packfile |
| E-03 | Ran the real fetch against the server under a watchdog | Fetch never completed; the watchdog killed the process after the wait |
| E-04 | Repeated the run against a second vulnerable build | Identical hang |
| E-05 | Scheduled a short timer before the fetch in a unit-level probe | Timer never fired; event loop was starved |
| E-06 | Ran the driver against a fixed build | Fetch returned promptly with a corrupt-delta error |

## 9. Impact

- **Confidentiality:** None. No data is read or disclosed by the recursion.
- **Integrity:** None directly. The repository is left partially fetched, but no object content is silently corrupted.
- **Availability:** High. A single very small response permanently freezes clone, fetch, and index-pack in the victim process; the process requires a restart and the operation cannot complete.
- **Business impact:** A hostile remote or an on-path attacker can stop build and deployment pipelines that fetch repositories, with an extreme amplification ratio between the bytes sent and the CPU time consumed. Automated pipelines that fetch without a human trigger score higher because no user interaction is involved.

## 10. Severity Justification

- **AV:N** — the input arrives over the network from a remote repository.
- **AC:L** — a structurally valid malicious packfile is straightforward to produce; no special conditions are needed.
- **PR:N** — no privileges are required for public remotes.
- **UI:R** — the victim must initiate a clone, fetch, or index operation.
- **S:U** — the impact is confined to the victim process.
- **C:N / I:N / A:H** — no confidentiality or integrity effect; the process becomes completely unresponsive and must be restarted.
- The environmental case of unattended CI fetches (no user interaction) raises the same vector to 7.5; the score above reflects the interactive baseline.

## 11. Remediation

1. Track visited offsets and reject a computed base offset that is equal to the current start offset.
2. Enforce a maximum delta-chain depth and throw a clear internal error when it is exceeded.
3. Make packfile parsing fail loudly instead of silently skipping unresolved deltas.
4. Defence in depth: bound total work per fetch and add regression tests for cyclic and self-referential delta chains.

```diff
  if (type === 'ofs_delta') {
    const offset = decodeVarInt(reader);
    const baseOffset = start - offset;
+   if (offset === 0 || baseOffset === start) {
+     throw new InternalError('delta base offset is self-referential');
+   }
+   if (depth >= MAX_DELTA_DEPTH) {
+     throw new InternalError('delta chain exceeds maximum depth');
+   }
    ;({ object: base, type } = await this.readSlice({ start: baseOffset }));
  }
```

## 12. Key Takeaways for Learners

- Async recursion can starve an event loop without ever overflowing the stack, so stack-overflow reasoning alone misses this class of bug.
- Any recursion driven by remote input needs both a visited set and a depth bound.
- Compute the amplification: a payload of tens of bytes that consumes unbounded CPU is a strong severity argument.
- Test the hang with a watchdog so the reproduction terminates and produces evidence instead of blocking the analyst.
- A fixed-build control (prompt error instead of hang) proves the finding is specific to the vulnerable code path.

## 13. Timeline

| Phase | When |
|---|---|
| Discovered | Day 0 |
| Reported | `Not provided in the original report.` |
| Fixed | `Not provided in the original report.` |

## 14. References

- CWE-674: Uncontrolled Recursion — https://cwe.mitre.org/data/definitions/674.html
- CWE-835: Loop with Unreachable Exit Condition ('Infinite Loop') — https://cwe.mitre.org/data/definitions/835.html
- Git pack format documentation (object types and delta representation)
- RFC 1950: ZLIB Compressed Data Format Specification
