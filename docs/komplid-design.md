# Standalone komplid and daemon-backed kompli

Status: design and implementation reference. The standalone service and RPC
client are opt-in build targets (`-DBUILD_KOMPLID=ON`). They use the
`daemon-rpc` vcpkg manifest feature. The sections below retain the original
design rationale; the [shipped configuration](../src/komplid/komplid.conf)
and [wire protocol](../src/komplid/kompli.proto) define the implemented interfaces.

The Unix listener reads `SO_PEERCRED` on the accepted socket and hands that
same connected descriptor to a UID-bound gRPC service; the CLI independently
verifies that its peer is root. TCP requires mutual TLS. Reader access is
catalog-wide. Queue depth, report size, worker timeout, and storage quota are
required configuration entries. Static revisions are checked at startup,
plans are immutable, and executions snapshot at admission. Benchmark updates
remain unavailable until the compatibility policy is defined.

## 1. Scope and confirmed decisions

Introduce a standalone `komplid` service and gRPC commands in `kompli`, while
preserving the existing file-based CLI and Machine Configuration library.

Confirmed requirements:

- The daemon accepts local and/or network socket connections.
- Its JSON configuration is `/etc/kompli/komplid.conf`.
- Dynamic benchmark JSON lives under `/var/lib/kompli/`; package-installed
  benchmark JSON lives under `/usr/share/kompli/`.
- Stored plans may reference multiple benchmarks, identified by UUID inside
  each plan's `benchmarks[]` entry.
- A default plan audits every rule and explicitly includes every parameter's
  default value.
- Execution supports audit and remediation and returns a result UUID
  asynchronously.
- Plans follow accepted non-breaking benchmark updates. The definition of
  non-breaking is deliberately **not specified yet**.
- Reader, executor, and benchmark-administrator permissions are separate.
  `PlanPut` requires benchmark-administrator permission: parameter values can
  make a plan root-equivalent.
- Queued jobs survive restart. Interrupted running jobs are reported explicitly
  and are never automatically rerun.
- Benchmark listings distinguish definition content version (`spec.version`)
  from upstream benchmark version (`metadata.annotations.benchmarkVersion`).

Not included in this design: enforcement, scheduling, remote-machine execution,
distributed coordination, a web UI, or automatic remediation rollback.
The daemon evaluates its own host; a remote CLI controls that host.

## 2. What the current source provides

Source is authoritative where existing documentation still names the former
module-local directories.

| Area | Current implementation | Consequence |
|---|---|---|
| Library adapter | [Adapter build](../src/adapters/mc/complianceengine/CMakeLists.txt), [Baseline.c](../src/adapters/mc/complianceengine/Baseline.c) | `OsConfigResourceComplianceEngine` produces the packaged `libOsConfigResource.so` and calls the engine directly through its C interface. No daemon is needed today. |
| Engine | [Engine.h](../src/engine/Engine.h), [ComplianceEngineInterface.cpp](../src/engine/ComplianceEngineInterface.cpp) | Reuse the engine, but do not use the process-global adapter lifecycle as a concurrent RPC execution service. |
| Definition input | [BenchmarkDefinition.hpp](../src/benchmarkio/BenchmarkDefinition.hpp), [Resource.hpp](../src/benchmarkio/Resource.hpp) | Parsing and parameter metadata already exist outside the CLI. `ParseString` accepts JSON content; `ParseFile` additionally verifies local file integrity. |
| Versioning | [ContentVersion.hpp](../src/benchmarkio/ContentVersion.hpp), [plan validation](../src/kompli/Plan.cpp:903) | Content version is separate from upstream version. Plans already support exact, `^`, and `~` constraints, but this is not a semantic compatibility check. |
| Plans | [Plan.hpp](../src/kompli/Plan.hpp), [Plan.cpp](../src/kompli/Plan.cpp) | Multiple benchmark blocks, rule selection, audit defaults, parameter overrides, duplicate-identity checks, and preflight validation already exist. The current representation references files, not UUIDs. |
| Execution | [Main.cpp](../src/kompli/Main.cpp:267) | The execution orchestration currently lives in the CLI entry point; extract it rather than implement a second rule loop. |
| Results | [Result schema](../src/kompli/kompli-result.schema.json), [CLI library build](../src/kompli/CMakeLists.txt) | Preserve canonical report JSON and existing renderers; asynchronous job state needs a separate envelope. |
| Context | [CliContext.h](../src/engine/CliContext.h), [CommonContext.h](../src/engine/CommonContext.h) | CLI state is ephemeral. Each daemon execution needs its own context and state directory; do not share one engine across jobs. |
| Build | [Module build](../src/modules/complianceengine/src/CMakeLists.txt), [dependency manifest](../src/vcpkg.json) | Benchmark I/O currently builds under the CLI option. gRPC/protobuf are not current direct dependencies. |
| Trust | [Existing threat model](../src/kompli/THREAT_MODEL.md) | Definitions can execute commands as root. Uploaded definitions and privileged plan parameters are executable policy, not harmless data. |

The current definition parser bounds input at 8 MiB and 100,000 rules.
The current plan-file reader bounds input at 8 MiB. Keep those protections
when introducing content-based parsing. The JSON Schema is documentation and
generation validation, not a substitute for runtime validation.

## 3. Architecture recommendation

```mermaid
flowchart LR
    cli["kompli daemon commands"] -->|"gRPC: UDS or mTLS/TCP"| rpc["komplid RPC service"]
    rpc --> auth["Authentication and authorization"]
    auth --> management["Benchmark / plan / job services"]
    management --> store["Durable JSON store"]
    management --> queue["Durable execution queue"]
    queue --> worker["Isolated execution worker"]
    worker --> runner["Shared plan executor"]
    offline["Existing kompli run"] --> runner
    runner --> engine["complianceenginelib"]
    mc["libOsConfigResource.so"] -->|"Existing C interface"| engine
    worker --> store
```

Recommended implementation language: C++, matching the engine and CLI.
Use generated protobuf/gRPC C++ interfaces, not JSON-over-HTTP endpoints.

Separate responsibilities:

1. **Transport:** protobuf conversion, RPC deadlines, authentication context.
2. **Management:** authorization, validation, UUID resolution, durable writes.
3. **Storage:** immutable definition revisions, current-revision references,
   immutable plans, durable job records.
4. **Execution:** bounded queue and one active worker initially.
5. **Shared executor:** validated in-memory execution inputs, engine context,
   per-rule progress callbacks, canonical report construction.

Extract plan parsing/generation/validation and execution from CLI-only code
into a small shared library. CLI argument parsing and presentation stay outside
that library. Offline file resolution and daemon UUID resolution remain
separate adapters that feed the same validation and execution logic.

The RPC service must never invoke `kompli` through a shell or accept arbitrary
server-side definition/output filenames from clients.

### 3.1 Preserve the library integration

The Machine Configuration path remains:

`libOsConfigResource.so -> Baseline -> ComplianceEngine C interface -> Engine`.

It must not acquire a socket dependency, require a running daemon, read
`komplid.conf`, or depend on the daemon's catalog. Preserve existing exports,
payload contracts, adapter configuration, state handling, telemetry choices,
and package ZIP layout.

The adapter currently reads `/etc/kompli/kompli.json`; that is distinct from
the new daemon configuration. Do not silently rename or merge the files.

gRPC/protobuf dependencies belong only to daemon/client targets. The library
must remain independently buildable without installing those dependencies.

## 4. Authentication and authorization recommendation

### 4.1 Local socket

Default endpoint: `unix:///run/kompli/komplid.sock`. Network listening is off
unless explicitly configured.

Use gRPC local credentials for Unix-domain sockets, restrictive socket
permissions, and kernel-verified peer identity. Do not expose an unauthenticated
`insecure` listener as the local alternative.

Authorize configured numeric UIDs obtained from verified transport credentials;
never trust a UID, username, or role supplied in request metadata. A dedicated
socket-access group may permit connecting, but connecting alone grants no role.
The socket's parent directory must prevent unprivileged replacement.

**Implementation gate:** prove that the selected gRPC C++ version exposes the
verified peer UID needed by this policy. Local transport authentication alone
is not sufficient evidence of a particular user. If it does not, return to this
design decision; do not ship a header-based identity fallback. mTLS with
explicit server-name verification is an alternative to evaluate, not an
automatic downgrade.

### 4.2 Network socket

Use mutual TLS with X.509 server and client certificates:

- The CLI validates the server chain and expected DNS/IP SAN.
- The daemon validates client chains against a dedicated configured client CA.
- Map an explicitly configured client URI SAN to permissions. Reject missing
  or ambiguous identities. Certificate CN is not the authorization key.
- Reject expired, untrusted, or unsuitable certificates.
- Possession of any certificate from the CA does not itself grant permissions.
- No plaintext TCP, server-verification bypass, or anonymous network access.

Private keys remain local to their owner; never transmit them in an RPC.
Certificate issuance, revocation, rotation, and reload policy need agreement
before enabling the network listener in production.

### 4.3 Permissions

Permissions are additive, not an implicit hierarchy:

| Permission | Allowed operations |
|---|---|
| `reader` | `BenchmarkList`, `PlanGetDefault`, `PlanList`, `ResultGet` |
| `executor` | `PlanExecute` on stored plans only |
| `benchmark-administrator` | `BenchmarkPut`, `BenchmarkUpdate`, `PlanPut` |

A principal receives multiple permissions explicitly where needed. An executor
cannot alter a plan, supply parameter overrides at execution time, or upload
definitions. A benchmark administrator can install root-equivalent executable
content, so this is not a security sandbox separating that administrator from
root. Executors also hold consequential authority: an approved remediation
plan can mutate the host and may be executed repeatedly.

Plans are immutable after `PlanPut`. Edits create a new UUID and require the
same privileged permission. Benchmark updates require that permission too.

Authorization is checked on every RPC. Recommended policy: check the
submitter's current executor permission again before a queued job starts;
if revoked, fail the job explicitly without running it. Do not automatically
cancel already-running host mutations when credentials expire.

Whether readers see all results or only selected results is an open policy
decision; reports may contain sensitive host evidence.

## 5. JSON storage recommendation

Use JSON files as the source of truth initially. An in-memory index can be
rebuilt at startup; a second database is not necessary for the initial scope.

Proposed layout:

```text
/etc/kompli/komplid.conf
/run/kompli/komplid.sock
/run/kompli/komplid.lock
/run/kompli/execution.lock
/usr/share/kompli/benchmarks/<benchmark-uuid>/
    current.json
    revisions/<sha256>.json
/var/lib/kompli/benchmarks/<benchmark-uuid>/
    current.json
    revisions/<sha256>.json
/var/lib/kompli/plans/<plan-uuid>.json
/var/lib/kompli/jobs/<result-uuid>/
    job.json
    result.json
/var/lib/kompli/work/<result-uuid>/
```

`current.json` is a daemon/package-owned record identifying a benchmark UUID
and its active revision. Each revision file contains the benchmark definition
itself, unchanged in format. UUIDs are separate from benchmark names and the
existing identity tuple.

Recommendations:

- Generate dynamic benchmark, plan, and result UUIDs using a cryptographically
  secure UUIDv4 implementation.
- Assign static benchmark UUIDs in package build metadata, preserving them
  across upgrades. Do not derive identity from installation order or pathname.
- Never modify `/usr/share/kompli/` through an RPC.
- Reject UUID collisions between static and dynamic catalogs; do not introduce
  implicit overlay precedence. Independently installed duplicate UUIDs are
  configuration/catalog errors.
- Store private dynamic state in root-owned directories, normally `0700`,
  with files `0600`. Static content is root-owned and not writable by
  unprivileged users.
- Reject traversal, symlinks, non-regular files, unsafe ownership/modes, and
  unexpected link counts for daemon-owned records. Resolve paths from trusted
  directories and validated UUID/hash components.
- Keep submitted definition bytes exactly: SHA256 means lowercase hexadecimal
  SHA256 of the UTF-8 bytes stored in the revision file, not a hash of a parsed
  and reserialized JSON object. Formatting-only changes therefore change it.
- SHA256 identifies content; it is not an authenticity signature.

### 5.1 Atomicity and recovery

The daemon holds a singleton store lock. Serialize mutation transactions.
Do not acknowledge a successful mutation before its durable commit.

For a benchmark put/update:

1. Authenticate, authorize, bound, and validate the content.
2. Write the immutable revision into a temporary file in its destination
   filesystem; flush it and atomically publish it.
3. Flush directory changes before publishing a `current.json` reference.
4. Atomically replace and flush `current.json`, then update the in-memory
   catalog and return success.

A crash can leave an unreferenced revision, but must never publish a reference
to an uncommitted revision. A failed operation leaves the previous current
record active.

Plan records are immutable and atomically published. Initial job publication
must include its durable queue record and execution snapshot before a result
UUID is returned.

For completion, durably write `result.json` before atomically publishing a
terminal job state that references it. A result file without a terminal state
after a crash is not silently treated as a completed execution.

Reuse [AtomicFile](../src/engine/AtomicFile.h) where its guarantees fit; verify
file and directory durability, ownership checks, no-follow behavior, and
create-versus-replace semantics instead of assuming atomic rename alone is
crash durability.

Startup validates records and referenced hashes before accepting execution.
Malformed or missing records must produce explicit diagnostics, not silent
omission or an empty successful list. Unreferenced temporary files are not
committed objects and can be cleaned separately. Retention and repair policy
remain open.

## 6. Benchmark identity, listing, and updates

Recommended `BenchmarkList` item:

```json
{
  "uuid": "8c072321-afb7-4af6-94b9-cec0b4dcebd8",
  "name": "example-benchmark",
  "version": "1.2.3",
  "benchmarkVersion": "3.0.0",
  "sha256": "<64 lowercase hexadecimal characters>",
  "source": "dynamic"
}
```

This is a named-field representation of the requested array entries, avoiding
positional ambiguity and exposing both agreed version fields. `source` is
recommended additional metadata.

`BenchmarkPut` validates and durably stores a definition, returning its UUID.
Recommended duplicate policy: each independent put creates a distinct UUID;
deduplication and retry behavior need approval.

`BenchmarkUpdate` retains the UUID and publishes a new immutable revision only
after the future compatibility validator accepts the transition. A numeric
version increment alone cannot establish that the update is non-breaking.

**Deferred by requirement:** admissible changes to identity, rules, defaults,
parameters, procedures, metadata, and content versions. This draft intentionally
does not invent those rules. Until they are specified and implemented,
`BenchmarkUpdate` must fail closed with `FAILED_PRECONDITION`.

Recommended static behavior: `BenchmarkUpdate` rejects a package-owned UUID.
Package upgrades, however, can change static revisions outside the RPC; their
validation/activation policy is unresolved and must not bypass the eventual
compatibility contract silently.

List does not make an otherwise ambiguous plan valid: retain the existing
rejection of duplicate benchmark identity tuples within one execution.
Whether the catalog itself prohibits distinct UUIDs sharing an identity is
still open.

## 7. Plan model

Recommended daemon plan document:

```json
{
  "apiVersion": "v1",
  "kind": "ExecutionPlan",
  "benchmarks": [
    {
      "uuid": "8c072321-afb7-4af6-94b9-cec0b4dcebd8",
      "name": "example-benchmark",
      "version": "1.2.3",
      "versionConstraint": "^1.2.3",
      "rules": {
        "1.1.1": {
          "mode": "audit",
          "parameters": {
            "EXAMPLE_PARAMETER": "default-value"
          }
        }
      }
    }
  ]
}
```

The resource envelope is a proposal for the new stored format, not a change to
the existing offline plan format. UUIDs replace `file` references only on the
daemon path. Names are display metadata, not resolution keys.

`PlanGetDefault(uuid)` returns, but does not store, a one-benchmark document:

- Every current rule is present and set to `audit`.
- Every parameter is explicitly filled from `parameterMetadata.default`.
- Rule keys remain the benchmark-local `id`, not `title`, `ruleId`, or
  procedure-dispatch `ruleName`.
- The original content version and default `^` constraint follow existing
  plan-generation behavior.

Clients can combine benchmark blocks before submitting `PlanPut(plan_json)`;
there is no separate benchmark UUID argument.

`PlanPut` validates all references, duplicate UUIDs/identities, supported
modes, declared parameters, required parameters, regular expressions, and
version constraints before storing an immutable plan. Content validity does
not require applicability to the current host at storage time; execution
does require applicability. No rule is run while creating or storing a plan.

As in the existing CLI, omitted rules are deliberately unselected and reported
as skipped. Defaults are materialized at plan creation: later benchmark updates
must not silently rewrite an already-approved plan's parameter values or add
new rules to it. Whether such updates qualify as non-breaking is deferred.

`enforce` remains unimplemented. Recommendation: reject daemon execution of any
plan containing it during preflight, before running other rules, rather than
failing partway through. Preserve existing offline CLI behavior.

Recommended `PlanList` response items contain the UUID, stored plan document,
creation time, and creating principal. This satisfies enumeration without
inventing a ninth mandatory `PlanGet` RPC; large-list handling is still open.

### 7.1 Following updates without execution races

At `PlanExecute`, under a consistent catalog view:

1. Resolve all benchmark UUIDs to current accepted revisions.
2. Check the stored version constraints and validate the entire resolved plan.
3. Freeze the plan and all resolved definition hashes as one execution snapshot.
4. Ensure the exact definition bytes remain available, including copies of
   referenced static content, for the lifetime of the retained job.
5. Durably publish the queued job before returning its result UUID.

Thus a plan follows updates at **execution acceptance**, not midway through a
run or when a previously queued job eventually starts. This timing is a
recommendation for approval.

Before any rule runs, the worker rechecks host applicability and validates all
resolved inputs. It never silently substitutes a newer definition for the
accepted snapshot. Invalid constraints or incompatible references cause an
explicit failure, not best-effort partial execution.

## 8. Proposed gRPC contract

Versioned protobuf package: `kompli.v1`.

| RPC | Request | Response |
|---|---|---|
| `BenchmarkPut` | `bytes benchmark_json` | `string uuid` |
| `BenchmarkList` | empty | repeated `BenchmarkSummary benchmarks` |
| `BenchmarkUpdate` | `string uuid`, `bytes benchmark_json` | updated `BenchmarkSummary benchmark` |
| `PlanGetDefault` | `string benchmark_uuid` | `bytes plan_json` |
| `PlanPut` | `bytes plan_json` | `string uuid` |
| `PlanList` | empty | repeated `PlanRecord plans` |
| `PlanExecute` | `string plan_uuid` | `string result_uuid` |
| `ResultGet` | `string result_uuid` | `ExecutionResult result` |

Use protobuf fields for identifiers, summaries, progress, lifecycle states, and
errors. Carry benchmark/plan/report JSON as bounded `bytes` fields containing
UTF-8 JSON. This preserves exact definition bytes and avoids lossy numeric
conversion through `google.protobuf.Struct`. Malformed encoding or JSON is a
validation error, not opaque accepted data.

Use unary RPCs initially; `ResultGet` polling provides progress. Cancelling an
RPC does not cancel an already-accepted job. Streaming, job cancellation, and
deletion are not implicitly part of this API.

Recommended status mapping:

| Condition | gRPC status |
|---|---|
| Missing/invalid caller credentials | `UNAUTHENTICATED` |
| Authenticated caller lacks permission | `PERMISSION_DENIED` |
| Malformed UUID, JSON, plan, or parameter | `INVALID_ARGUMENT` |
| Valid identifier not present | `NOT_FOUND` |
| Inapplicable host, unsatisfied version constraint, undefined compatibility policy | `FAILED_PRECONDITION` |
| Explicit conflicting identity/conditional update | `ALREADY_EXISTS` / `ABORTED`, as applicable |
| Request, queue, storage, or output limit exceeded | `RESOURCE_EXHAUSTED` |
| Service shutting down or temporarily unavailable | `UNAVAILABLE` |
| Durable storage corruption | `DATA_LOSS` |
| Unexpected internal failure | `INTERNAL` |

An accepted job that later fails is still a successful `ResultGet` lookup:
the returned execution state is `FAILED` or `INTERRUPTED`, with an explicit
error. Never translate execution failure into `Compliant`.

Set transport limits explicitly to accommodate existing 8 MiB JSON inputs plus
protobuf framing, rather than relying on gRPC defaults. Bound decompressed
content, result sizes, list sizes, queue depth, and total memory separately.
Exact operational limits and pagination require agreement.

**Retry gap:** without a request/idempotency token, a lost response after a
durable commit leaves the client uncertain whether a put or execution succeeded.
Do not automatically retry those RPCs. An optional caller-generated request
token, scoped to principal and operation and persisted with the commit, is
recommended for a later API decision; it must reject reuse with different input.

## 9. Asynchronous execution and results

Recommended state machine:

```text
QUEUED -> RUNNING -> SUCCEEDED
                 -> FAILED
                 -> INTERRUPTED
QUEUED -----------> FAILED       (for example: executor permission revoked)
```

`SUCCEEDED` means the execution completed without operational errors; its
compliance report may still be `NonCompliant` or `NotApplicable`.

Example `ResultGet` representation, shown as JSON for readability:

```json
{
  "uuid": "7ef43758-1083-412f-a61b-55fb89cbf61d",
  "planUuid": "ea2994ca-bf89-4521-b416-3370ce967006",
  "state": "RUNNING",
  "submittedAt": "2026-11-20T08:00:00Z",
  "startedAt": "2026-11-20T08:00:01Z",
  "progress": {
    "totalRules": 10,
    "finishedRules": 3,
    "skippedRules": 2,
    "currentRule": {
      "benchmarkUuid": "8c072321-afb7-4af6-94b9-cec0b4dcebd8",
      "id": "1.1.4"
    }
  },
  "benchmarks": [
    {
      "uuid": "8c072321-afb7-4af6-94b9-cec0b4dcebd8",
      "version": "1.2.3",
      "sha256": "<exact execution revision hash>"
    }
  ]
}
```

Progress counts selected rules: `finishedRules` counts selected rules whose
attempt has finished, whether successful or failed; `skippedRules` counts
unselected definition rules and is excluded from `totalRules`.
No elapsed-time percentage is promised. A single filesystem scan or procedure
may run for a long time without completing a rule.

Persist queue admission, state transitions, and rule-boundary checkpoints.
Expose timestamps and the last durable checkpoint so that readers can
distinguish recorded progress from instantaneous worker activity.

On success, attach the unchanged canonical report under `report`; allow the
CLI to export that JSON directly to existing renderers. Record daemon/engine
version, submitting principal, the stored plan snapshot, and exact benchmark
UUIDs/versions/hashes alongside it.

On failure, expose a stable error category, explanatory message, failed rule
identity where known, and explicitly incomplete rule evidence. Do not fabricate
a successful canonical report from a partial run. The existing result schema
has no operational-error status: keep job failure outside its compliance
status enumeration.

Recommended initial error policy: fail fast, retaining evidence already
produced. Whether daemon plans expose the offline CLI's continue-on-error
option remains open.

### 9.1 Worker isolation and host mutation

Run one job at a time initially, with sequential rules and a fresh engine,
context, and private workspace per execution. RPC reads remain responsive
while execution blocks.

Recommendation: launch a fresh executable worker using spawn/exec, not a
bare fork into a multithreaded gRPC process. Do not inherit listener sockets,
TLS private-key descriptors, or unrelated store descriptors. Communicate via
private bounded IPC. Process separation contains crashes and engine lifetime;
it does not sandbox root-capable procedures.

Workers must not outlive their supervisor unnoticed. Recommended production
service management is systemd with control-group cleanup. Hold an execution
lock for the actual worker lifetime and refuse recovery/start of new work
while a prior worker is still live. The precise child-process containment and
non-systemd lifecycle contract require an implementation decision.

On restart:

- Recover committed `QUEUED` jobs, recheck authorization, and retain admission
  order using a persisted sequence.
- Once prior workers are confirmed stopped, mark committed `RUNNING` jobs
  `INTERRUPTED`. Never resume at a rule checkpoint or automatically retry them.
- Preserve partial evidence and warn that remediation may already have changed
  the host. A checkpoint is not a transaction boundary for host changes.
- Keep terminal results available.

This serializes daemon jobs only. Existing offline CLI and Machine
Configuration processes can still mutate the same host concurrently.
The filesystem scanner's existing lock is not a whole-host execution lock.
Whether to add shared cross-entry-point coordination is an explicit open
decision because it affects the behavior being preserved.

## 10. Configuration recommendation

The required configuration file is JSON despite its `.conf` suffix.
Illustrative local-only configuration:

```json
{
  "configVersion": 1,
  "listeners": [
    {
      "type": "unix",
      "path": "/run/kompli/komplid.sock",
      "group": "kompli",
      "mode": "0660"
    }
  ],
  "authorization": {
    "localPrincipals": [
      {
        "uid": 0,
        "permissions": ["reader", "executor", "benchmark-administrator"]
      }
    ],
    "certificatePrincipals": []
  }
}
```

The named socket group must be provisioned by packaging. Optional TCP listener
shape:

```json
{
  "type": "tcp",
  "address": "127.0.0.1:7443",
  "tls": {
    "certificateFile": "/etc/kompli/pki/server.crt",
    "privateKeyFile": "/etc/kompli/pki/server.key",
    "clientCaFile": "/etc/kompli/pki/client-ca.crt"
  }
}
```

These are illustrative schema proposals; the port is not a reserved or agreed
default. A TCP listener always requires TLS and client certificates.

Recommended configuration behavior:

- Require root-owned, non-group/world-writable configuration and trusted parent
  directories. Apply stricter private-key permissions.
- Reject malformed JSON, unknown settings, unsupported configuration versions,
  invalid permission names, duplicate principals, and insecure listeners.
- Fail startup explicitly for missing/invalid required configuration rather
  than guessing network settings.
- Log effective endpoints and validation errors without key material,
  parameters, or full benchmark payloads.
- Use a controlled service environment and safe executable search path.
- Initially apply configuration/certificate changes through service restart;
  hot reload is not assumed.

Storage roots above are fixed requirements, not additional configuration
knobs. Queue, execution duration/output limits, retention, and shutdown grace
need explicit values before implementation. Do not add arbitrary defaults here.

## 11. CLI recommendation

Keep all current commands and their behavior:

`kompli plan`, `kompli run`, `kompli list`, and `kompli render`.

Add a distinct daemon command namespace so old scripts never silently switch
to remote or asynchronous execution:

```text
kompli daemon benchmark put <file>
kompli daemon benchmark list
kompli daemon benchmark update <uuid> <file>
kompli daemon plan default <benchmark-uuid>
kompli daemon plan put <file>
kompli daemon plan list
kompli daemon plan execute <plan-uuid>
kompli daemon result get <result-uuid>
```

Proposed connection options: `--endpoint`, `--ca`, `--cert`, `--key`, and a
per-RPC deadline. Local socket is the default endpoint. Remote credentials are
client configuration, not read from the server's daemon configuration.
No automatic local-to-network or authenticated-to-insecure fallback.

The CLI reads upload files locally and sends their bounded content, never
their path for server-side opening. Local upload-file permission policy need
not impersonate the root-owned offline execution contract: the authenticated,
authorized upload is the daemon trust boundary.

Print identifiers and machine-readable data to stdout; diagnostics to stderr.
`plan execute` returns promptly with a result UUID. Progress is obtained through
`result get`; a wait/poll convenience flag is optional, not part of the RPC
contract.

For a completed successful job, a proposed `result get --report` emits only
canonical report JSON, suitable for `kompli render`. It fails explicitly for
queued, running, failed, or interrupted jobs.

Recommended exit behavior: nonzero on transport/authentication/validation
failure or a fetched failed/interrupted job. Submission success does not claim
compliance. Preserve the existing offline exit behavior, including the
distinction between an operational failure and a noncompliant report.
Final command spelling and output-format options remain reviewable.

## 12. Build, packaging, and validation

Suggested implementation increments:

1. Extract shared plan logic and execution orchestration without changing
   offline CLI results, exits, or library behavior.
2. Add validated JSON storage and immutable execution snapshots.
3. Specify the non-breaking update policy and static-content activation rules.
4. Add the durable queue, worker lifecycle, progress, and recovery.
5. Add gRPC, proven local peer identity, network mTLS, and permission checks.
6. Add CLI commands, configuration schema, service unit, and packaging.

Expose independent daemon/client build options. Make engine/benchmark I/O
available when either consumer needs them, rather than building `benchmarkio`
only under `BUILD_KOMPLI_CLI`. Select gRPC/protobuf versions and target-level
C++ requirements explicitly; the repository currently defaults to C++11.
Do not raise the engine/library language requirement accidentally.

Package the service unit, socket directory/group setup, sample configuration,
and static benchmark catalog metadata. Service hardening must not block
legitimate audit/remediation operations; validate capabilities and filesystem
restrictions against real procedures rather than copying a generic sandbox.

Required validation before implementation is considered complete:

- Existing plan/execution/formatter tests pass after extraction. Compare
  normalized reports on representative audit/remediation fixtures, including
  mixed modes, omitted rules, parameter validation, version constraints,
  multiple benchmarks, and host mismatch.
- Build and exercise `libOsConfigResource.so` with the daemon disabled and
  absent. Verify exports, adapter load/unload behavior, payload/report
  behavior, and package ZIP contents.
- Verify the actual local UID authorization path with distinct allowed and
  denied users; never substitute request headers in this test.
- Exercise the complete RPC/permission matrix and network certificate failure
  cases, including unlisted but CA-valid clients and server-name mismatch.
- Prove unauthorized plan upload, execution-time parameter overrides, and
  static benchmark writes are rejected.
- Confirm byte-exact SHA256 and stable UUID behavior across restart, update,
  package upgrade, and concurrent catalog reads.
- Fault-inject crashes around writes, renames, file/directory flushes, queue
  admission, and completion. No acknowledged job/plan/revision may disappear
  or become a success-shaped partial record.
- Verify job acceptance is asynchronous, only one daemon worker mutates at a
  time, progress counts are defined, worker failure leaves RPC service alive,
  and interrupted remediation is never automatically repeated.
- Verify updates during queueing/execution cannot alter an accepted snapshot,
  including removal/replacement of package-installed definition files.
- Verify whole-plan preflight happens before the first rule and that errors
  remain distinct from compliance findings.
- Exercise request/output/queue/disk limits and explicit error reporting.
- Once defined, add compatibility-policy tests that fail before the validator
  is implemented; until then verify `BenchmarkUpdate` fails closed.

## 13. Decisions still needed

The draft intentionally leaves these unresolved:

1. **Non-breaking update semantics**, including version transitions and their
   effect on existing plans. No semantic rule is implied by `^` or `~` alone.
2. **Static catalog lifecycle:** package UUID assignment, upgrade validation,
   catalog refresh timing, rollback/downgrade policy, and whether a dynamic
   copy/fork of a static benchmark is desired.
3. **Visibility:** whether reader permissions cover all plans and host results,
   or require per-object/owner scoping.
4. **Execution bounds:** queue size, execution timeout, output limits, retention,
   disk quotas, shutdown grace, and whether continue-on-error is exposed.
5. **Retries/concurrency:** idempotency tokens, update preconditions such as an
   expected SHA256, and duplicate-put/duplicate-identity policy.
6. **Cross-entry-point execution:** whether daemon, offline CLI, and Machine
   Configuration need mutual exclusion, and acceptable compatibility impact.
7. **PKI operations:** certificate provisioning, identity SAN profile,
   revocation, rotation, and whether restart-only reload is sufficient.
8. **Operational API shape:** list pagination/size limits, final CLI spelling,
   and whether additional get/export or recovery-discovery commands are needed.
9. **Proposed semantics to approve:** snapshot timing at admission,
   immutable plans, package-owned update rejection, and worker supervision.

These are review questions, not implementation defaults.
