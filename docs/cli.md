# kompli CLI contract

This document defines the commands, arguments, options, exit behavior, and
on-disk formats exposed by the [kompli CLI](glossary.md#kompli-cli).
The [glossary](glossary.md) distinguishes definitions, plans, procedures and
the different result forms.

## 1. Command overview

| Command | Description |
|---|---|
| `kompli render [file]` | Render a canonical result JSON (from `plan`+`run`) into a presentation format. |
| `kompli plan <file>...` | Generate a plan file selecting a mode (audit/remediate/enforce) per rule, from one or more definition files. See §2. |
| `kompli run <plan-file>` | Execute a plan file (one or more benchmark files), emit one combined canonical result JSON. See §2. |
| `kompli list <file>` | List every rule's `id`/`title`, one per line. See §2. |

### Command and artifact flow

```mermaid
flowchart LR
    definitions["Benchmark-definition JSON<br/>(one or more verified files)"]
    list["kompli list &lt;file&gt;"]
    inventory["Rule inventory<br/>id + title"]
    plan["kompli plan &lt;file&gt;...<br/>toggles + --param"]
    planFile["Plan JSON"]
    run["kompli run &lt;plan-file&gt;"]
    result["Canonical result JSON<br/>(run stdout)"]
    resultFile["Canonical result JSON<br/>(file)"]
    resultStdin["Canonical result JSON<br/>(stdin)"]
    renderFile["kompli render &lt;file&gt;"]
    renderStdin["kompli render<br/>or kompli render -"]
    report["JUnit or text report"]

    definitions --> list --> inventory
    definitions --> plan --> planFile --> run
    definitions -. "referenced by plan" .-> run
    run --> result
    result -- "shell redirect: &gt; result.json" --> resultFile --> renderFile --> report
    result -- "pipe" --> resultStdin --> renderStdin --> report
```

`list` and `plan` inspect definitions without executing rules. `run` resolves
the definition paths recorded by the plan and executes its per-rule choices.
`render` is a separate, root-free presentation step and accepts canonical JSON
from either a file or stdin. Omitting the filename and passing `-` both select
stdin:

```bash
kompli run plan.json > result.json
kompli render result.json
kompli render < result.json
kompli render - < result.json
kompli run plan.json | kompli render
```

Common flags: `-h/--help`, `-V/--version`, `-v/--verbose`, `-d/--debug`.
`-l/--log-file <path>` writes logs to a validated file instead of stderr.
`run`-only: `-e/--continue-on-error`.
`plan`-only: repeatable
`--audit=<section>` / `--remediate=<section>` / `--enforce=<section>`
toggles (flag names kept for continuity with the former `section`
field, see §2), `-o/--output`.
`render`-only: `-f/--format {junit,nested-list,compact-list,debug}` (default
`junit`), `--suite-name`. `list` takes no flags beyond the common ones -
see §2.

`plan`/`run`/`list` all require a file as a positional
argument (the benchmark-definition file for `plan`/`list`, the plan file for
`run`); a missing path or `-` is a hard error — stdin is deliberately
unsupported for definitions (see the input-hardening posture in
`src/kompli/THREAT_MODEL.md`). `render` is a
root-free, pure transformation and does accept stdin.

There is no whole-file, single-mode command — `plan`+`run` (§2) is the only
way to scope and execute rules; a plan can still cover an entire file (every
rule seeded at one mode) when that's what's wanted.

## 2. `plan` / `run`: per-rule granularity

### Why

Different rules may need different modes (`audit` vs `remediate` vs the
reserved, not-yet-working `enforce`) in the same run. The CLI needs an input
model that can express that without forcing a user to
hand-enumerate every rule for the common "run everything" case. There is no
separate `audit`/`remediate` command that applies one mode to a whole file —
`plan`+`run` is the only input model, whether a plan covers one rule or
every rule in a file.

### `kompli list <file>`

Enumerates rules in a benchmark-definition file: prints each rule's `id` and
`title`, tab-separated, one per line, in document order, to stdout. Root-free
(same posture as `plan`/`render` — it only reads and parses the file via the
shared `BenchmarkDefinition::ParseFile`, so it inherits the same input-hardening
posture as `plan`/`run`). No flags beyond the common ones
(`-h/-V/-v/-d`); `--continue-on-error`/toggles/`--output`/`--format`
are all rejected, matching `plan`'s scoping. This is the prerequisite for
building a plan: a user or script needs to know what to reference before it
can toggle a rule's mode. `id` is
kompli's *sole* externally-quoted per-rule
identifier — a separate `section` field used to exist but was eliminated,
and the field itself was later renamed from `payloadKey` to `id`;
it's dot-form for some frameworks (e.g. `1.1.1.1`), and doubles as both the
CLI-facing argument (`--audit=<section>` — flag name kept for continuity
with the former `section` field) and the plan file's lookup key, with no
translation step between the two.

**Rule-identity caveat (enforced by the parser — see §5):** `id` is
only guaranteed unique *within one benchmark-definition file*, not globally.
Definitions-generator-produced files won't collide in
practice, but kompli intends to support user-authored custom rule sets too,
which can't be guaranteed unique against anything else on the system.
See "Multiple definition files in one `plan`" below — each block is still
independently scoped to its own file; there is no cross-file rule identity.
`title` is display data and may repeat within a file; it is printed verbatim,
including an existing `id` prefix. Select rules by `id`, never by `title`
or the non-unique procedure-dispatch `ruleName`.

### `kompli plan <file>`

Generates a plan: **every** rule in `<file>` is seeded at `mode: audit`
(never a mutating default). Toggle specific rules with repeatable
`--audit=<section>` / `--remediate=<section>` / `--enforce=<section>` flags
(`--enforce` is accepted and recorded like the others, consistent with
keeping `enforce` in the plan contract even though `run` can't actually
execute it yet — see §2's `enforce` note). **Output default:**
standard output, same as `render`; `-o/--output
<path>` writes to a file instead. `--pin=<caret|tilde|exact>` selects
one content-version constraint for all input definitions (default: `caret`).

**Toggle semantics**: applying `--audit=X` when `X` is already
`audit` in the plan is a no-op; it only modifies `X` if the plan currently
has it in a different mode. Same for `--remediate=`/`--enforce=`. Flags are
applied in argument order, so `--audit=X --remediate=X` in one invocation
resolves to `remediate` (the later flag is the one still in effect once both
have been applied) — not an error, just ordinary last-applied-wins toggling.
An unrecognised `--audit=`/`--remediate=`/`--enforce=` section is a hard
error (fail fast), matching the eager-validation principle in §4.

**Plan file format** (JSON — kept lean, no new parser dependency; the
codebase already leans on `parson` everywhere and this keeps it that way).
One plan can span **multiple** benchmark files (see "Multiple definition
files in one `plan`" below) —
`kompli plan <file>...` is variadic: one or more definition files on
the command line produce **one** plan with one `benchmarks[]` entry per file:

```jsonc
{
  "benchmarks": [
    {
      "file": "ubuntu24.04.benchmark.json",
      "name": "ubuntu24.04",     // from the definition's metadata.name
      "version": "1.0.0",       // from the definition's spec.version
      "versionConstraint": "^1.0.0",
      "rules": {
        "1.1.1.1": { "mode": "audit", "parameters": { "PKG_NAME": "cramfs" } },
        "1.1.2": { "mode": "remediate", "parameters": {} }
      }
    }
  ]
}
```

Each entry records the definition's `spec.version` as `version` (`x.y.z`).
`--pin` sets every entry's `versionConstraint`: `caret` (default) writes
`^x.y.z` (same major), `tilde` writes `~x.y.z` (same major.minor), and
`exact` writes `x.y.z`. The `version` field is unchanged by `--pin`.
Before evaluating any rules, `run` checks each definition's current version
against its constraint: compatible updates run and are logged; an incompatible
version is a hard error. Review a new plan before widening a pin.

Each `rules` map is keyed by `id` — now just the opaque remainder,
not the full `/<framework>/.../...` path, since the file-level prefix
(framework/distribution/distributionVersion/benchmarkVersion) is hoisted into
each `benchmarks[]` entry's referenced file metadata rather than repeated per
rule.

Each rule's value is an object, not a bare mode string, so parameters travel
alongside mode (see "Parametrization" below) rather than needing a second,
key-synchronized map. Every rule's `parameters` is pre-filled from the
rule's `parameterMetadata` defaults at plan-generation time and can be
overridden by hand-editing the plan or via `--param=` (see "Parametrization"
below).

- Checksum validation of the benchmark file is deliberately **not** kompli's
  job — that's the package manager's/admin's responsibility for whatever
  delivers definitions to `/etc/kompli/definitions/`. Plans therefore pin a
  benchmark by `file`, not by content hash.
- Plans are meant to be hand-editable afterward. A rule manually **removed**
  from a block's `rules` map is not an error — it's how a user narrows a plan
  down. A whole `benchmarks[]` entry can be removed the same way.
- `plan` validates every `--audit=`/`--remediate=`/`--enforce=` rule
  reference against the benchmark file eagerly (fail fast) — see §4 for why
  `run` re-validates too.

### Multiple definition files in one `plan`

The `plan` positional argument is variadic: `kompli plan <file>` covers a
single file; `kompli plan <file1> <file2> ...` produces one plan whose
`benchmarks` array has one entry per file, in argument order. This needs no
new keyword (no `plan generate`/`plan derive`) because `plan` already *is*
the "generate a plan from a definition" command — the runtime plan format
already supports multiple `benchmarks[]` entries (see above).

- **Duplicate files: hard error.** The same file path given twice
  (or two different paths that canonicalize to the same file) is rejected
  eagerly, matching the fail-fast principle in §4 — a plan with two entries
  for one file is never a sensible thing to generate.
- **Cross-file benchmark-identity uniqueness: hard error.** Two
  *different* file paths are still rejected if they resolve to the same
  `(framework, distribution, distributionVersion, benchmarkVersion)` tuple
  (each file's own hoisted `framework`/`distribution`/`distributionVersion`/
  `benchmarkVersion` metadata) — that tuple identifies
  *which benchmark* a file is, and §1's one-prefix-per-file invariant only
  guarantees uniqueness *inside* one file, not across several given to one
  `plan` invocation. Two files sharing a tuple are either the same benchmark
  staged twice under different names, or two genuinely different revisions
  disagreeing about which one is current — both are ambiguous inputs, not a
  case to silently pick one and continue. Checked before any rule references
  are resolved (fail fast, §4). This is **separate from, and in addition to**
  the per-file `id`-uniqueness check (§5) — one governs uniqueness of rules
  *inside* a file, the other governs uniqueness of *which files* may appear
  together.
- **The same check applies to `run` too.** `run`'s multi-`benchmarks[]`-block
  execution (§2)
  must reject a hand-edited plan with two blocks pointing at files that
  share a `(framework, distribution, distributionVersion, benchmarkVersion)`
  tuple — `Main.cpp`'s `run` dispatch calls `CheckUniqueBenchmarkIdentities`
  (`Plan.cpp`/`Plan.hpp`) over every block's already-resolved
  `BenchmarkInfo`, before evaluating any rule, whether the plan was
  hand-assembled or produced by the multi-file `plan`.
- **Toggle-flag ambiguity across files.** `id` is only guaranteed
  unique *within* one file (the rule-identity caveat under `kompli list`
  above) — with several files in one `plan` invocation, an unqualified
  `--audit=<id>` could match a rule in more than one of them. Resolution:
  when **more than one** file is given, every `--audit=`/`--remediate=`/
  `--enforce=`/`--param=` value must be **qualified** as `<file-basename>:<id>` (e.g.
  `--audit=ubuntu24.04.benchmark.json:1.1.1.1`); an unqualified value is a
  hard error in that case. With exactly **one** file, unqualified values keep
  working exactly as with a single-file `plan` (no forced migration for the
  common case). An unrecognised `<file-basename>` (doesn't match any of the
  given files) or an `id` not found in the file it's qualified against is a
  hard error, same as the unqualified-unrecognised-section error.
- **Output, unchanged.** Same `-o/--output` behavior; still one JSON document
  on stdout or to the given path.
### Parametrization

Procedures can be parametrized (for example, with a package name or file
mode). Unified definitions carry default values for every parameter.

- **Plan generation pre-fills every rule's parameters with their defaults.**
  A rule's `parameterMetadata` (name → `{default, validationRegex, mandatory,
  displayName}`) is a plain, top-level sibling of `payload` in the
  benchmark-definition schema — not buried inside the opaque procedure
  payload — so `plan` reads it directly (no need to involve the engine at
  all for this). Since defaults are always present, initial plan generation
  never has a rule with missing/unknown parameter values.
- **Overriding a value**: primarily by hand-editing the generated plan
  (change a value under a rule's `parameters`) — the plan already has every
  parameter pre-filled, so most users only need to touch the handful they
  actually want to change. `plan` also has a repeatable
  `--param=<ref>.<name>=<value>` flag as a scripting convenience for the
  same edit, applied like the mode-toggle flags (only at `plan`
  generation/editing time, not at `run` — `run` executes the plan file's
  exact contents, it doesn't accept its own overrides). `<ref>` uses the
  same qualification form as a toggle's `<ref>` (see "Multiple definition
  files in one `plan`" above): an unqualified `<id>`
  with one input file, or `<file-basename>:<id>` with more than one.
- **Validation extends to parameters, same eager-plus-re-validate pattern as
  rule references (§4)**: a `--param=` name must exist in the rule's
  `parameterMetadata`, and its value must match `validationRegex` when the
  rule declares one — checked at `plan` time (fail fast). `run` threads a
  plan's resolved parameter values into the procedure it executes
  (`ApplyParameterOverrides`), overwriting the procedure's own baked-in
  defaults with the plan's.
- **Result reporting needs no schema change.** `kompli-result.schema.json`'s
  per-rule object already has a required `parameters` field — the actually-
  used values (defaults or overrides) are threaded through into it.

### `kompli run <plan-file>`

Executes a plan: for each `benchmarks[]` entry, re-resolves its `file` and
re-validates applicability **once for that file** against the current host,
then for each rule present in that block's `rules`, runs it in the specified
mode. All blocks' results are combined into **one** canonical result
document covering the whole plan.

- **Cross-distro/version mismatch: hard error, whole run aborts.**
  If any block's file doesn't match the current host's distribution/version,
  `run` fails immediately — it does **not** skip that block and continue with
  the rest. Rationale: partial results from a plan that silently dropped a
  mismatched benchmark would be misleading ("let's not mix too much,
  otherwise we'd have to work with partial reports"). This is the
  resolution to the cross-distro-mixing question for multi-file plans.
- **Duplicate benchmark identity across blocks: hard error.** Before
  evaluating any rule, `run` checks every block's already-resolved
  `BenchmarkInfo` and refuses the plan if two blocks
  share the same `(framework, distribution, distributionVersion,
  benchmarkVersion)` tuple (`CheckUniqueBenchmarkIdentities` in `Plan.cpp`) —
  such a plan is ambiguous (the same benchmark staged twice, or two
  revisions disagreeing about which is current), not a case to silently
  pick one and continue. The same check applies to the variadic `plan`
  (see "Multiple definition files in one `plan`" above) at generation time.
- Re-validates every rule reference against each (re-loaded) benchmark file
  — belt-and-suspenders with `plan`'s eager validation, since a file could
  have changed between the two commands (TOCTOU). This is drift *reduction*,
  not a hard guarantee — accepted tradeoff, not a gap to close later.
- A rule that exists in a benchmark file but is **absent** from that block's
  `rules` map is not evaluated, and appears in the result with a `Skipped`
  status (see §3) rather than being silently omitted — distinguishing
  "skipped by the plan" from "just not present in the output" in the JSON.
- A rule set to `enforce` fails that rule with a logged error (honoring
  `--continue-on-error`) rather than producing a result for it — `enforce`
  has no execution backend (see §2's note on the reserved value).

## 3. Result schema changes this implies — Implemented

`kompli-result.schema.json`'s `action` field moved from the **top-level**
envelope to **per-rule** (`$defs/rule`): once one `run` invocation can mix
modes across rules, a single result-wide `action` cannot describe it.
`action` is absent on a rule whose `status` is `Skipped` (a rule present in
the benchmark file but absent from a `run` plan's `rules` map, so never
executed - a new `status` enum value, see §2).

## 4. Validation timing

Both `plan` (at generation) and `run` (at execution) validate rule references
against the benchmark file. This is intentionally redundant — good UX
(fail fast) plus a TOCTOU safety net (the file could change between the two
commands) — not a substitute for a real locking/transaction guarantee, which
is out of scope here.

## 5. Rule-reference uniqueness

A rule reference (`id`, which plan/run key on, and which is
kompli's *sole* per-rule identifier) must be unambiguous within one file for any of the above to safely rely on
it. `BenchmarkDefinition::ParseString`/`ParseFile`
(`src/benchmarkio/BenchmarkDefinition.hpp`) must
**reject** a document with a duplicate `id` across its rules, checked as each
rule is parsed.

`BenchmarkIO::Resource` retains `id` verbatim for plan generation and
execution.

## Post-quantum cryptography (PQC)

The standalone CLI ships two **audit-only** profiles for Ubuntu 24.04 and
RHEL 9.x. They are kompli interpretations of the
[December 30, 2026 USG statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
and the [NIST transition tables](https://csrc.nist.gov/projects/crypto-transitions/timelines),
not a NIST certification or a national-security-system policy.

| Profile | What the result means |
|---|---|
| `pqc-transition` | The reviewed configuration excludes the targeted alternatives, or a required owner review is current. A better option listed first does not excuse a prohibited fallback. |
| `pqc-readiness` | Separately checks for configured ML-KEM key establishment and ML-DSA or SLH-DSA certificate keys. It does not establish exclusive use or observed negotiation. |

For example, a standard SSH service offering both `mlkem768x25519-sha256` and
`curve25519-sha256` passes `PQC.SSH.READY` but fails `PQC.SSH.03`. An
interim P-384-only list has the opposite result. P-384 and P-521 are
exceptions to the statement's prime-field EC priority, not PQC. The
transition profile is deliberately stricter than a migration schedule:
compensating controls and allowed archival verification are not evidence
that an algorithm has been disabled for new use.

### Run a profile

To build from source and try both profiles together, follow the
[Ubuntu 24.04 VM walkthrough](pqc-ubuntu-vm.md).

Use the file matching the host. From a private report directory:

```bash
umask 077
target=ubuntu-24.04                # or rhel-9
profile=pqc-transition             # or pqc-readiness
definition=/etc/kompli/definitions/$profile-$target.benchmark.json
plan=/etc/kompli/plans/$profile.json
kompli list "$definition" &&
sudo kompli plan --pin=exact -o "$plan" "$definition" &&
sudo kompli run "$plan" > "$profile-result.json" &&
kompli render -f nested-list "$profile-result.json"
```

`cmake --build build --target kompli` generates all four definitions in
`build/definitions/` from the [shared policy](../src/kompli/benchmarks/pqc/generate.py).
The CLI install places them under `/etc/kompli/definitions/` and creates
the private plans directory. For an uninstalled build, stage the reviewed
definitions as root-owned regular files (0644) in a root-owned directory
(0755) and create `/etc/kompli/plans/` with mode 0700. Do not run a plan
from an untrusted checkout. The definitions require the corresponding
kompli build, but no network, Python runtime, kompli daemon or Azure connection.
`--pin=exact` pins the content version, not its authenticity.

### Coverage and limitations

| Rules | Evidence |
|---|---|
| `PQC.SSH.*`, `PQC.KEY.*` | Standard `/usr/sbin/sshd -T` server configuration, explicit `Match` overrides and includes. Key exchange checks include the separate GSSAPI list when enabled. The profile requires a standard `ssh.service` (Ubuntu) or `sshd.service` (RHEL) startup; local unit overrides, custom options, missing systemd evidence and unresolved relative lists require review. Public sidecars and certificates are inventoried by type, not proof of a matching private key or actual use. |
| `PQC.IKE.*` | strongSwan `swanctl.conf` in `/etc/swanctl/` or `/etc/strongswan/swanctl/`. Checks IKE and child ESP/AH proposals, including fallbacks, additional exchanges and inherited sections. IKE groups 22/23/24 are `modp1024s160`, `modp2048s224`, `modp2048s256`, not `modp2048`. Key-exchange components are assessed separately; readiness reports presence anywhere in IKE proposals. Implicit defaults, unresolved includes, symlinked inputs and signs of legacy `ipsec.conf` deployments require review. |
| `PQC.POLICY.*` | Explicit OpenSSL system defaults reached through `openssl_conf`, `ssl_conf` and `system_default`, including literal absolute file includes. Directory includes, provider defaults and ambiguous lists require review. RHEL also checks expanded global and scoped `group`/`sign` lists in `/etc/crypto-policies/state/CURRENT.pol`. Generic ECDSA hashes do not establish the permitted curves. |
| `PQC.TLS.*` | nginx HTTP TLS virtual servers from `/etc/nginx/nginx.conf`, including inherited groups, signature lists, `ssl_ecdh_curve` and `ssl_conf_command` overrides. Custom `ssl_dhparam` or `DHParameters` files are flagged separately because their groups cannot be established by name. Configured groups do not prove protocol compatibility. |
| `PQC.X509.*` | Checks leaf keys and signatures for nginx public certificate bindings. An issuer key requires a validating signature from the supplied chain. If a trust anchor is omitted, the signature can still identify an unambiguous signing family, never an ECDSA curve. Mixed or unsupported PEM inputs require review. This does not validate PKI trust; do not add a root to a served chain just for the audit. |
| `PQC.REVIEW.01`, `PQC.REVIEW.02` | Owner evidence for pairing-based cryptography and for remaining dependencies, respectively. Include other VPN stacks (including Libreswan), application libraries, clients, external TLS termination, containers, firmware, code signing, authentication, trust roots, custom service instances and policy opt-outs. |

Review high-value or exposed systems, long-lived sensitive data and hard-to-replace
trust infrastructure first. Confirm patching and credential renewal separately.
Address DSA, deprecated DH groups and pairing schemes immediately; accelerate
migration from prime-field curves other than P-384/P-521. This benchmark
does not change algorithms, restart services, rotate keys or probe peers.
Each rule answers only the stated question. For example, excluding DSA
does not validate EC choices, RSA key sizes or signature hashes. Run the
whole transition profile rather than treating one priority tier as a baseline.

### Owner evidence and result handling

Both reviews default to `unreviewed` and are **NonCompliant** until supported
by evidence. Set `OUTCOME` to `present` for a known exposure or `clear` only
after a scoped review rules it out. Supply a non-sensitive ticket or inventory
reference and an inclusive UTC expiry date. For example, add these options
to `kompli plan` for a completed pairing review (substitute real values):

```text
--param=PQC.REVIEW.01.OUTCOME=clear
--param=PQC.REVIEW.01.REFERENCE=inventory-123
--param=PQC.REVIEW.01.EXPIRES=2027-03-31
```

Record `PQC.REVIEW.02` independently. These are attestations, not machine
detections. Parameters are echoed in the report; never enter credentials,
key material or confidential inventory data. A review cannot override a
failed automatic check.

Inspect the exit code **and** the result JSON. A zero exit means evaluation
completed, not that the profile passed. `NonCompliant` can mean a listed
algorithm was present or evidence was incomplete (for example an implicit
default or unknown name); use the indicators to distinguish them.
`NotApplicable` means the scoped service or role was absent and propagates
to the overall result unless another rule fails. `Skipped` means the plan
omitted the rule. A collection error aborts by default. `--continue-on-error`
can produce a partial report and exit 1; verify the expected rule IDs before
using a report. Passing the scoped rules is not a guarantee about every
application or live connection on the host.
