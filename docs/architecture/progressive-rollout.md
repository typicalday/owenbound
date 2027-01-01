# Progressive Step Rollout and Canonical Digesting

Owenbound supports **progressive step replacement** (`@typicalday/owenbound/rollout`) so teams can migrate an enrolled workflow step from a legacy implementation to a candidate implementation through controlled `legacy`, `compare`, and `candidate` phases—without altering `src/core/`, without introducing non-deterministic sampling, and without leaking raw artifact payloads into telemetry.

Rollout determinism and output comparison build directly on `canonicalDigest` exported from `@typicalday/owenbound/verification`, reusing RFC 8785 canonical JSON (`canonicalJson`) and SHA-256 across Node.js and Cloudflare `workerd`.

## Architectural overview

Progressive rollout wraps any standard Owenbound `Step` from outside the core engine:

- **`src/core/` remains untouched:** Graph compilation, schema validation, deep-frozen snapshots, cooperative cancellation, and provenance traces keep identical semantics regardless of whether a step is plain or rollout-wrapped.
- **Portable across Node.js and Cloudflare `workerd`:** `src/rollout/` contains zero Node built-ins, zero timers (`setTimeout`/`setInterval`), zero network globals, and zero third-party dependencies beyond `@typicalday/owenbound`'s single runtime dependency (`@cfworker/json-schema`).
- **Metadata-only observability by default:** Telemetry hooks report rollout decisions, digest match classifications, timeout/budget outcomes, and durations—never raw input or output artifact values and never raw host exception text.

```mermaid
flowchart TB
  subgraph Core["Unchanged Core Engine (@typicalday/owenbound — src/core/)"]
    Workflow["CompiledWorkflow & runWorkflow"]
    Contracts["ArtifactDefinition Schemas & Frozen Snapshots"]
  end

  subgraph Verification["Verification Primitives (@typicalday/owenbound/verification — src/verification/)"]
    CanonJson["canonicalJson (RFC 8785)"]
    CanonDigest["canonicalDigest (RFC 8785 + SHA-256)"]
  end

  subgraph Recording["Recording Budget Helper (src/recording/byte-budget.ts)"]
    ByteBudget["capturedJsonSize (UTF-8 byte & 512-depth cap)"]
  end

  subgraph Rollout["Progressive Rollout (@typicalday/owenbound/rollout — src/rollout/)"]
    Controller["createRolloutController (mode, uint32 cohort sampling, budgets, timeouts)"]
    Wrapper["wrapStepWithRollout (Step -> Step)"]
    LegacyStep["Legacy Step Handler"]
    CandidateStep["Candidate Step Handler"]
    Telemetry["Metadata-Only Telemetry Observer"]
  end

  Workflow --> Wrapper
  Wrapper --> Contracts
  Wrapper --> Controller
  Controller --> CanonDigest
  CanonDigest --> CanonJson
  Controller --> ByteBudget
  Controller --> LegacyStep
  Controller --> CandidateStep
  Controller -. "metadata only (zero payloads)" .-> Telemetry
```

## Shared `canonicalDigest` primitive (`@typicalday/owenbound/verification`)

`@typicalday/owenbound/verification` exports `canonicalDigest` alongside `canonicalJson` so every subsystem that needs a cross-runtime content digest uses the exact same canonicalization and hashing pipeline:

1. **Strict RFC 8785 serialization:** Serializes any strict JSON value via `canonicalJson` (UTF-16 code-unit key ordering, finite numbers with `-0` normalized to `0`, well-formed Unicode strings, dense arrays, plain objects only, cycle rejection).
2. **SHA-256 hashing via WebCrypto or injected hasher:** Encodes the canonical JSON string as UTF-8 and hashes it to a `sha256:<64-hex>` digest using `crypto.subtle.digest("SHA-256", ...)` (or an injected `ReceiptHasher`), guaranteeing bit-identical digests across Node.js (`>=22.13.0`) and Cloudflare `workerd`.
3. **Reuse across Owenbound layers:** `canonicalDigest` serves progressive rollout cohort sampling and output comparison (`src/rollout/`), content-addressed verification identities and receipts (`src/verification/`), dynamic module verification (`src/dynamic/`), and registry impact planning (`src/registry/`).

## Rollout modes (`legacy | compare | candidate`)

`createRolloutController` governs execution across three explicit modes, and `wrapStepWithRollout` binds a legacy step and a candidate step (sharing the exact same input/output artifact contracts) into a single Owenbound `Step`:

| Mode | Authoritative Output | Candidate Execution | Failure & Timeout Behavior | Intended Stage |
| --- | --- | --- | --- | --- |
| `legacy` | Legacy step | Never invoked | Identical to running the legacy step directly | Baseline / instant rollback |
| `compare` | Legacy step | Invoked only for inputs selected by deterministic `uint32` cohort sampling | Candidate errors, aborts, timeouts (`AbortSignal.timeout`), or budget overflows are recorded in metadata-only telemetry and **never** fail or alter the authoritative legacy result | Shadow qualification & parity verification |
| `candidate` | Candidate step (for sampled cohort or 100% cutover) | Authoritative for selected cohort; legacy serves unsampled traffic during partial ramp | Authoritative implementation errors propagate normally through `runWorkflow` / `WorkflowRunError` | Progressive traffic cutover & full promotion |

### Contract parity invariant

`wrapStepWithRollout` requires the legacy step and candidate step to match on step identity and declared input/output artifact contracts. Because `src/core/` validates and deep-freezes step outputs after `run` returns, whichever implementation is authoritative still passes through the exact same Draft 2020-12 JSON Schema boundary before downstream steps consume the artifact.

## Deterministic `uint32` cohort sampling

Traffic selection never uses `Math.random()`, wall-clock jitter, or mutable in-process counters. Instead, sampling is a pure function of canonicalized input identity:

1. **Canonical routing digest:** Compute `canonicalDigest` over the rollout routing input (the step's canonical input payload or explicit routing key plus rollout salt/step identifier).
2. **Unsigned 32-bit projection (`uint32`):** Extract the first 4 bytes (first 8 lowercase hex characters) of the `sha256:<64-hex>` digest as a big-endian unsigned 32-bit integer in `[0, 0xffffffff]`.
3. **Threshold comparison:** Compare the `uint32` bucket against the configured rollout percentage / ratio threshold (with `0%` never selecting and `100%` always selecting, rejecting invalid/non-finite/out-of-range ratios fail-closed).

Because `canonicalDigest` is RFC 8785 + SHA-256, identical inputs hash to the exact same `uint32` bucket across Node.js processes, CI replays, and geographically distributed `workerd` isolates—making canary cohorts reproducible and debuggable without storing per-request state.

## Bounded comparison via `capturedJsonSize`

Comparing legacy and candidate outputs in `compare` mode must never trigger unbounded memory allocation or CPU amplification on large or deeply nested JSON payloads:

- **Reuses `capturedJsonSize` (`src/recording/byte-budget.ts`):** Before canonicalizing or digesting comparison payloads, the rollout controller checks the exact compact UTF-8 JSON size and nesting depth (maximum 512 levels) using `capturedJsonSize(value, maxCompareBytes)`.
- **Early short-circuit on budget overflow:** `capturedJsonSize` halts immediately once a value exceeds the configured byte limit or nesting depth—without allocating a serialized string.
- **Fail-safe degradation in `compare` mode:** When either output exceeds the comparison byte/depth budget, the controller skips full canonical digest comparison, records an explicit budget-exceeded classification in metadata-only telemetry, and returns the authoritative legacy output undisturbed.
- **Canonical digest parity:** Within budget, both outputs are hashed with `canonicalDigest` and compared by digest equality (object key insertion order does not produce false mismatches, while any semantic JSON difference produces a deterministic mismatch classification).

## Cooperative timeouts and cancellation (`AbortSignal.timeout` / `AbortSignal.any`)

To preserve strict `workerd` compatibility and satisfy `.dev/runtime-boundaries.mjs` (which forbids `setTimeout` and `setInterval` anywhere under `src/`):

- **Zero timer globals:** Shadow/candidate comparison deadlines are enforced exclusively using standard Web API `AbortSignal.timeout(timeoutMs)` composed with the parent workflow's `StepContext.signal` via `AbortSignal.any([context.signal, AbortSignal.timeout(timeoutMs)])`.
- **Parent cancellation always wins:** If the enclosing workflow invocation aborts (due to a sibling step refusal or host cancellation), the composed signal aborts both legacy and shadow candidate work cooperatively.
- **Bounded shadow tail latency:** In `compare` mode, a slow candidate cannot stall the authoritative legacy response indefinitely; once the candidate deadline signal fires, the shadow branch is aborted cleanly and classified as a timeout in telemetry while the authoritative legacy result completes.

## Metadata-only telemetry hygiene

Rollout telemetry follows the same privacy-by-default rule as `@typicalday/owenbound/recording` and `TraceEvent`:

- **Permitted fields:** Step ID, rollout mode (`legacy` / `compare` / `candidate`), cohort sampling decision, execution path (`legacy` / `candidate`), comparison verdict (`matched`, `mismatched`, `candidate-error`, `candidate-timeout`, `budget-exceeded`, `skipped`), canonical output digests (when within budget), and duration measurements (using an injectable `RuntimeClock` or `performance.now`).
- **Forbidden fields:** Raw input artifacts, raw legacy or candidate output payloads, field diffs containing user data, and raw thrown error messages or stack traces from handlers.
- **Observer isolation:** Telemetry callbacks are invoked defensively (errors thrown by an observer are isolated and never fail a workflow invocation).

## Layer boundaries, exports, and offline qualification

| Concern | Specification |
| --- | --- |
| Package export | `@typicalday/owenbound/rollout` (`./rollout` -> `./dist/src/rollout/index.js` & `.d.ts`) |
| `tsconfig.json` path | `"@typicalday/owenbound/rollout": ["./src/rollout/index.ts"]` |
| Published `files` entry | `dist/src/rollout` |
| Runtime boundary (`.dev/runtime-boundaries.mjs`) | `src/rollout/**` may import only relative modules under `src/rollout/`, `src/verification/`, `src/core/`, and `src/recording/byte-budget.ts` (plus type-only `src/recording/types.ts`). Zero `node:*`, zero third-party packages, zero `fetch`, `process`, `console`, `setTimeout`, or `setInterval`. Lower layers (`src/core/`, `src/recording/`, `src/verification/`, `src/registry/`) cannot import from `src/rollout/`. |
| Dependencies | Zero new runtime dependencies (root `package.json` `dependencies` remains strictly `@cfworker/json-schema`). |
| Qualification | Verified offline by `npm run check:full`, including unit/negative-control suites, `.dev/runtime-boundaries.test.mjs`, single-tarball packaging (`.dev/check-package.mjs`), and `workerd` runtime probes exercising `createRolloutController`, `wrapStepWithRollout`, and `canonicalDigest` from the exact packed `.tgz`. |

## Negative-control matrix

| Invariant | Negative Control | Expected Outcome |
| --- | --- | --- |
| Deterministic `uint32` sampling | Invoke `createRolloutController` repeatedly with structurally equal JSON objects whose keys appear in different orders | Identical `canonicalDigest` and identical `uint32` cohort selection every time |
| Invalid rollout configuration | Configure an unknown mode, negative/`NaN`/`>1` sample rate, invalid timeout, or mismatched legacy/candidate step contracts | Rejected fail-closed at construction/wrapping time (`TypeError`) |
| Authoritative legacy isolation in `compare` | Candidate handler throws an exception, rejects, or stalls past candidate timeout during `compare` mode | Authoritative legacy output still succeeds; telemetry records candidate error/timeout metadata without failing the workflow |
| Payload budget protection | Return an oversized or >512-deep output during `compare` mode | `capturedJsonSize` halts early; comparison degrades to budget-exceeded telemetry without throwing or unbounded serialization |
| Metadata-only telemetry | Inspect emitted telemetry events on mismatch or candidate failure with sensitive input/output values and error messages | Zero raw input/output values and zero raw error messages appear in telemetry |
| No timer or Node leaks | Reference `setTimeout`, `setInterval`, `console`, `process`, `fetch`, or `node:crypto` inside `src/rollout/` | Rejected statically by `npm run lint:isolation` (`.dev/runtime-boundaries.mjs`) |
| `src/core/` immutability | Core engine remains unmodified while running wrapped steps in Node.js and `workerd` | Standard `compileWorkflow` / `runWorkflow` validation, freezing, and traces pass unchanged |
