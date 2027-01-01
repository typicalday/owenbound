# Owenbound Architecture

Owenbound is an in-process TypeScript workflow runtime paired with static pure-handler isolation, portable v1 invocation recording, and Git-backed selective verification. Applications compose explicit artifact graphs from isolated steps, run the same compiled workflow in Node.js or Cloudflare `workerd`, and govern changes with deterministic, fail-closed verification tooling.

## System overview

Owenbound separates **what a workflow decides** from **how a transport invokes it** and **how changes are verified**:

1. **Core runtime (`@typicalday/owenbound`)** compiles an explicit DAG of named artifact roles and typed steps, validates and freezes JSON snapshots at every boundary, schedules ready steps in memory, propagates cooperative cancellation, and emits provenance traces. `src/core/` stays minimal and untouched as higher-level layers compose around it.
2. **Portable recording (`@typicalday/owenbound/recording`)** projects engine lifecycle events into a versioned `schemaVersion: 1` invocation document with metadata-by-default capture, explicit allowlists, byte/depth budgets (`capturedJsonSize`), and create-only storage sinks (`@typicalday/owenbound/adapters/r2` or custom `RecordingSink` implementations).
3. **Progressive rollout (`@typicalday/owenbound/rollout`)** wraps enrolled steps in `legacy`, `compare`, or `candidate` execution modes with deterministic `uint32` cohort sampling via `canonicalDigest`, `capturedJsonSize` comparison budgets, `AbortSignal.timeout`/`AbortSignal.any` deadlines, and metadata-only telemetry.
4. **Verified dynamic execution (`@typicalday/owenbound/dynamic` and `@typicalday/owenbound/adapters/dynamic-worker`)** verifies Ed25519-signed module manifests and SHA-256 source files into WeakMap-branded immutable `VerifiedModuleBundle` handles (`verifyDynamicModule`), lifts verified bundles into standard Owenbound steps (`createVerifiedDynamicRunner`, `defineVerifiedDynamicStep`), and executes them inside Cloudflare Dynamic Worker isolates via structural bindings (zero `@cloudflare/workers-types`) with fail-closed `globalOutbound: null` egress isolation.
5. **Static policy, verification, and registry tooling (`owenbound-policy`, `owenbound-check`, `owenbound-registry`)** enforces pure-handler source boundaries, checks delegated step edit scopes against an approved Git baseline, computes selective or full verification plans (`owenbound.verification-plan.v1`), and publishes, verifies, queries, reuses receipts, and computes multi-repo impact plans (`owenbound.impact-plan.v1` via `owenbound-registry impact`).
6. **Split-plane module registry (`@typicalday/owenbound/registry` and optional `packages/registry-worker/`)** pairs portable RFC 8785 + SHA-256 + Ed25519 manifest schemas, a deterministic cycle-safe fail-closed reverse-dependency resolver, and `planRegistryImpact` (`src/registry/impact.ts`) in the core package with a private, self-contained, repository-only Cloudflare Worker + R2 + SQLite `RegistryCatalogDO` reference package.
7. **Optional local inspector (`@typicalday/owenbound-inspect`)** provides a Node filesystem sink and a single-user, read-only local browser viewer for v1 invocation records while remaining strictly excluded from the core runtime package.

```mermaid
flowchart TB
  subgraph App["Application Checkout (Standalone or --app <root-rel>)"]
    Hosts["Transport Hosts & Adapters (HTTP/Hono, CLI, Worker)"]
    Workflows["Workflows (compileWorkflow, bindings)"]
    Declarations["Declarations (ArtifactDefinition, JSON Schema)"]
    Steps["Pure Step Handlers & Private Modules (steps/<id>/run.ts)"]
    Inventory[".owenbound-policy.json (owner-controlled enrollment)"]
  end

  subgraph Core["Core Package (@typicalday/owenbound) — Node & workerd"]
    Engine["Engine (src/core/) — compileWorkflow, runWorkflow, traces"]
    Recorder["Portable Recorder (src/recording/) — schemaVersion 1, byte-budget, decoder"]
    R2["R2 Sink (src/adapters/r2/) — create-only persistence"]
    VerifyLib["Verification & Receipts (src/verification/) — planVerification, canonicalJson, canonicalDigest, Ed25519, Stores"]
    RegistryLib["Module Registry Core (src/registry/) — Manifests, Signing, Reverse-Dep Resolver, planRegistryImpact"]
    RolloutLib["Progressive Rollout (src/rollout/) — createRolloutController, wrapStepWithRollout"]
    DynamicLib["Verified Dynamic Core (src/dynamic/) — WeakMap VerifiedModuleBundle, verifyDynamicModule"]
    DynWorkerAdapter["Dynamic Worker Adapter (src/adapters/dynamic-worker/) — structural CF binding, globalOutbound: null"]
    Schema["@cfworker/json-schema (sole runtime dependency)"]
  end

  subgraph Tooling["Bundled Node CLIs (tools/*.mjs) — Trusted Verification Env"]
    PolicyCLI["owenbound-policy — application lint & Git scope guard"]
    CheckCLI["owenbound-check — selective/full verification & plan v1"]
    RegistryCLI["owenbound-registry — publish/verify/query/reuse & impact (owenbound.impact-plan.v1)"]
  end

  subgraph RegistryService["Repository-Only Package (packages/registry-worker/) — Cloudflare workerd Only"]
    RegistryWorker["Registry Worker — Dual Receipt Routes, R2 Manifests, SQLite RegistryCatalogDO"]
  end

  subgraph Inspector["Optional Workspace (@typicalday/owenbound-inspect) — Node Local Only"]
    FSSink["Filesystem Sink (@typicalday/owenbound-inspect/filesystem)"]
    LocalUI["Read-only Local Viewer (owenbound-inspect CLI)"]
  end

  Hosts --> Workflows
  Hosts --> Recorder
  Workflows --> Steps
  Workflows --> Declarations
  Steps -. "import type only" .-> Declarations
  Workflows --> Engine
  Engine --> Schema
  Recorder --> Engine
  R2 --> Recorder
  VerifyLib --> Engine
  RegistryLib --> VerifyLib
  RegistryLib --> Engine
  RolloutLib --> VerifyLib
  RolloutLib --> Recorder
  RolloutLib --> Engine
  DynamicLib --> RegistryLib
  DynamicLib --> VerifyLib
  DynamicLib --> Engine
  DynWorkerAdapter --> DynamicLib
  DynWorkerAdapter --> VerifyLib
  DynWorkerAdapter --> Engine
  PolicyCLI -. "reads baseline & lints" .-> Inventory
  PolicyCLI -. "checks static AST" .-> App
  CheckCLI --> PolicyCLI
  RegistryCLI --> RegistryLib
  RegistryCLI --> VerifyLib
  RegistryWorker --> RegistryLib
  RegistryWorker --> VerifyLib
  FSSink --> Recorder
  LocalUI --> FSSink
```

## Architectural layers and package boundaries

Layer boundaries are mechanically enforced by static import checks (`npm run lint:isolation`) and single-tarball package qualification:

| Layer | Location / Export | Runtime Target | Responsibility | Enforced Boundary |
| --- | --- | --- | --- | --- |
| Core engine | `@typicalday/owenbound`, `/artifact`, `/step-api` (`src/core/`) | Node.js, `workerd` | Graph admission, Draft 2020-12 schema validation, frozen JSON snapshots, scheduling, cancellation, traces | Single runtime dependency (`@cfworker/json-schema`); zero Node built-ins; no `fetch`, `process`, `console`, or timers; remains untouched by higher layers |
| Portable recording | `@typicalday/owenbound/recording`, `/recording/format`, `/recording/invocation-record.schema.json` (`src/recording/`) | Node.js, `workerd` | Event capture, field allowlist projection, byte/nesting budgets (`capturedJsonSize`), strict v1 decoding | Consumes core hooks and JSON Schema validator only; zero transport or filesystem I/O |
| R2 storage adapter | `@typicalday/owenbound/adapters/r2` (`src/adapters/r2/`) | `workerd` (or R2-compatible binding) | Create-only `runs/<invocationId>.json` persistence via conditional put | Structural R2 binding (zero `@cloudflare/workers-types`); depends only on recording format/types; no core internals |
| Verification library | `@typicalday/owenbound/verification` (`src/verification/`) | Node.js, `workerd` | Programmatic `planVerification`, RFC 8785 `canonicalJson` & `canonicalDigest`, and content-addressed verification receipts & stores | Pure computation and portable stores (`fetch` allowlisted solely to `src/verification/http-store.ts`); zero Node built-ins |
| Module registry library | `@typicalday/owenbound/registry` (`src/registry/`) | Node.js, `workerd` | `ModuleManifestV1`, `ReleaseCatalogEntryV1`, `ReverseDepResultV1`, RFC 8785 + SHA-256 + Ed25519 signing/verification, deterministic cycle-safe reverse-dep resolver, and `planRegistryImpact` (`owenbound.impact-plan.v1`) | Imports only `src/{registry,verification,core}`; zero Node built-ins, `fetch`, `process`, `console`, or timers |
| Progressive rollout | `@typicalday/owenbound/rollout` (`src/rollout/`) | Node.js, `workerd` | `createRolloutController`, `wrapStepWithRollout`, `legacy\|compare\|candidate` modes, `uint32` `canonicalDigest` cohort sampling, `capturedJsonSize` budgets, `AbortSignal.timeout`/`AbortSignal.any`, metadata-only telemetry | Imports only `src/{rollout,verification,core}` and `src/recording/byte-budget.ts` (plus recording types); zero Node built-ins, timers, `fetch`, `process`, or `console` |
| Verified dynamic modules | `@typicalday/owenbound/dynamic` (`src/dynamic/`) | Node.js, `workerd` | `verifyDynamicModule` (Ed25519 + SHA-256), WeakMap-branded immutable `VerifiedModuleBundle`, `createVerifiedDynamicRunner`, `defineVerifiedDynamicStep` | Imports only `src/{dynamic,registry,verification,core}`; zero Node built-ins, `eval`, `Function`, dynamic `import()`, timers, `fetch`, `process`, or `console` |
| Dynamic Worker adapter | `@typicalday/owenbound/adapters/dynamic-worker` (`src/adapters/dynamic-worker/`) | `workerd` (or structural loader binding) | Structural Cloudflare Dynamic Worker execution enforcing fail-closed `globalOutbound: null` egress isolation, JSON boundary checks, and `AbortSignal` deadlines | Structural bindings only (zero `@cloudflare/workers-types`); zero Node built-ins, timers, global `fetch`, `process`, or `console` |
| Static policy, check, & registry CLIs | `owenbound-policy`, `owenbound-check`, `owenbound-registry` (`tools/*.mjs`) | Node.js (trusted verification env) | AST isolation lint, delegated Git edit-scope guard, selective/full test planning, advisory npm dependency reporting, signed registry/receipt CLI workflows, and `owenbound-registry impact` (`owenbound.impact-plan.v1`) | Never imported by runtime; requires TypeScript only in the trusted verification installation; allowlisted in package verification |
| Optional registry worker | `packages/registry-worker/` | Cloudflare `workerd` (R2 + SQLite DO) | Reference split-plane registry service with dual receipt routes (`/v1/:aa/:hex.json`, `/v1/receipts/:hex`), immutable R2 manifests, SQLite `RegistryCatalogDO` CAS epoch, and `409` conflict handling | Private, self-contained repository-only package (not in root npm `workspaces`), strictly excluded from `@typicalday/owenbound` tarball, `files`, `exports`, and `bin`; verified by boundary lint, offline Wrangler dry-run, and local `workerd` tests |
| Optional local inspector | `@typicalday/owenbound-inspect`, `/filesystem` (`packages/inspect/`) | Node.js (single-user local) | Create-only local JSON files and read-only HTTP/browser viewer | Strictly excluded from `@typicalday/owenbound` tarball, `exports`, and `bin`; negative-controlled in package checks |

## Runtime execution model

### Graph compilation and admission

`compileWorkflow` admits a workflow only after verifying its static structure:

- **Role identity:** Every artifact declaration names a semantic role (`ArtifactDefinition` or `defineArtifact`) with a Draft 2020-12 JSON Schema and optional static `moduleId` / `moduleRevision` metadata. Repeated references to the same artifact name must match by RFC 8785 canonical schema and module metadata; distinct names remain distinct roles even when their schemas match.
- **Single producer and acyclicity:** Every bound artifact has at most one producer (either a workflow input or a single step output), every consumer dependency has a producer, and the dependency graph must be acyclic.
- **Compiled inspection:** `describeWorkflow` returns a frozen `WorkflowDescription` exposing bindings, contracts, step IDs, and module metadata without exposing handler functions.

### In-memory execution, cancellation, and traces

`runWorkflow` executes a compiled graph within a single invocation:

- **Validated snapshots:** All seeded inputs are validated against their schemas and deep-frozen before any handler starts. Step outputs are validated as a complete batch and deep-frozen before publication.
- **Dependency-driven scheduling:** Each step runs once per successful invocation as soon as all of its input artifacts are committed. The run waits for every scheduled step—including independent side branches—before returning workflow outputs.
- **Deterministic seams:** Callers may supply an explicit `clock` (`RuntimeClock`) and `createRunId` generator for deterministic testing and replayable trace timings.
- **Cooperative cancellation and error hygiene:** A step refusal or external `AbortSignal` aborts in-flight handlers with a standard `AbortError`, skips unstarted steps, and discards late outputs. Host error causes remain on `WorkflowRunError.cause` and are never exposed to sibling steps or traces.
- **Live traces and recording hooks:** `TraceEvent` objects record step status, wait/duration timings, and opaque artifact occurrence IDs connecting producers to consumers without embedding payload values or exception text. Optional `onTrace` observers receive frozen events synchronously without breaking the run if an observer throws.

For full runtime semantics, see [Execution Model](../execution-model.md) and [Recording a Workflow Invocation](../recording.md).

## Pure-handler isolation

Owenbound enforces pure-handler isolation statically through `.owenbound-policy.json` and `owenbound-policy`:

- **Explicit source roles:** Every executable file in an enrolled application is classified as a `handler`, `private` step module, `declaration`, `workflow`, `adapter`, `host`, `unit`, `unit support`, `acceptance`, `integration`, or `verification` module. Unclassified executable files, symlinks, and non-regular files fail lint.
- **Handler boundaries:** A step handler (`steps/<id>/run.ts`) and its private modules may import runtime values only from their own step-private modules and type-only definitions from approved declarations and `@typicalday/owenbound/step-api`. They cannot import sibling steps, parent workflows, adapters, hosts, or third-party runtime packages.
- **Ambient and mutation rules:** Handlers cannot reference ambient I/O or reflection globals (`fetch`, `process`, `globalThis`, `eval`, `Function`, `Proxy`, `Reflect`), mutate module bindings or input objects, use `any`, non-const type assertions, or TypeScript suppression directives (`@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`), or inspect `signal.reason`.
- **Delegated scope enforcement:** When delegating a single-file implementation task, `owenbound-policy` reads `.owenbound-policy.json` from the approved baseline Git commit (never from the candidate working tree) and verifies that only the authorized step file changed across committed, staged, unstaged, and untracked state.

Static policy governs architecture and code-review boundaries; it is not a process or privilege sandbox for untrusted publishers. See [Design Principles](./design-principles.md) and [Trusted Pull Request Scope](../trusted-pr-scope.md).

## Selective verification and `owenbound.verification-plan.v1`

`owenbound-check` couples mandatory static isolation linting with baseline-driven test selection:

- **Trusted baseline inventory:** Selection reads `.owenbound-policy.json` from the approved Git baseline (`--base <rev>`, or an unambiguous single merge base against upstream).
- **Whole-workflow coverage:** An edit to a step handler or its private module selects that step's unit tests and every whole-workflow acceptance and integration suite for every enrolled graph that schedules the step—ensuring independent side branches are always covered.
- **Fail-closed fallback:** Any ambiguous or cross-cutting change—missing or ambiguous baseline, unenrolled test suites, hidden tracked paths, unresolved merges, symlinks or removed enrolled files, edits to contracts/workflows/policy/configs, or lockfile/workspace changes—falls back to `full` mode.
- **Human and JSON plan outputs:**
  - Default human mode (`owenbound-check [--base <rev>] [--full] [--plan]`) prints the plan and runs selected tests unless `--plan` is set.
  - Machine-readable plan mode (`owenbound-check --plan --json`) emits a structured `owenbound.verification-plan.v1` JSON document containing `mode`, `baseline`, `candidate` (`dirty`, `statusDigest`, `untrackedCount`), `coverage`, `lint` findings (still emitting valid JSON and exiting `1` on lint failure), advisory `dependencyReport`, `changed`, `selected` (with `reasonCodes`), `deferred`, and `fallbackReasons`.
  - Bare `--json` without `--plan` is explicitly rejected so test-runner output never collides with machine-readable plan output.

## Standalone and `--app` embedded workspace modes

Owenbound supports two repository layouts with the same verification invariants:

- **Standalone single-repo mode:** The Owenbound application sits at the Git checkout root (`./.owenbound-policy.json`), and `owenbound-check` / `owenbound-policy` operate directly on the root.
- **Embedded workspace mode (`--app <root-rel>`):** An Owenbound application resides in a validated repository-relative subdirectory (for example, `packages/orders` or `apps/billing`) inside a larger Git repository. Both `owenbound-policy` and `owenbound-check` resolve application paths through `<root-rel>` while inspecting the **whole Git checkout delta** against the approved baseline so edits outside `<root-rel>` cannot silently bypass delegated scope checks or selective-verification fallbacks.

## Progressive rollout, verified dynamic execution, and registry impact planning

Building on the unchanged `src/core/` engine, `src/verification/` (`canonicalDigest` + Ed25519 receipts), and `src/registry/` (manifests + reverse-dependency resolution), Owenbound adds three composable, `workerd`-safe layers:

- **Progressive step rollout (`@typicalday/owenbound/rollout`):** `createRolloutController` and `wrapStepWithRollout` govern `legacy | compare | candidate` migrations using deterministic `uint32` cohort sampling derived from `canonicalDigest`, `capturedJsonSize` comparison byte/depth caps, `AbortSignal.timeout`/`AbortSignal.any` deadlines (zero timers), and metadata-only telemetry. See [Progressive Step Rollout](./progressive-rollout.md).
- **Verified dynamic modules & Dynamic Worker execution (`@typicalday/owenbound/dynamic`, `@typicalday/owenbound/adapters/dynamic-worker`):** `verifyDynamicModule` validates Ed25519-signed manifests and SHA-256 source files to mint WeakMap-branded immutable `VerifiedModuleBundle` handles consumed by `createVerifiedDynamicRunner` and `defineVerifiedDynamicStep`. The structural Cloudflare Dynamic Worker adapter enforces `globalOutbound: null` egress isolation with zero `@cloudflare/workers-types` dependency. See [Verified Dynamic Modules](./verified-dynamic-execution.md).
- **Multi-repo registry impact planning (`src/registry/impact.ts`, `owenbound-registry impact`):** `planRegistryImpact` combines deterministic reverse-dependency obligations (`ReverseDepResultV1`) with signed `owenbound.verification-receipt.v1` reuse and fail-closed fallback, emitting machine-readable `owenbound.impact-plan.v1` JSON. See [Split-Plane Module Registry](./module-registry.md).

## Offline `check:full` qualification and runtime matrix

`@typicalday/owenbound` is packaged as a single `.tgz` artifact and qualified **100% offline** via `npm run check:full` (orchestrated by `.dev/run-checks.mjs` and `.dev/check-package.mjs`) in fresh `npm` and `pnpm` consumers across both Node.js (`>=22.13.0`) and Cloudflare `workerd`:

- **Boundary & export verification:** `npm run lint:isolation` (`.dev/runtime-boundaries.mjs` + `.dev/check-step-boundaries.mjs`) enforces all layer rules across `src/{core,recording,adapters,verification,registry,rollout,dynamic}/`, `packages/inspect/`, and `packages/registry-worker/`, while `.dev/check-package.mjs` verifies exact `package.json` `exports`, `files`, `tsconfig.json` paths, single runtime dependency (`@cfworker/json-schema` only, zero `@cloudflare/workers-types`), and non-stale `dist/src/*` output.
- **Offline `workerd` probes:** Local `workerd` smoke and package probes execute the retained `.tgz` offline across core workflows, recording, R2/HTTP/composite verification stores, `canonicalDigest`, `@typicalday/owenbound/rollout`, `@typicalday/owenbound/dynamic`, `@typicalday/owenbound/adapters/dynamic-worker` (`globalOutbound: null`), and `@typicalday/owenbound/registry` (`planRegistryImpact`).
- **npm:** Full runtime/CLI qualification plus advisory step dependency reporting for npm v2/v3 `package-lock.json` changes. Lockfile edits still trigger full verification.
- **pnpm:** Full runtime/CLI qualification in strict `pnpm` installs, with **fail-closed** handling for `pnpm-lock.yaml` and `pnpm-workspace.yaml`. Changes to pnpm lockfiles or workspace manifests trigger `full` verification mode and emit explicit coverage limitations in dependency reporting without introducing a custom YAML parser or any new runtime dependencies.

See [ADR-0001: v0 Runtime, Package Manager, and Workspace Support Matrix](./adr-0001-v0-support-matrix.md) for the complete matrix and rationale.

## Architecture documentation map

| Document | Focus |
| --- | --- |
| [Design Principles](./design-principles.md) | Core invariants, pure-handler isolation rules, verification-plan v1 contract, workspace scope model, and negative controls |
| [v0 Scope and Roadmap](./v0-scope-and-roadmap.md) | What is in scope for v0, explicit non-goals, qualification gates, and post-v0 direction |
| [ADR-0001: v0 Support Matrix](./adr-0001-v0-support-matrix.md) | Formal support matrix and decision record for Node.js, `workerd`, `npm`, `pnpm`, standalone vs. `--app` modes, and packaging |
| [Verification Receipts](./verification-receipts.md) | Content-addressed verification identities, `canonicalDigest`, RFC 8785 + Ed25519 receipts, local/remote/composite stores, and negative controls |
| [Module Registry](./module-registry.md) | Split-plane module registry design, `src/registry/` schemas & signing, reverse-dep resolver, `planRegistryImpact` (`owenbound.impact-plan.v1`), `owenbound-registry` CLI (including `impact`), Cloudflare Worker/R2/SQLite `RegistryCatalogDO`, boundaries, and verification |
| [Progressive Step Rollout](./progressive-rollout.md) | `canonicalDigest` (`@typicalday/owenbound/verification`), `@typicalday/owenbound/rollout` (`createRolloutController`, `wrapStepWithRollout`), `legacy\|compare\|candidate` modes, `uint32` sampling, `capturedJsonSize` budgets, `AbortSignal.timeout`/`AbortSignal.any`, and metadata-only telemetry |
| [Verified Dynamic Modules](./verified-dynamic-execution.md) | WeakMap-branded immutable `VerifiedModuleBundle` (`@typicalday/owenbound/dynamic`), `verifyDynamicModule` Ed25519 + SHA-256 admission, `createVerifiedDynamicRunner`, `defineVerifiedDynamicStep`, and structural Cloudflare Dynamic Worker adapter (`@typicalday/owenbound/adapters/dynamic-worker`, `globalOutbound: null`) |
| [Engineering Charter](../charter.md) | Ownership rules, step authoring/review guidance, and repository filing rules |
| [Execution Model](../execution-model.md) | Runtime graph compilation, validation profile, cancellation, traces, and programmatic verification planner |
| [Recording](../recording.md) | `schemaVersion: 1` capture policy, storage adapters, and verification ownership |
| [Trusted PR Scope](../trusted-pr-scope.md) | Application enrollment, delegated step checks, and dependency upgrade reports |
| [Release Artifact](../release-artifact.md) | Tested tarball retention, checksum verification, and promotion process |
