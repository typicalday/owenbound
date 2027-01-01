# Owenbound v0 Scope and Roadmap

Owenbound v0 focuses on delivering a small, deterministic, portable in-process TypeScript workflow core together with static pure-handler isolation and Git-backed selective verification. This document defines the exact v0 boundary, explicit non-goals, qualification criteria, and post-v0 roadmap directions.

## v0 objective

Deliver a single core npm package (`@typicalday/owenbound`) that:

- Runs identical compiled TypeScript workflows in **Node.js** and **Cloudflare `workerd`** with a single runtime dependency (`@cfworker/json-schema`).
- Enforces **pure-handler isolation** and **delegated edit scopes** statically via `owenbound-policy`.
- Provides **baseline-driven selective verification** and a machine-readable **verification-plan v1** contract (`owenbound.verification-plan.v1`) via `owenbound-check`.
- Works in both **standalone single-repo** applications and **embedded workspace (`--app <root-rel>`)** subdirectories.
- Installs and runs cleanly from a single tested `.tgz` in fresh **npm** and **pnpm** consumers, failing closed on pnpm lockfiles and workspaces without adding runtime dependencies or custom YAML parsing.

## In scope for v0

### 1. Core runtime (`@typicalday/owenbound`)

- **Typed declarations & composition:** `ArtifactDefinition`, `defineArtifact`, `StepDefinition`, `defineStep`, `compileWorkflow`, `describeWorkflow`, `runWorkflow`, and `WorkflowRunError` across `@typicalday/owenbound`, `@typicalday/owenbound/artifact`, and `@typicalday/owenbound/step-api`.
- **Declaration linking & metadata:** Optional static `moduleId` and `moduleRevision` metadata on workflows, steps, and artifacts, with canonical RFC 8785 schema consistency checks across repeated references.
- **Draft 2020-12 JSON Schema validation:** Worker-compatible validation via `@cfworker/json-schema`, deep-frozen JSON snapshots at ingress and step publication boundaries, and a pinned local conformance suite check (`npm run check:schema-conformance`).
- **Deterministic execution seams:** Optional injectable `RuntimeClock` (`clock`) and `createRunId`, cooperative `AbortSignal` cancellation with deterministic abort ordering, and synchronous in-process `onTrace` observers.

### 2. Portable v1 recording and storage adapters

- **Portable recorder (`@typicalday/owenbound/recording`):** `createInvocationRecorder`, metadata-by-default capture, explicit artifact and top-level field allowlists, cumulative UTF-8 byte budgets (default 64 KiB, max 1 MiB), 512-level nesting guard, and optional static recording metadata.
- **Strict format contract (`@typicalday/owenbound/recording/format` & schema):** Published `invocation-record.schema.json` (`schemaVersion: 1`) and `decodeInvocationRecord` with internal consistency checks.
- **Cloudflare R2 adapter (`@typicalday/owenbound/adapters/r2`):** `r2RecordingSink` with create-only conditional puts (`runs/<invocationId>.json`).
- **Optional local inspector workspace (`@typicalday/owenbound-inspect`):** Separate workspace package providing `fileRecordingSink` and the read-only local browser UI, strictly excluded from the core package.

### 3. Static policy, verification tooling, and workspace support

- **Application isolation lint (`owenbound-policy lint`):** Enforces `.owenbound-policy.json` source role classification, pure-handler AST rules, declaration/workflow/adapter/host boundaries, and unit/acceptance/integration test enrollment.
- **Delegated step scope guard (`owenbound-policy`):** Compares committed, staged, unstaged, and untracked changes across the whole Git checkout against the approved baseline commit and base inventory.
- **Selective verification & plan v1 (`owenbound-check`):**
  - Default human CLI output and exit codes for `--plan`, selective runs, and `--full` runs.
  - Machine-readable `owenbound.verification-plan.v1` via `--plan --json` (rejecting bare `--json`, reporting candidate dirty state, coverage, structured lint findings with exit `1` on failure, advisory dependency report, changed paths, selected suites with `reasonCodes`, deferred suites, and fallback reasons).
- **Embedded workspace mode (`--app <root-rel>`):** Trusted repository-relative application mapping for both `owenbound-policy` and `owenbound-check`, preserving whole-checkout delta enforcement.
- **Advisory npm dependency reporting & fail-closed pnpm support:** Traces runtime package reachability through npm v2/v3 `package-lock.json` graphs, while failing closed on `pnpm-lock.yaml` and `pnpm-workspace.yaml` (triggering full verification and explicit coverage limitations without custom YAML parsing).
- **Programmatic verification library (`@typicalday/owenbound/verification`):** `planVerification` and RFC 8785 `canonicalJson`.

### 4. Packaging, starter experience, and public documentation

- **Single-tarball qualification:** One packed `@typicalday/owenbound` `.tgz` verified across `npm` and `pnpm` consumers on both Node.js and `workerd`, with checksum retention and strict `files` / `exports` / `bin` / `tools/*.mjs` allowlist checks.
- **Runnable examples and quickstart:** Minimal two-decision starter workflow (typed refusal and fixtures), minimal HTTP/CLI message normalization (`examples/normalize-message`), behavioral verification (`examples/verification`), and multi-workflow domain reuse (`examples/create-order`).
- **Public architecture docs:** System overview, design principles, v0 scope/roadmap, and v0 support-matrix ADR under `docs/architecture/`.

## Explicitly out of scope for v0 (non-goals)

The following capabilities are intentionally excluded from v0 so the core runtime and governance model remain small, auditable, and rock-solid:

- **Durable or distributed execution:** No workflow persistence, queues, retries, timers, sleep/resume, or background continuation after an HTTP response. Every v0 run is in-memory and request-scoped.
- **Dynamic graph mutation and repeated step registrations:** Graphs are statically compiled once. Per-request branching is handled explicitly inside a host or a declared step; repeated registration of the same step definition without distinct node/output-role identities is rejected.
- **Runtime security sandboxing:** Static isolation lint is a source-governance boundary under trusted review, not a process, VM, or privilege sandbox for untrusted third-party code.
- **Custom YAML or non-npm lockfile parsing:** v0 does not parse `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `yarn.lock`, or `bun.lock`/`bun.lockb` for per-step attribution. Non-npm lockfiles fail closed to full verification with explicit coverage limitations.
- **Cross-commit verdict reuse:** Deferred suites receive no new verdict; v0 does not cache or carry forward historical test passes across commits.
- **Hosted observability or multi-tenant inspector:** No remote collector, OTLP exporter, authentication layer, or shared inspector server. Recording sinks are pluggable, and the optional inspector is strictly single-user local read-only.
- **Unqualified runtimes and package managers:** Deno, Bun, Yarn, and arbitrary bundler alias setups are not CI-qualified targets in v0.
- **External I/O inside checked pure handlers:** Database or HTTP lookup steps are outside the v0 checked pure-handler profile (hosts perform external lookups and seed validated artifacts into the workflow).

## v0 qualification gates

A v0 release candidate is qualified only when all deterministic gates pass on the exact commit and retained tarball:

1. **Boundary and isolation lint:** `npm run lint:isolation` passes across all runtime layers (`src/**`, `packages/inspect/**`) and enrolled examples.
2. **Core, recording, policy, and planner suites:** Full repository test suite (`npm run check:full`) passes, including negative controls for bare `--json`, lint-failure JSON exit `1`, symlinks, parent traversal, hidden/untracked files, missing base, stale `dist`, and inspector-in-runtime rejection.
3. **Single-tarball consumer qualification:** The exact packed `.tgz` passes fresh isolated `npm` and `pnpm` consumer checks on Node.js and `workerd` smoke verification (verified by SHA-256 checksum).
4. **Release hygiene:** Public-safe documentation, strict `tools/*.mjs` and core export allowlists, zero unintended runtime dependencies, and verified provenance/promotion metadata.

## Post-v0 roadmap

Items below represent planned architectural directions after v0 stabilizes, subject to design review and negative-control acceptance criteria:

### Near-term (v0.x stabilization toward v1.0)

- **Contract stability guarantees:** Formalize SemVer stability commitments for `@typicalday/owenbound` runtime exports, `InvocationRecord` `schemaVersion: 1`, and `owenbound.verification-plan.v1`.
- **Optional inspector release path:** Decide and automate independent publication/promotion for `@typicalday/owenbound-inspect` without coupling it to core runtime installs.
- **Step promotion and multi-registration identity:** Define owner-controlled promotion manifests and explicit node/output-role binding identities so a reusable step definition can be registered multiple times or bound to distinct owner-approved roles safely.

### Mid-term

- **Verified slice selection:** Allow narrower workflow integration selection only when static analysis proves an integration suite executes strictly a declared subgraph slice.
- **Fingerprinted claim-level verdict reuse:** Support carrying forward verified test claims across commits only with trusted evidence and an unchanged fingerprint covering implementation, dependencies, bound contracts, tests, runtime, and policy.
- **Checked external-lookup adapter profile:** Standardize admission criteria for database/API lookup adapters (input validation before I/O, mismatched-record checks, explicit missing-record vs. transport-failure outcomes).

### Long-term / exploratory

- **Explicit durable handoff boundary:** Design an optional, clearly bounded response-and-handoff mechanism for workflows that outlive a single HTTP request, keeping the in-process core unchanged.
- **Optional isolate execution boundary:** Explore running untrusted or semi-trusted handlers inside separate V8 isolates or worker processes while preserving the same artifact contract model.
- **Extended lockfile attribution:** Evaluate `pnpm` step-dependency attribution only if it can be implemented safely without compromising Owenbound's minimal-dependency, fail-closed verification posture.
