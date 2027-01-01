# Owenbound Design Principles

Owenbound's architecture is built around a small set of enforceable engineering principles. Every principle corresponds to a concrete runtime check, static lint rule, or verification gate—and is backed by negative controls that demonstrate rejected violations alongside accepted examples.

## 1. Explicit artifact graphs over hidden coupling

A developer should be able to explain a request from its workflow graph, a single business decision from its owning step, and a specific invocation from its trace.

- **Semantic role identity:** Artifacts are identified by explicit role names (`ArtifactDefinition`), not structural compatibility alone. Two roles with identical JSON Schemas (for example, a requested identifier and a verified identifier) are distinct in the graph and cannot be silently interchanged.
- **Fail-fast graph admission:** `compileWorkflow` rejects missing producers, duplicate producers for a single role, cyclic dependencies, duplicate port bindings, invalid identifiers, and conflicting duplicate declarations (verified via RFC 8785 canonical JSON schema comparison and optional `moduleId` / `moduleRevision` metadata) before any request executes.
- **Immutable value boundaries:** Seeded inputs and step outputs are validated against their Draft 2020-12 JSON Schemas and deep-frozen before publication. Consumers share immutable snapshots by opaque occurrence ID.
- **Complete graph accountability:** Every scheduled step participates in the invocation outcome. An independent side branch that fails or aborts still fails the run, and selective verification reflects that coupling rather than relying on terminal-output ancestry alone.

## 2. Pure-handler isolation

Under Owenbound's checked authoring profile, business decisions live in pure step handlers while external I/O, transport decoding, and side effects live in hosts and adapters.

### Ownership boundaries

| Concern | Owner | Rule |
| --- | --- | --- |
| Business vocabulary & shapes | Declarations (`contract.ts`, shared schemas) | Declare types, artifact definitions, and schema enums; never hide business policy (such as tariff tables or eligibility logic) inside schema metadata |
| Business decisions & constants | Step (`steps/<id>/run.ts` and step-private `.ts` modules) | Consume validated inputs and return declared outputs; keep private helpers and constants exclusively owned by that step |
| Step composition & wiring | Workflow (`workflow.ts`) | Explicitly import step contracts and handlers, bind ports to canonical roles, and compile the graph without invoking handlers directly |
| External I/O & transport mapping | Adapters & hosts (`adapters/`, `hosts/`) | Decode CLI/HTTP/Worker inputs, seed validated artifacts, invoke `runWorkflow`, map outcomes to transport responses, and persist recordings; never duplicate business decisions |
| Behavioral verification | Unit, acceptance, and integration suites | Unit tests feed explicit artifact fixtures to one handler; acceptance/integration tests execute real compiled graphs and hosts |

### Static enforcement

`owenbound-policy` and `tools/step-boundaries.mjs` enforce pure-handler rules directly against the TypeScript AST:

- **Single exported handler and strict module scope:** Each `run.ts` exports exactly one `const` arrow or function expression. Module scope allows only type declarations, approved imports, and the handler (or pure constants/functions inside declared private step modules).
- **Explicit static imports:** Named static imports only—no dynamic `import()`, `require`, `import =`, namespace imports, re-exports, import attributes, or triple-slash references. Handlers and private modules may import runtime values only from their own declared private files and type-only bindings from approved declarations and `@typicalday/owenbound/step-api`.
- **No ambient capabilities or hidden mutation:** Handlers may reference only declared inputs, local variables, and a small allowlist of pure standard constructs (`Array.from/isArray/of`, `Math` rounding/min/max/abs, `Number` predicates, `Boolean`/`Number`/`String` conversions, local `Error`/`Map`/`Set`). Ambient globals (`fetch`, `process`, `globalThis`, `eval`, `Function`, `Proxy`, `Reflect`), `this`/`super`, `delete`, writes to inputs/module bindings/object members, `any`, non-const type assertions, and TypeScript suppression directives (`@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`) are rejected.
- **Safe indexing and cancellation hygiene:** Computed property names and non-numeric element access are blocked (only statically proven numeric expressions are permitted for array indexing). Handlers may read `signal.aborted` to cooperate with cancellation, while `signal.reason`, `addEventListener`, and `throwIfAborted` are disallowed so private host error causes cannot leak across steps. Business fields named `reason` remain permitted when constructing output properties or reading from validated `inputs`.
- **Complete inventory coverage:** Every executable file under an enrolled application root must carry an explicit role in `.owenbound-policy.json`. Unclassified scripts, symlinks, and non-regular files fail lint.

### Policy boundary vs. security sandbox

Static isolation checks enforce architecture, ownership, and delegated-edit governance under trusted review. They do **not** provide OS, process, or V8-isolate security sandboxing. Running code from a dynamically loaded or separately governed publisher requires a runtime isolation boundary outside the host process—addressed optionally by [Verified Dynamic Modules and Structural Cloudflare Dynamic Worker Execution](./verified-dynamic-execution.md) (Ed25519 + SHA-256 verification, WeakMap-branded immutable `VerifiedModuleBundle`, and `globalOutbound: null` isolate execution) without altering `src/core/`.

## 3. Fail-closed selective verification and `owenbound.verification-plan.v1`

Selective verification accelerates ordinary step edits only when the impact is provably bounded by a trusted baseline; in every uncertain case, Owenbound fails closed to full verification.

### Baseline-driven selection rules

1. **Read policy from the approved baseline:** `.owenbound-policy.json` is loaded from the approved Git base commit (`git ls-tree` / `git show`), never trusted from the candidate working tree.
2. **Always run isolation lint:** Application isolation linting is mandatory in both `selective` and `full` modes. Passing tests never excuse a boundary violation.
3. **Select step units plus every consuming workflow:** Changing an enrolled handler or one of its private modules selects the step's unit tests and every whole-workflow acceptance and integration suite for every enrolled workflow scheduling that step.
4. **Never confuse deferral with a fresh pass:** Deferred suites are explicitly listed as deferred and receive no new pass verdict.
5. **Fall back to `full` on any unbounded change:**
   - Explicit `--full` request.
   - Missing, invalid, or ambiguous baseline revision (for example, multiple merge bases).
   - Unenrolled test suites discovered in the application tree.
   - Hidden tracked files (`git ls-files -v` skip-worktree / assume-unchanged) or unresolved merge entries.
   - Symlinks, executable-bit changes, or removed enrolled files.
   - Changes to declarations/contracts, `.owenbound-policy.json`, adapters, hosts, build configs, or any non-doc path outside enrolled steps/workflows/tests.
   - Any lockfile or workspace configuration change (`package-lock.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `npm-shrinkwrap.json`, `.npmrc`, `yarn.lock`, `bun.lock`, `bun.lockb`).

### Machine-readable plan contract (`owenbound.verification-plan.v1`)

To support deterministic CI pipelines and external orchestrators without scraping human logs, `owenbound-check --plan --json` emits a versioned `owenbound.verification-plan.v1` JSON payload:

- **Explicit pairing with `--plan`:** Bare `--json` (without `--plan`) is rejected with a non-zero exit code. Test execution remains a separate phase so raw test-runner output never corrupts structured JSON output.
- **Stable human default:** Omitting `--json` preserves the default human-readable stdout and exit-code contract.
- **Structured fields:**
  - `schema`: `"owenbound.verification-plan.v1"`
  - `mode`: `"selective"` or `"full"`
  - `baseline`: resolved commit SHA (or null/unavailable indicator when missing)
  - `candidate`: working-tree state (`dirty`, `statusDigest`, `untrackedCount`) so consumers can verify the plan matches the exact candidate state
  - `coverage`: whether baseline comparison and inventory classification are complete or degraded
  - `lint`: structured isolation-lint status and findings; **when lint fails, `owenbound-check --plan --json` still emits valid `owenbound.verification-plan.v1` JSON containing the findings and exits with status `1`**
  - `dependencyReport`: advisory lockfile/step dependency attribution and explicit coverage limitations
  - `changed`: sorted list of changed paths
  - `selected`: selected test suites with machine-readable `reasonCodes` and explanations
  - `deferred`: enrolled suites not selected in selective mode
  - `fallbackReasons`: explicit reasons whenever `mode` is `"full"`

## 4. Workspace-aware scope enforcement (standalone and `--app <root-rel>`)

Applications should not have to live in a dedicated single-package repository to use Owenbound's static guarantees.

- **Standalone mode (default):** When the application sits at the Git checkout root, `owenbound-policy` and `owenbound-check` resolve `.owenbound-policy.json` and enrolled paths directly against the repository root.
- **Embedded workspace mode (`--app <root-rel>`):** When an Owenbound application is nested inside a larger Git checkout, callers pass a trusted, repository-relative `--app <root-rel>` path:
  - **Strict path validation:** `<root-rel>` must be a clean relative path without parent traversal (`..`), empty segments, or symlinks, resolving to a real directory inside the Git checkout.
  - **Baseline-anchored inventory:** Both `owenbound-policy` and `owenbound-check` load `<root-rel>/.owenbound-policy.json` from the approved baseline commit and map enrolled step, workflow, and suite paths under `<root-rel>`.
  - **Whole-checkout delta check:** Scope and diff inspection always evaluate the **entire Git checkout** against the approved baseline, not just `<root-rel>`. In delegated step checks (`owenbound-policy`), any change outside the single authorized `<root-rel>/<step>` file—even at the workspace root or in a sibling package—fails the check. In `owenbound-check`, out-of-app changes (such as root lockfiles, `pnpm-workspace.yaml`, or shared workspace configs) are observed and force fail-closed `full` verification rather than being silently ignored.

## 5. Minimal runtime footprint and fail-closed package-manager policy

Owenbound treats dependency minimalism and layer purity as architectural invariants:

- **One runtime dependency:** `@typicalday/owenbound` depends solely on `@cfworker/json-schema` for portable Draft 2020-12 JSON Schema validation (zero `@cloudflare/workers-types`—Cloudflare R2 and Dynamic Worker adapters declare minimal structural TypeScript bindings instead). TypeScript is never a runtime dependency and is installed only alongside trusted verification tooling.
- **Zero Node-only runtime APIs:** Automated boundary linting (`npm run lint:isolation` via `.dev/runtime-boundaries.mjs`) enforces an upward-only layer DAG across `src/{core,recording,adapters/r2,adapters/dynamic-worker,verification,registry,rollout,dynamic}/` and rejects Node built-ins, `eval`/`Function`/dynamic `import()`, and host globals (`XMLHttpRequest`, `WebSocket`, `process`, `console`, `setTimeout`, `setInterval`, and `fetch` everywhere except its explicit allowlist in `src/verification/http-store.ts`). Timeouts use standard Web `AbortSignal.timeout` and `AbortSignal.any`. The same built JavaScript executes cleanly in Node.js and Cloudflare `workerd`, and `src/core/` stays untouched by higher-level layers.
- **Fail-closed `pnpm` support without custom YAML parsing:** Adding a YAML parser solely to inspect `pnpm-lock.yaml` or `pnpm-workspace.yaml` would expand the dependency surface or introduce fragile custom parsing bugs. Instead, Owenbound qualifies its single `.tgz` in fresh `pnpm` consumers and fails closed whenever pnpm lockfile or workspace manifests are present or changed: `owenbound-check` selects `full` verification and `step-dependency-report` reports explicit coverage limitations rather than guessing.
- **Strict core/inspector separation:** Filesystem storage and the local HTTP viewer live in `@typicalday/owenbound-inspect`. Core package verification asserts that neither `owenbound-inspect` nor `./adapters/filesystem` is ever packaged or exposed by `@typicalday/owenbound`.
- **Metadata-by-default observability:** Both live traces and v1 invocation records omit artifact payloads by default. Value capture requires an explicit allowlist of artifacts (and optional top-level fields) and enforces cumulative UTF-8 byte budgets (default 64 KiB, maximum 1 MiB) and a 512-level nesting limit, degrading over-budget values to capture status `limit` without interrupting workflow execution.

## 6. Proof by negative controls

Every boundary rule is paired with executable negative controls so regressions are caught mechanically rather than discovered in production:

| Boundary | Required Negative Control |
| --- | --- |
| Plan JSON CLI contract | Bare `--json` without `--plan` is rejected; lint failure under `--plan --json` emits valid JSON with findings and exits `1` |
| Filesystem & Git integrity | Symlinks, `..` parent traversal, hidden tracked files (`skip-worktree` / `assume-unchanged`), unexpected untracked files, and missing baseline commits are rejected or force fail-closed full verification |
| Pure-handler isolation | Ambient globals (`fetch`, `process`), sibling-step imports, schema-embedded policy, mutation of inputs/module bindings, and `@ts-ignore` directives fail lint |
| Delegated step scope | Editing a contract, workflow, test, inventory, or out-of-app file during a single-step task fails `owenbound-policy` before tests run |
| Build & package integrity | Stale `dist/` files without matching sources fail package verification; `owenbound-inspect` and Node-only inspector assets are verified absent from core runtime installs |
| Runtime portability | Portable runtime, recording, verification (`canonicalDigest` + stores), progressive rollout, verified dynamic modules, structural Dynamic Worker adapter, and registry impact planning are bundled and executed offline inside `workerd` from the exact tested `.tgz` via `npm run check:full` |
| Progressive rollout hygiene | Invalid mode/sample ratios fail closed; `compare` candidate throws/timeouts (`AbortSignal.timeout`/`AbortSignal.any`) and `capturedJsonSize` budget overflows never alter authoritative legacy output or leak raw payloads in metadata-only telemetry |
| Verified dynamic admission & egress lock | Plain forged/cloned objects fail private `WeakMap` brand checks; 1-byte manifest/source tampering fails Ed25519/SHA-256 `verifyDynamicModule`; `@typicalday/owenbound/adapters/dynamic-worker` strictly enforces `globalOutbound: null` |
| Registry impact planning | Cyclic/dangling reverse-dependency graphs, missing trust policy, or tampered/unsigned verification receipts force fail-closed verification obligations or fallback in `owenbound.impact-plan.v1` |
| Side-branch verification | Changing an independent branch step to refuse selects its unit suite and every consuming whole-workflow acceptance suite |
