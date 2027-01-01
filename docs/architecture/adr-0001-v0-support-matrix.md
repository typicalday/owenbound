# ADR-0001: v0 Runtime, Package Manager, and Workspace Support Matrix

- **Status:** Accepted
- **Scope:** Owenbound v0 (`@typicalday/owenbound` core package, bundled verification CLIs, and optional `@typicalday/owenbound-inspect` workspace)

## Context

Owenbound applications are authored in TypeScript, compiled into static artifact graphs, executed in process, and governed by Git-backed verification CLIs (`owenbound-policy`, `owenbound-check`). Across early adoption targets, teams need clear, testable guarantees on four axes:

1. **JavaScript runtimes:** Local servers, CLIs, and CI tooling run on **Node.js**, while edge HTTP deployments run on **Cloudflare `workerd`** (with R2 recording).
2. **Package managers:** Downstream repositories install dependencies using either **npm** or **pnpm** (including pnpm's strict non-hoisted `node_modules` layout and workspace setups).
3. **Repository layouts:** Some teams maintain an Owenbound application as a **standalone single-repo** checkout, while others embed an Owenbound application in a subdirectory (`--app <root-rel>`) of a larger repository or monorepo.
4. **Supply-chain minimalism:** `@typicalday/owenbound` must ship a single tested `.tgz` with minimal runtime dependencies and strict layer isolation, without bundling Node-only inspector code into the core runtime or introducing custom lockfile parsers that could silently misclassify dependency changes.

Without an explicit support matrix and fail-closed boundaries, edge-incompatible imports, package-manager hoisting assumptions, or workspace-root edits could silently bypass verification or break production bundles.

## Decision

Owenbound v0 adopts the following runtime, package-manager, workspace, and packaging support matrix.

### 1. Runtime support matrix

| Runtime | Support Tier | Supported Capabilities | Explicit Boundaries & Notes |
| --- | --- | --- | --- |
| **Node.js `>=22.13.0`** | **Supported (CI-qualified)** | Core runtime (`@typicalday/owenbound`, `/artifact`, `/step-api`, `/verification`, `/registry`, `/rollout`, `/dynamic`), portable recording (`/recording`, `/recording/format`), structural adapters (`/adapters/r2`, `/adapters/dynamic-worker` with compatible structural bindings), `owenbound-policy`, `owenbound-check`, `owenbound-registry` (including `impact`), and optional `@typicalday/owenbound-inspect` | Native ESM (`"type": "module"`). TypeScript examples and verification suites run via built-in `node:test` and `--experimental-strip-types` (or compiled via `tsc`). |
| **Cloudflare `workerd`** | **Supported (CI-qualified)** | Core runtime (`@typicalday/owenbound`, `/artifact`, `/step-api`, `/verification` including `canonicalDigest`, `HttpReceiptStore`, structural `R2ReceiptStore`, and `CompositeReceiptStore`, `/registry` including `planRegistryImpact`, `/rollout`, `/dynamic`), portable recording (`/recording`, `/recording/format`), R2 sink (`/adapters/r2`), and structural Dynamic Worker adapter (`/adapters/dynamic-worker` with `globalOutbound: null`) | Bundled from the exact tested `.tgz` and exercised 100% offline in CI against pinned `workerd` (`.dev/workerd/package.json`). Core `src/**` forbids Node built-ins, `process`, `console`, timers (`setTimeout`/`setInterval`; use `AbortSignal.timeout`/`AbortSignal.any`), and network globals except Web `fetch` scoped exclusively to `src/verification/http-store.ts`. Zero `@cloudflare/workers-types` runtime dependency; Cloudflare bindings use minimal structural TypeScript interfaces. Developer CLIs (`owenbound-policy`, `owenbound-check`, `owenbound-registry`) and `@typicalday/owenbound-inspect` are Node-only tools and do not run in `workerd`. |
| **Other runtimes (Deno, Bun, browsers)** | **Unsupported in v0** | Not CI-qualified | Core runtime uses standard ES2023 + Web APIs (`crypto.randomUUID`, `performance.now`, `AbortSignal`), so portability is preserved, but no v0 compatibility guarantee is claimed. Browser execution is limited to the local UI inside `@typicalday/owenbound-inspect`. |

### 2. Package manager support matrix

| Package Manager | Support Tier | Installation & Runtime | `owenbound-policy` & `owenbound-check` | Lockfile & Dependency Attribution |
| --- | --- | --- | --- | --- |
| **npm** | **Supported (CI-qualified)** | Single `.tgz` qualified in fresh npm consumers (Node & `workerd`), `--omit=dev --ignore-scripts` | Supported in standalone and `--app` modes | Parses npm v2/v3 `package-lock.json` via standard `JSON.parse` for advisory step-dependency attribution. Any lockfile change still triggers `full` verification. |
| **pnpm** | **Supported (CI-qualified, fail-closed lockfile/workspace)** | Single `.tgz` qualified in fresh pnpm consumers (strict `node_modules`, Node & `workerd`) | Supported in standalone and `--app` modes | **Fail-closed without custom YAML parsing:** presence or modification of `pnpm-lock.yaml` or `pnpm-workspace.yaml` triggers `full` verification mode and records explicit coverage limitations in `dependencyReport`. Zero new runtime dependencies are added. |
| **yarn / bun** | **Unsupported in v0** | Not CI-qualified | Not CI-qualified | Lockfiles (`yarn.lock`, `bun.lock`, `bun.lockb`) fail closed to `full` verification and report unsupported package resolution in dependency analysis. |

### 3. Workspace layout support matrix

| Workspace Mode | Invocation | Inventory & Path Resolution | Delta & Scope Enforcement |
| --- | --- | --- | --- |
| **Standalone single-repo** (default) | `owenbound-check [--base <rev>] [--full] [--plan [--json]]`<br>`owenbound-policy lint [root]`<br>`owenbound-policy <candidate> <base> <step>` | Reads `.owenbound-policy.json` from the Git checkout root (at `<base>` for baseline checks). | Compares committed, staged, unstaged, and untracked changes across the checkout against `<base>`. |
| **Embedded workspace** (`--app <root-rel>`) | `owenbound-check --app <root-rel> [...]`<br>`owenbound-policy --app <root-rel> ...` | Validates `<root-rel>` as a clean relative directory path inside the Git checkout via `resolveAppScope` / `resolveCheckScope` (no `..` traversal, no symlinks, checkout root cwd required). Maps application paths through `<root-rel>/`, reads `<base>:<root-rel>/.owenbound-policy.json`, and hashes ancestor configs/lockfiles up to the checkout root for nested verification receipts. | Always inspects the **whole Git checkout delta** against `<base>`. Delegated step scope rejects any change outside `<root-rel>/<authorized-step>`, including changes at the repo root or in sibling directories. `owenbound-check --app` observes out-of-app changes (such as root lockfiles, `pnpm-workspace.yaml`, or sibling packages) and fails closed to `full` mode while supporting local, remote, and composite verification receipt reuse. |

### 4. Distribution, dependency, and CLI output invariants

- **Single tested tarball:** `@typicalday/owenbound` is packed once (`typicalday-owenbound-<version>.tgz`), verified by SHA-256 checksum, and exercised unchanged in fresh `npm` and `pnpm` consumers on Node.js and `workerd`.
- **Single runtime dependency:** `@cfworker/json-schema` is the sole runtime dependency in `package.json` (zero `@cloudflare/workers-types`, zero YAML parsers, zero external crypto SDKs). TypeScript is required only in the trusted verification tooling installation (`owenbound-policy`, `owenbound-check`, `owenbound-registry`) and is never loaded at runtime.
- **Strict package allowlist:** Packed contents are restricted to `README.md`, `LICENSE`, `package.json`, built `dist/src/{core,recording,adapters/r2,adapters/dynamic-worker,verification,registry,rollout,dynamic}/` artifacts (verified against current `src/` files to reject stale `dist`), and the allowlisted `tools/*.mjs` modules. `package.json` `exports`, `files`, and `tsconfig.json` `paths` stay in exact lockstep for `./rollout`, `./dynamic`, and `./adapters/dynamic-worker` alongside existing core exports.
- **Inspector exclusion:** `@typicalday/owenbound-inspect` (filesystem sink and local HTTP/UI server) is a separate workspace package and is verified absent from `@typicalday/owenbound` exports, `bin`, and core installs.
- **Verification CLI contract:**
  - Human output remains the default for `owenbound-check` with unchanged stdout and exit-code semantics.
  - Machine-readable `owenbound.verification-plan.v1` JSON requires `--plan --json`; bare `--json` without `--plan` is rejected.
  - When isolation lint fails during `--plan --json`, the command still emits valid `owenbound.verification-plan.v1` JSON containing the lint findings and exits `1`.

## Rationale and alternatives considered

### Why Node.js `>=22.13.0` and `workerd`?

- Node.js 22.13+ provides native ESM, Web Crypto (`crypto.randomUUID`), high-resolution `performance.now`, `node:test`, and `--experimental-strip-types`, eliminating transpiler overhead for verification suites.
- Qualifying `workerd` directly from the packed `.tgz` (rather than assuming browser/Web-API compatibility) catches accidental Node built-in imports, CJS assumptions, or timer/logging leakage before release.

### Why fail closed on `pnpm` instead of parsing `pnpm-lock.yaml`?

- **Alternative considered:** Add a YAML parser dependency (or write a bespoke YAML subset parser) to trace `pnpm-lock.yaml` graphs in `tools/step-dependency-report.mjs`.
- **Rejected because:** A third-party parser expands the dependency surface of the core package, while a hand-rolled YAML parser is prone to edge-case divergences across pnpm lockfile versions and YAML features (anchors, multiline keys, quoting). Since lockfile changes already require `full` verification even for npm, failing closed on `pnpm-lock.yaml` and `pnpm-workspace.yaml` preserves full safety with zero new dependencies and honest coverage reporting.

### Why whole-checkout delta checking in `--app <root-rel>` mode?

- **Alternative considered:** Restrict `git diff` and `git ls-files` inside `--app <root-rel>` to only that subdirectory.
- **Rejected because:** A delegated step task could modify root `package.json`, `pnpm-workspace.yaml`, `tsconfig.json`, CI workflows, or a shared sibling package outside `<root-rel>` and slip past scope checks or selective-verification fallbacks. Inspecting the whole Git checkout while mapping application ownership through `<root-rel>` keeps embedded workspaces just as fail-closed as standalone repositories.

### Why keep `@typicalday/owenbound-inspect` separate from `@typicalday/owenbound`?

- **Alternative considered:** Ship the filesystem sink and local inspector CLI directly in `@typicalday/owenbound`.
- **Rejected because:** The core package targets portable runtime environments including `workerd`. Keeping Node `fs`/`http` sinks and static UI assets in a separate workspace prevents accidental bundling into Workers and keeps core production installs minimal.

## Consequences

### Positive

- **Minimal supply chain:** One runtime dependency (`@cfworker/json-schema`), zero custom parsers, and verifiable single-tarball parity across Node, `workerd`, `npm`, and `pnpm`.
- **Honest fail-closed governance:** Unsupported lockfiles, workspace-root changes, symlinks, hidden tracked files, parent traversal, missing baselines, and lint failures never produce silent false-green selective runs.
- **Flexible adoption:** Teams can adopt Owenbound in a standalone repository or inside an existing monorepo via `--app <root-rel>` without giving up delegated scope checks.

### Trade-offs and limitations

- `pnpm` repositories do not receive per-step dependency reachability attribution on lockfile updates in v0; reviewers inspect full verification results and explicit coverage notes instead.
- In `--app <root-rel>` mode, edits outside `<root-rel>` conservatively trigger `full` verification in `owenbound-check` and are rejected during single-step `owenbound-policy` checks.
- Applications targeting Deno, Bun, Yarn, or custom bundler aliases must run outside the qualified v0 support matrix until explicit CI qualification is added.

## Verification

This decision is continuously enforced by repository checks:

- **Layer and runtime boundary lint:** `npm run lint:isolation` verifies `src/**` purity (including `src/rollout/`, `src/dynamic/`, `src/adapters/dynamic-worker/`, and `src/registry/`) and repository layout.
- **Offline full qualification (`npm run check:full`):** `.dev/run-checks.mjs` executes isolation lint, TypeScript typecheck, build, all unit/integration/boundary tests, single-tarball packaging qualification (`.dev/check-package.mjs`), and local `workerd` probes 100% offline.
- **Single-tarball consumer qualification:** `.dev/check-package.mjs` packs `@typicalday/owenbound` once, verifies its manifest, `exports`, `files`, `bin`, `tools/*.mjs` allowlist, single runtime dependency (`@cfworker/json-schema` only), non-stale `dist/`, absence of `owenbound-inspect` and `packages/registry-worker/`, and exercises fresh `npm` and `pnpm` consumers.
- **Worker runtime qualification:** `.dev/workerd/smoke.mjs` and `.dev/check-package.mjs` `workerd` probes bundle and run portable workflows, recording, verification stores (`canonicalDigest`, Ed25519 receipts), progressive rollout (`@typicalday/owenbound/rollout`), verified dynamic modules (`@typicalday/owenbound/dynamic`), structural Dynamic Worker execution (`@typicalday/owenbound/adapters/dynamic-worker`, `globalOutbound: null`), and registry impact planning (`@typicalday/owenbound/registry`) from the retained `.tgz` inside `workerd` completely offline.
- **Policy and planner negative controls:** Unit and CLI tests verify bare `--json` rejection, lint-failure valid JSON emission with exit `1`, `--app` traversal/symlink rejection, hidden/untracked file checks, missing baseline handling, and fail-closed `pnpm-lock.yaml` / `pnpm-workspace.yaml` triggers.
