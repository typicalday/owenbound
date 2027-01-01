# Split-Plane Module Registry

Owenbound's module registry separates **immutable content-addressed artifacts** from **strongly consistent catalog metadata** so published workflow modules, signed manifests, verification receipts, and reverse-dependency indices scale at the edge without sacrificing cryptographic integrity or fail-closed governance.

The design builds directly on [Persistent Content-Addressed Verification Receipts](./verification-receipts.md), reusing `@typicalday/owenbound/verification` canonicalization, SHA-256 digesting, Ed25519 signature verification, and `R2ReceiptStore` / `HttpReceiptStore` contracts across Node.js and Cloudflare `workerd`.

## Split-plane architecture

The registry is split into three explicit layers spanning two storage planes:

1. **Immutable Content Plane (R2 object storage):** Holds content-addressed, Ed25519-signed verification receipts (`v1/<aa>/<hex>.json`) and immutable `ModuleManifestV1` documents. Every write is create-only (`If-None-Match: *`) after full cryptographic verification; once persisted, objects are never overwritten or mutated in place.
2. **Transactional Metadata Plane (SQLite Durable Object — `RegistryCatalogDO`):** Serializes catalog state transitions inside SQLite transactions. Owns the monotonic catalog `epoch` counter (guarded by compare-and-swap), `manifests` release metadata (`ReleaseCatalogEntryV1`), and the materialized `reverse_edges` graph used for consistent reverse-dependency queries.
3. **Portable Pure Core & Control Plane (`src/registry/`, `tools/registry.mjs`, `packages/registry-worker/`):**
   - `@typicalday/owenbound/registry` (`src/registry/`) defines versioned schemas, RFC 8785 + SHA-256 + Ed25519 signing/verification, the deterministic reverse-dependency resolver, and the registry impact planner (`src/registry/impact.ts` -> `planRegistryImpact` emitting `owenbound.impact-plan.v1`)—running identically in Node.js and Cloudflare `workerd`.
   - `owenbound-registry` (`tools/registry.mjs`) provides the trusted Node.js CLI for `publish`, `verify`, `query`, `reuse`, and `impact` workflows by reusing `tools/receipt-store.mjs`.
   - `packages/registry-worker/` is a private, self-contained, repository-only Cloudflare Worker reference package (outside root npm `workspaces`) wiring R2, `R2ReceiptStore`, and SQLite `RegistryCatalogDO` behind HTTP routes.

```mermaid
flowchart TB
  subgraph Clients["Trusted Consumers & CI"]
    RegCLI["owenbound-registry CLI (tools/registry.mjs)"]
    CheckCLI["owenbound-check & HttpReceiptStore (Phase D.2)"]
    LocalStore["tools/receipt-store.mjs (node:crypto, key loading, store wiring)"]
  end

  subgraph Core["Portable Pure Core (@typicalday/owenbound) — Node & workerd"]
    RegistryLib["@typicalday/owenbound/registry (src/registry/) — Schemas, Signing, Reverse-Dep Resolver, planRegistryImpact"]
    VerifyLib["@typicalday/owenbound/verification (src/verification/) — RFC 8785, canonicalDigest, SHA-256, Ed25519, Stores"]
    CoreLib["@typicalday/owenbound (src/core/) — Core types & invariants"]
  end

  subgraph Service["Optional Reference Service (packages/registry-worker/) — Cloudflare workerd"]
    Worker["Registry Worker — Dual Receipt Routes, Manifest Ingress, Auth & Trust Policy"]
    subgraph ContentPlane["Immutable Content Plane (Cloudflare R2)"]
      R2Receipts["R2ReceiptStore (v1/:aa/:hex.json, create-only)"]
      R2Manifests["Immutable Manifests (content-addressed, create-only)"]
    end
    subgraph MetadataPlane["Transactional Metadata Plane (SQLite Durable Object)"]
      CatalogDO["RegistryCatalogDO — CAS epoch, manifests, reverse_edges"]
    end
  end

  RegCLI --> LocalStore
  RegCLI --> RegistryLib
  CheckCLI --> VerifyLib
  LocalStore --> VerifyLib
  RegistryLib --> VerifyLib
  RegistryLib --> CoreLib

  RegCLI -. "publish / verify / query / reuse / impact" .-> Worker
  CheckCLI -. "/v1/:aa/:hex.json" .-> Worker

  Worker --> RegistryLib
  Worker --> VerifyLib
  Worker --> R2Receipts
  Worker --> R2Manifests
  Worker --> CatalogDO
```

### Layer responsibilities

| Layer | Location / Export | Runtime Target | Responsibility |
| --- | --- | --- | --- |
| Portable registry library | `@typicalday/owenbound/registry` (`src/registry/`) | Node.js, `workerd` | `ModuleManifestV1`, `ReleaseCatalogEntryV1`, `ReverseDepResultV1`, and `owenbound.impact-plan.v1` validation/canonicalization; domain-separated Ed25519 signing/verification reusing `src/verification/`; deterministic, cycle-safe, fail-closed reverse-dependency resolver; and `planRegistryImpact` (`src/registry/impact.ts`). |
| Verification primitives | `@typicalday/owenbound/verification` (`src/verification/`) | Node.js, `workerd` | RFC 8785 `canonicalJson`, `canonicalDigest`, `sha256:<64-hex>` digesting, `ReceiptCrypto` (WebCrypto / injected crypto), Ed25519 base64url helpers, `RemoteReceiptTrustPolicy`, `HttpReceiptStore`, and structural `R2ReceiptStore`. |
| Registry CLI | `owenbound-registry` (`tools/registry.mjs`) | Node.js (trusted env) | Operator/CI commands for `publish`, `verify`, `query`, `reuse`, and `impact`; reuses `tools/receipt-store.mjs` for `node:crypto` Ed25519 PEM loading (symlink-refusing), key IDs, secret-safe auth headers, and local/remote receipt stores. |
| Reference Worker service | `packages/registry-worker/` | Cloudflare `workerd` (repository-only package) | HTTP Worker combining `R2ReceiptStore` dual receipt routes (`/v1/:aa/:hex.json` and `/v1/receipts/:hex`), immutable R2 manifest storage, and SQLite `RegistryCatalogDO` with CAS epoch and `409 Conflict` enforcement. Not in root npm `workspaces` and excluded from the core tarball. |

## Core schemas and cryptographic signing (`src/registry/`)

`@typicalday/owenbound/registry` is a pure, `workerd`-safe TypeScript layer with zero Node built-ins and zero new third-party runtime dependencies. It delegates canonical JSON serialization, SHA-256 hashing, base64url encoding, and Ed25519 signing/verification to `src/verification/` (`ReceiptCrypto`).

### Versioned contracts

#### `ModuleManifestV1`

An immutable, content-addressed description of a published Owenbound module release. It binds:

- **Module identity and revision:** Validated module identifier and immutable release version/revision.
- **Artifact and source digests:** Canonical content digests (`sha256:<64-hex>`) covering the published module artifacts and declared interfaces/contracts.
- **Pinned dependencies:** Explicit, deduplicated dependency references (module identity and pinned revision/digest) from which reverse-dependency edges are derived.
- **Verification linkage & provenance:** Optional references to content-addressed `owenbound.verification-receipt.v1` digests proving passing verification suites, together with publication provenance.
- **Integrity and Ed25519 signature:** An RFC 8785 + SHA-256 integrity digest over the canonical manifest payload and a domain-separated Ed25519 signature (`keyId`, unpadded 86-character base64url 64-byte signature).

#### `ReleaseCatalogEntryV1`

A metadata-plane record linking a catalog release slot to an immutable `ModuleManifestV1` in the content plane:

- References the immutable manifest's `sha256:<64-hex>` content digest rather than duplicating mutable content.
- Records release ordering / catalog `epoch` metadata and publication provenance so consumers can anchor queries to a consistent catalog snapshot.
- Rejects unknown properties, invalid digest syntax, or non-canonical fields on decode.

#### `ReverseDepResultV1`

A deterministic, machine-readable answer to a reverse-dependency query against the catalog:

- Identifies the queried target module(s) / revision(s) and the catalog `epoch` snapshot from which the closure was computed.
- Lists impacted direct and transitive dependents in canonical sorted order, enabling reproducible CI verification planning and downstream impact analysis.
- Captures fail-closed error or anomaly states explicitly rather than emitting a silently truncated dependent list.

### RFC 8785, SHA-256, and domain-separated Ed25519 signing

Every signed registry artifact follows the same cryptographic discipline as `owenbound.verification-receipt.v1`:

1. **Strict structural validation:** Plain objects only (`Object.prototype` or `null` prototype), strict allowlisted keys (unknown properties rejected), finite numbers, and validated `sha256:<64-hex>` digests.
2. **Canonical payload digesting:** The unsigned payload is serialized with RFC 8785 JSON Canonicalization Scheme (`canonicalJson` from `src/verification/`) and hashed with SHA-256 via the injected `ReceiptCrypto` (`createWebCryptoReceiptCrypto` in `workerd` or `nodeReceiptCrypto` in Node CLIs).
3. **Domain separation:** Ed25519 signatures are computed over a schema-scoped signing message binding the artifact's schema domain prefix to its integrity digest. Domain separation prevents a signature generated for a verification receipt from ever validating as a module manifest (or vice versa).
4. **Fail-closed verification:** Verification rejects any schema violation, unknown property, recomputed digest mismatch, missing signature when signing is required, unknown `keyId`, or invalid Ed25519 signature bytes.

## Reverse-dependency resolver semantics

When a shared module changes, downstream workflows and CI pipelines must determine every dependent module that could be affected. The resolver in `src/registry/` is designed to be **deterministic**, **cycle-safe**, and **fail-closed**:

- **Deterministic ordering:** Input edges, traversed nodes, and output dependents in `ReverseDepResultV1` are canonically deduplicated and lexicographically sorted. Given the same catalog graph and query target, the resolver produces identical output regardless of insertion order, SQLite row order, or JavaScript runtime (`Node.js` vs. `workerd`).
- **Cycle safety:** Traversal tracks explicit visit/path state so cyclic dependency graphs never cause unbounded recursion or non-terminating loops. Illegal or unexpected dependency cycles are detected explicitly rather than silently dropped or truncated.
- **Fail-closed integrity:** The resolver rejects malformed module identifiers, missing/dangling dependency references, inconsistent reverse edges, or configured traversal-limit overflows instead of returning a partial result. In Owenbound's verification model, an incomplete reverse-dependency closure is unsafe because omitting an affected consumer could cause CI to skip required verification suites.

## Registry impact planning (`src/registry/impact.ts` and `owenbound.impact-plan.v1`)

Reverse-dependency resolution identifies **which downstream modules are affected** by a change, while signed verification receipts prove **which verification obligations already have cryptographically valid passing evidence**. `planRegistryImpact` (`src/registry/impact.ts`, exported from `@typicalday/owenbound/registry`) combines both into a single deterministic, fail-closed planning contract: `owenbound.impact-plan.v1`.

### Planning pipeline

1. **Transitive obligation discovery:** Resolves direct and transitive reverse-dependency obligations across the pinned catalog snapshot using `resolveReverseDependencies` (preserving canonical sorted order and catalog `epoch` anchoring).
2. **Signed receipt reuse evaluation:** For each impacted module obligation whose expected verification identity digest is known, checks supplied or store-backed `owenbound.verification-receipt.v1` receipts against the configured Ed25519 verification trust policy (`RemoteReceiptTrustPolicy` / trusted public keys, plus optional `expectedKeyId`):
   - An obligation may be marked **reused** only when a cryptographically verified passing receipt matches the exact expected identity digest, integrity digest, and trust policy.
   - Any missing, tampered, unsigned (when signing is required), wrong-key, non-passing, or digest-mismatched receipt marks the obligation as **required** (must re-verify) with a structured machine-readable reason code.
3. **Fail-closed fallback:** If the catalog snapshot is incomplete or inconsistent, if reverse-dependency resolution fails (cycle, dangling reference, malformed coordinate, depth/node limit overflow), or if receipt verification/trust inputs are malformed or missing when required, `planRegistryImpact` **never silently narrows** the verification set—it records explicit fallback reasons and fails closed to full verification obligations.

### `owenbound.impact-plan.v1` contract

`owenbound.impact-plan.v1` provides a deterministic, machine-readable JSON document designed for multi-repo CI orchestrators:

- **Schema & catalog anchor:** `schema: "owenbound.impact-plan.v1"` paired with the catalog `epoch` and queried target module coordinates.
- **Mode & fallback transparency:** Explicit planning mode (`selective` vs. fail-closed `full` fallback) with structured `fallbackReasons` whenever safety invariants prevent narrowing.
- **Canonical obligations & reuse outcomes:** Deterministically ordered direct and transitive dependent obligations, distinguishing obligations satisfied by verified signed receipts from obligations that must be executed, together with sanitized receipt verification metadata (never exposing raw auth tokens or private keys).
- **Portable execution:** Because `src/registry/impact.ts` lives inside `@typicalday/owenbound/registry`, `planRegistryImpact` runs identically in Node.js CI tooling and Cloudflare `workerd` control planes with zero Node built-ins and zero new runtime dependencies.

## `owenbound-registry` CLI (`tools/registry.mjs`)

`tools/registry.mjs` is exposed as the `owenbound-registry` binary in `@typicalday/owenbound` and runs in the trusted Node.js verification/CI environment alongside `owenbound-policy` and `owenbound-check`.

To avoid duplicating cryptographic or filesystem hardening logic, `tools/registry.mjs` reuses `tools/receipt-store.mjs`:

- **Cryptographic & key hygiene:** Loads Ed25519 private/public PEM files via `loadEd25519PrivateKey` / `loadEd25519PublicKey` (with `lstat` + `O_NOFOLLOW` symlink refusal) and derives `ed25519:<32-hex>` key IDs via `node:crypto`.
- **Store & transport reuse:** Reuses `FileReceiptStore`, `HttpReceiptStore`, `CompositeReceiptStore`, and `readRemoteAuthHeaderFromEnv` so remote registry HTTP traffic enforces HTTPS (or loopback-only HTTP for local testing), `redirect: 'error'`, bounded response sizes, and secret-free logs/errors (`Authorization` headers are read from environment variables in memory and never echoed).

### Supported workflows

| Workflow | Responsibility |
| --- | --- |
| **Publish** | Validates and canonicalizes a `ModuleManifestV1`, signs it with the configured Ed25519 key, uploads immutable manifest and linked verification receipts to the content plane, and commits the release entry to the catalog using the expected CAS `epoch`. |
| **Verify** | Validates manifest schema, recomputes RFC 8785 + SHA-256 digests, verifies Ed25519 signatures against trusted public keys, and checks referenced verification receipts without trusting unverified remote responses. |
| **Query** | Reads release catalog entries (`ReleaseCatalogEntryV1`), immutable manifests (`ModuleManifestV1`), and transitive reverse-dependency closures (`ReverseDepResultV1`) pinned to a catalog `epoch`. |
| **Reuse** | Coordinates manifest-linked receipt lookups with `tools/receipt-store.mjs` / `HttpReceiptStore` so clean, unchanged downstream suites can reuse cryptographically verified passing receipts while dirty or impacted subjects still re-run. |
| **Impact** (`owenbound-registry impact`) | Runs `planRegistryImpact` (`src/registry/impact.ts`) over local or remote catalog state and configured receipt stores (`tools/receipt-store.mjs`), combining reverse-dependency obligations with Ed25519-verified receipt reuse and fail-closed fallback to emit machine-readable `owenbound.impact-plan.v1` JSON for multi-repo CI orchestration. |

## Reference Cloudflare Worker service (`packages/registry-worker/`)

`packages/registry-worker/` is a private, self-contained, repository-only package (with its own `package.json`, lockfile, and `tsconfig.json`, intentionally kept outside root `package.json` `"workspaces"`) deploying the split-plane registry onto Cloudflare Workers with an R2 bucket and a SQLite-backed Durable Object (`RegistryCatalogDO`).

### Dual receipt routes backed by `R2ReceiptStore`

The Worker exposes **two HTTP routes** over the same immutable `R2ReceiptStore` (from `@typicalday/owenbound/verification`):

1. **Canonical sharded route (`/v1/:aa/:hex.json`):** Directly matches the Phase D.2 `HttpReceiptStore` and `R2ReceiptStore` object key layout (`v1/<aa>/<identityHex>.json`), so existing `owenbound-check --remote-receipt-store https://registry.example.test` clients interoperate with zero protocol adapters. The Worker verifies that `:hex` is a strict 64-character lowercase hex digest and that `:aa` matches the first two hex characters of `:hex`.
2. **Direct digest route (`/v1/receipts/:hex`):** Provides a flat receipt endpoint keyed by the 64-character lowercase hex identity digest, internally resolving to the exact same canonical R2 object key (`v1/<aa>/<hex>.json`) and verification pipeline.

On both routes:

- Incoming receipt writes validate `owenbound.verification-receipt.v1` schema, recompute `identityDigest` and `integrity.digest`, verify that the URL `:hex` matches `identityDigest`, and enforce the configured `RemoteReceiptTrustPolicy` (Ed25519 signature verification against trusted public keys).
- Writes persist into R2 via `R2ReceiptStore` using conditional create-only puts (`If-None-Match: *`).
- Re-uploading an **equivalent** receipt (identical verified `integrity.digest` and identical signature state) succeeds idempotently.
- Attempting to overwrite an existing receipt with **divergent** content—different payload digest, corrupt existing bytes, or a signature-state change (such as unsigned-to-signed or signed-to-unsigned)—raises `ReceiptConflictError` and returns **HTTP `409 Conflict`** while leaving the stored R2 object untouched.

### Immutable R2 manifests and split-plane write ordering

Published `ModuleManifestV1` documents follow the same immutability guarantees in the R2 content plane:

1. The Worker validates the manifest schema, recomputes its RFC 8785 + SHA-256 digest, and verifies its Ed25519 signature against the trusted key set.
2. The manifest is written create-only to R2 under its immutable content-addressed key (`If-None-Match: *`). Conflicting content at the same immutable key returns **HTTP `409 Conflict`**.
3. Only **after** the immutable content-plane object is durably written does the Worker invoke `RegistryCatalogDO` to advance the metadata plane. This write-content-before-catalog ordering guarantees the catalog never exposes a dangling pointer to a missing or unverified manifest.

### SQLite `RegistryCatalogDO`: epoch CAS, `manifests`, and `reverse_edges`

`RegistryCatalogDO` uses Durable Object SQLite storage to provide single-writer linearizability and atomic multi-table updates:

- **Monotonic catalog `epoch`:** A single-row metadata counter incremented on every committed catalog mutation.
- **`manifests` table:** Stores `ReleaseCatalogEntryV1` release pointers binding `(module, revision)` slots to immutable R2 manifest digests and recording the committing `epoch`.
- **`reverse_edges` table:** Stores normalized `(dependency -> dependent)` reverse edges extracted from each admitted manifest, updated in the same SQLite transaction as the `manifests` insert so reverse-dependency queries always observe an internally consistent graph snapshot.

#### Epoch compare-and-swap (CAS) and `409 Conflict` semantics

Catalog mutations use optimistic concurrency control via an explicit expected `epoch`:

1. A publisher reads the current catalog state and obtains `epoch = N`.
2. When committing a release, the publisher supplies `expectedEpoch = N`.
3. Inside a single SQLite transaction in `RegistryCatalogDO`:
   - If the stored `epoch !== expectedEpoch`, the transaction aborts and the Worker returns **HTTP `409 Conflict`** with the current `epoch` so the caller can refresh and retry cleanly.
   - If an immutable release slot already exists with a different manifest digest, the transaction aborts and returns **HTTP `409 Conflict`** without mutating `manifests`, `reverse_edges`, or `epoch`.
   - If `epoch === expectedEpoch` and no conflict exists, the DO inserts the release record into `manifests`, writes its edges into `reverse_edges`, increments `epoch` to `N + 1`, and commits atomically.

## Runtime boundaries and tarball exclusion

Owenbound enforces layer purity and packaging discipline mechanically rather than by convention.

### Static import and runtime boundary rules (`.dev/runtime-boundaries.mjs`)

`.dev/runtime-boundaries.mjs` (backed by unit and negative-control tests in `.dev/runtime-boundaries.test.mjs`) enforces strict layer boundaries across both `src/registry/` and `packages/registry-worker/`:

- **`src/registry/` (portable core layer):**
  - Must be `workerd`-safe: zero `node:*` built-ins, zero third-party package imports, zero dynamic `import()` / `require` / `eval` / `Function`.
  - Allowed relative static imports are strictly limited to `src/registry/`, `src/verification/`, and `src/core/`.
  - Forbidden ambient globals (`fetch`, `XMLHttpRequest`, `WebSocket`, `process`, `console`, `setTimeout`, `setInterval`) are rejected; `fetch` remains allowlisted solely to `src/verification/http-store.ts`.
  - Lower layers (`src/core/`, `src/recording/`, `src/adapters/r2/`, `src/verification/`) cannot import from `src/registry/`.
- **`packages/registry-worker/` (repository-only Worker service package):**
  - Linted for Cloudflare `workerd` compatibility: consumes `cloudflare:workers`, public `@typicalday/owenbound/registry` and `@typicalday/owenbound/verification` contracts, and Workers runtime APIs, with negative controls rejecting `node:*` runtime leaks, `tools/*.mjs` imports, or `@typicalday/owenbound-inspect` imports.

### Dependency minimalism and core tarball exclusion

- **Single runtime dependency:** Root `package.json` keeps **only** `@cfworker/json-schema` in `dependencies`. Neither `src/registry/` nor `tools/registry.mjs` introduces any new runtime dependency.
- **Core package surface:** `@typicalday/owenbound` exports `@typicalday/owenbound/registry` (from `dist/src/registry/`) and exposes `owenbound-registry` (from `tools/registry.mjs`) alongside existing core exports and CLIs.
- **Repository-only Worker exclusion:** Unlike `packages/inspect/`, `packages/registry-worker/` is a private, self-contained, repository-only package with its own `package.json`, lockfile, `tsconfig.json`, and Wrangler configuration—it is intentionally **not** a root npm workspace (root `package.json` `"workspaces"` keeps only `packages/inspect`) so Worker and Wrangler dependencies stay completely isolated from root installs. It is strictly excluded from `@typicalday/owenbound`'s `files`, `exports`, `bin`, and packed `.tgz` tarball. Single-tarball qualification (`.dev/check-package.mjs`) verifies that Wrangler, Cloudflare Workers types, and `packages/registry-worker/` files never enter the published core tarball or downstream consumer `node_modules`.

## How verification runs

Every layer of the split-plane registry is gated by deterministic, offline-capable checks with explicit negative controls:

| Check | Command | What It Proves |
| --- | --- | --- |
| Isolation & boundary lint | `npm run lint:isolation` | Enforces pure-handler isolation plus `.dev/runtime-boundaries.mjs` rules across `src/registry/`, `src/verification/`, `src/core/`, `packages/inspect/`, and `packages/registry-worker/`. |
| Core & repo typecheck | `npm run typecheck` | Type-checks `src/` (including `src/registry/`), tests, and repository TypeScript sources via `tsc --noEmit`. |
| Worker package install | `npm --prefix packages/registry-worker ci --ignore-scripts` | Installs the self-contained `packages/registry-worker/` lockfile dependencies in isolation without modifying root `node_modules`. |
| Worker package typecheck | `npx tsc -p packages/registry-worker/tsconfig.json --noEmit` | Type-checks the Cloudflare Worker, R2 bindings, and SQLite `RegistryCatalogDO` against Workers runtime types in isolation from the core build. |
| Full repository & tarball check | `npm run check:full` | Runs isolation lint, typecheck, build, all unit/integration/boundary tests (including `.dev/runtime-boundaries.test.mjs`, `src/registry/` tests, and `tools/registry.mjs` CLI tests), single-tarball `npm` + `pnpm` qualification (`npm run check:package`), and `workerd` runtime smoke tests. |
| Offline Wrangler bundle check | `npm --prefix packages/registry-worker run deploy:dry-run` | Runs `wrangler deploy --dry-run` offline to prove the Worker bundle, R2 bucket binding, and SQLite `RegistryCatalogDO` class export and migration config compile cleanly with zero network access or Cloudflare account credentials. |
| Local `workerd` integration | `npm run build && npm --prefix packages/registry-worker test` | Builds core exports and executes the live Worker + R2 + SQLite `RegistryCatalogDO` locally in `workerd` against Phase D.2 `HttpReceiptStore`, `tools/registry.mjs` CLI flows, `409 Conflict` negative controls, and reverse-dependency negative controls. |

### Negative-control matrix

| Invariant | Negative Control | Expected Outcome |
| --- | --- | --- |
| Manifest & receipt integrity | Mutate 1 byte of signed `ModuleManifestV1` or receipt JSON, or replay a receipt signature as a manifest signature | Rejected fail-closed (digest mismatch / invalid signature / domain mismatch) |
| Dual receipt route parity & conflict | Upload valid receipt via `/v1/:aa/:hex.json` or `/v1/receipts/:hex`, then `PUT` divergent content or unsigned/signed state change, or mismatched `:aa`/`:hex` path | Mismatched path rejected (`400`); conflicting `PUT` returns `409 Conflict` (`ReceiptConflictError`) and leaves R2 object unchanged |
| Immutable manifest storage | Attempt to publish conflicting manifest bytes under an existing immutable digest/release slot | Returns `409 Conflict`; existing R2 manifest and catalog state remain unchanged |
| Catalog epoch CAS | Submit a catalog mutation with a stale `expectedEpoch` | `RegistryCatalogDO` aborts SQLite transaction and returns `409 Conflict` with current `epoch` |
| Reverse-dependency safety | Query over a cyclic graph, dangling/missing dependency edge, or malformed module identifier | Fails closed deterministically without infinite recursion or silent partial results |
| Registry impact planning (`owenbound.impact-plan.v1`) | Run `planRegistryImpact` / `owenbound-registry impact` with a tampered receipt, unsigned receipt under a required verify key, stale/missing receipt digest, cyclic/dangling reverse-dep graph, or missing trust policy | Never silently skips an impacted module; tampered/untrusted receipts force re-verification and graph/policy anomalies trigger fail-closed fallback with explicit reason codes |
| `src/registry/` purity | Import `node:crypto`, `node:fs`, `packages/registry-worker/`, `tools/`, or reference `fetch`/`process`/`console` in `src/registry/` | Rejected by `.dev/runtime-boundaries.mjs` and covered by `.dev/runtime-boundaries.test.mjs` |
| Core tarball exclusion | Pack `@typicalday/owenbound` and inspect tarball manifest, `files`, `exports`, `bin`, and fresh `npm`/`pnpm` consumer installs | `packages/registry-worker/` and its dependencies are absent; root `dependencies` contains only `@cfworker/json-schema` |
