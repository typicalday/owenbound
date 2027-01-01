# Verified Dynamic Modules and Structural Cloudflare Dynamic Worker Execution

Static pure-handler isolation (`owenbound-policy`) governs architecture and delegated edit scopes under trusted code review, but it is **not** a runtime security sandbox. When an application needs to load and execute a module dynamically at runtime—while preserving Owenbound's typed artifact contracts, cryptographic integrity, and zero-trust egress posture—Owenbound splits the responsibility into two `workerd`-safe layers:

1. **Cryptographic admission and unforgeable branding (`@typicalday/owenbound/dynamic` — `src/dynamic/`):** Verifies a module's Ed25519-signed `ModuleManifestV1` and SHA-256 content digests (`verifyDynamicModule`), mints an immutable `VerifiedModuleBundle` branded via a module-private `WeakMap`, and lifts verified execution into standard Owenbound steps (`createVerifiedDynamicRunner`, `defineVerifiedDynamicStep`) without modifying `src/core/`.
2. **Structural Cloudflare Dynamic Worker execution (`@typicalday/owenbound/adapters/dynamic-worker` — `src/adapters/dynamic-worker/`):** Executes verified bundles inside Cloudflare Dynamic Worker isolates using structural TypeScript bindings (zero `@cloudflare/workers-types` dependency) with fail-closed network isolation (`globalOutbound: null`).

## Architectural separation and trust boundary

```mermaid
flowchart TB
  subgraph UntrustedInput["Untrusted / External Module Bundle Input"]
    Manifest["Signed ModuleManifestV1 (Ed25519)"]
    Sources["Module Source / Entry Files"]
  end

  subgraph DynamicCore["Verified Dynamic Layer (@typicalday/owenbound/dynamic — src/dynamic/)"]
    Verify["verifyDynamicModule (Ed25519 + SHA-256 file digests)"]
    Brand["Private WeakMap Brand + Deep-Frozen VerifiedModuleBundle"]
    Runner["createVerifiedDynamicRunner (enforces WeakMap brand)"]
    StepFactory["defineVerifiedDynamicStep (returns standard Owenbound Step)"]
  end

  subgraph Adapter["Dynamic Worker Adapter (@typicalday/owenbound/adapters/dynamic-worker)"]
    Structural["Structural CF Dynamic Worker Binding (zero @cloudflare/workers-types)"]
    IsolateCfg["Isolate Admission (globalOutbound: null, AbortSignal deadline)"]
  end

  subgraph Core["Unchanged Core Engine (@typicalday/owenbound — src/core/)"]
    Engine["compileWorkflow & runWorkflow (Draft 2020-12 input/output validation)"]
  end

  subgraph Cloudflare["Cloudflare workerd Isolate Boundary"]
    DynIsolate["Dynamic Worker Isolate (globalOutbound: null — zero network egress)"]
  end

  Manifest --> Verify
  Sources --> Verify
  Verify -->|"valid Ed25519 + all SHA-256 match"| Brand
  Brand --> Runner
  Runner --> StepFactory
  StepFactory --> Engine
  Runner --> Structural
  Structural --> IsolateCfg
  IsolateCfg --> DynIsolate
```

### Why two separate packages/exports?

- **`@typicalday/owenbound/dynamic` (`src/dynamic/`)** owns cryptographic verification, unforgeable `WeakMap` branding, and Owenbound `Step` integration. It is runtime-neutral across Node.js and Cloudflare `workerd` and accepts any executor adapter implementing the verified-bundle execution interface (making unit testing and negative-control testing 100% deterministic and offline).
- **`@typicalday/owenbound/adapters/dynamic-worker` (`src/adapters/dynamic-worker/`)** owns the Cloudflare Dynamic Worker binding contract (`globalOutbound: null`, structural loader/entrypoint invocation, request/response boundary checks, and `AbortSignal` deadline enforcement). Keeping the Cloudflare binding adapter isolated under `src/adapters/dynamic-worker/` mirrors `@typicalday/owenbound/adapters/r2` and keeps platform-specific binding shapes cleanly decoupled from core verification logic.

## WeakMap-branded immutable `VerifiedModuleBundle` (`@typicalday/owenbound/dynamic`)

A core security invariant of `@typicalday/owenbound/dynamic` is that **no unverified or mutated bundle can ever reach an executor**. Structural TypeScript types alone are erased at runtime and can be forged by plain objects or modified after verification. Owenbound closes this gap using a non-exported `WeakMap` brand combined with deep immutability:

### 1. Cryptographic verification (`verifyDynamicModule`)

Before minting a `VerifiedModuleBundle`, `verifyDynamicModule` performs fail-closed validation using `@typicalday/owenbound/registry` and `@typicalday/owenbound/verification`:

1. **Manifest schema & Ed25519 signature verification:** Validates the `ModuleManifestV1` structure, recomputes its RFC 8785 + SHA-256 integrity digest, and verifies its domain-separated Ed25519 signature against the caller's explicit trusted public key set (`publicKey` / `publicKeys`, with optional `expectedKeyId`). Unsigned manifests, unknown keys, tampered manifest bytes, or cross-domain signatures fail closed.
2. **Exact file-set and SHA-256 content verification:** Checks every declared file entry in the manifest against the supplied bundle sources:
   - Recomputes the SHA-256 digest of each file's exact UTF-8/raw bytes and requires exact equality with the manifest's `sha256:<64-hex>` digest.
   - Rejects missing declared files, undeclared extra files, duplicate paths, path traversal (`..`), absolute paths, or missing entrypoints.
3. **Immutable snapshot and private `WeakMap` minting:** Copies verified manifest metadata, entrypoint identifier, and immutable source entries into freshly allocated, deep-frozen structures, registers the verified internal record in a module-private `WeakMap<VerifiedModuleBundle, VerifiedBundleRecord>` that is never exported, and returns the frozen `VerifiedModuleBundle` handle.

### 2. Unforgeable runtime admission (`createVerifiedDynamicRunner` & `defineVerifiedDynamicStep`)

- **Brand check before execution:** `createVerifiedDynamicRunner` looks up the supplied `bundle` in the private `WeakMap`. It reads the verified manifest, entrypoint, and source map strictly from the `WeakMap`'s internal immutable record—never trusting enumerable properties on the caller-provided object.
- **Forgery and clone resistance:** Any object not minted by `verifyDynamicModule`—including `{ ...bundle }`, `structuredClone(bundle)`, `Object.assign({}, bundle)`, a `Proxy`, or a hand-crafted object with identical fields—fails the `WeakMap` lookup and throws immediately before invoking the underlying executor.
- **Mutation resistance:** Deep-freezing both the returned `VerifiedModuleBundle` and the internal `WeakMap` record prevents post-verification tampering with source text, file maps, or manifest digests.
- **Seamless core step integration (`defineVerifiedDynamicStep`):** Wraps a verified bundle and runner into a standard Owenbound `Step` declaration (`id`, `inputs`, `outputs`, optional `moduleId`/`moduleRevision`, and `run`). Because `src/core/` stays untouched, `compileWorkflow` and `runWorkflow` enforce the exact same Draft 2020-12 schema validation on inputs before dispatch and on outputs returned from the dynamic isolate before publication to downstream steps.

## Structural Cloudflare Dynamic Worker adapter (`@typicalday/owenbound/adapters/dynamic-worker`)

Cloudflare Dynamic Workers allow a host Worker to load and execute isolated JavaScript module bundles at runtime through a Worker loader binding. Owenbound's adapter enforces strict structural typing and fail-closed isolation defaults:

### Structural bindings — zero `@cloudflare/workers-types`

Just like `RecordingBucket` in `@typicalday/owenbound/adapters/r2` and `R2ReceiptBucket` in `R2ReceiptStore`, `src/adapters/dynamic-worker/` declares minimal structural TypeScript interfaces for the Cloudflare Dynamic Worker loader binding and isolate entrypoint/stub rather than importing `@cloudflare/workers-types`:

- Root `package.json` `dependencies` stays locked strictly to `@cfworker/json-schema`.
- Consumers deploying on Cloudflare Workers can pass their real `env.<LOADER_BINDING>` directly without version conflicts against `@cloudflare/workers-types`.
- Offline tests and `workerd` probes can supply minimal structural test doubles that faithfully verify isolate configuration, request payloads, and `globalOutbound: null`.

### Fail-closed egress isolation (`globalOutbound: null`)

When instantiating a dynamic isolate from a verified bundle, the adapter enforces:

- **Mandatory `globalOutbound: null`:** Every Dynamic Worker isolate specification constructed by the adapter explicitly sets `globalOutbound: null`, cutting off ambient outbound internet `fetch` / socket egress from dynamically loaded step code.
- **No silent egress escalation:** Callers cannot accidentally omit `globalOutbound` or pass an unapproved outbound capability; attempting to override egress isolation fails closed.
- **Deterministic isolate identity:** Isolate cache/loader keys are derived from the verified manifest's immutable content digest (and entrypoint/compatibility settings) so different verified revisions never collide in the loader.
- **Bounded JSON invocation & cooperative cancellation:** Inputs and outputs cross the isolate boundary strictly as validated JSON payloads with explicit byte caps and `AbortSignal.timeout` / `AbortSignal.any` deadline propagation (zero `setTimeout` / `setInterval`). Non-JSON responses, malformed payloads, oversized responses, or transport failures fail closed as structured errors without leaking raw internal details across sibling workflow steps.

## Layer boundaries, exports, and offline qualification

| Concern | `@typicalday/owenbound/dynamic` (`src/dynamic/`) | `@typicalday/owenbound/adapters/dynamic-worker` (`src/adapters/dynamic-worker/`) |
| --- | --- | --- |
| Package export | `./dynamic` -> `./dist/src/dynamic/index.js` & `.d.ts` | `./adapters/dynamic-worker` -> `./dist/src/adapters/dynamic-worker/index.js` & `.d.ts` |
| `tsconfig.json` path | `"@typicalday/owenbound/dynamic": ["./src/dynamic/index.ts"]` | `"@typicalday/owenbound/adapters/dynamic-worker": ["./src/adapters/dynamic-worker/index.ts"]` |
| Published `files` entry | `dist/src/dynamic` | `dist/src/adapters/dynamic-worker` |
| Allowed imports (`.dev/runtime-boundaries.mjs`) | Relative imports within `src/dynamic/`, `src/registry/`, `src/verification/`, and `src/core/` only | Relative imports within `src/adapters/dynamic-worker/`, `src/dynamic/`, `src/verification/`, and `src/core/` (plus byte-budget/recording utilities if needed); zero third-party or `node:*` imports |
| Forbidden APIs | Zero `node:*`, zero third-party packages, zero `fetch`, `XMLHttpRequest`, `WebSocket`, `process`, `console`, `setTimeout`, `setInterval`, `eval`, `Function`, dynamic `import()` | Zero `node:*`, zero `@cloudflare/workers-types`, zero global `fetch` (calls occur strictly on the injected structural binding stub), zero `process`, `console`, `setTimeout`, `setInterval`, `eval`, `Function` |
| Lower-layer protection | `src/core/`, `src/recording/`, `src/verification/`, `src/registry/`, and `src/rollout/` cannot import from `src/dynamic/` or `src/adapters/dynamic-worker/` | Same strict upward-only dependency DAG enforced by `npm run lint:isolation` |
| Offline qualification | Verified offline in `npm run check:full` across Node.js unit/negative-control suites, `.dev/runtime-boundaries.test.mjs`, single-tarball packaging (`.dev/check-package.mjs`), and `workerd` probes | Exercised in `npm run check:full` and `workerd` probes with structural loader bindings asserting `globalOutbound: null`, brand enforcement, and end-to-end `defineVerifiedDynamicStep` execution |

## Negative-control matrix

| Invariant | Negative Control | Expected Outcome |
| --- | --- | --- |
| WeakMap brand unforgeability | Pass a hand-crafted plain object, `{ ...verifiedBundle }`, or `structuredClone(verifiedBundle)` into `createVerifiedDynamicRunner` / `defineVerifiedDynamicStep` | Rejected fail-closed before executor invocation |
| Post-verification immutability | Attempt to mutate properties, source strings, or manifest fields on a returned `VerifiedModuleBundle` | Fails under strict mode (`TypeError`) and cannot alter private `WeakMap` state |
| Ed25519 manifest integrity | Supply an unsigned manifest, wrong Ed25519 public key, unknown `keyId`, or 1-byte tampered manifest to `verifyDynamicModule` | Rejected fail-closed; no `VerifiedModuleBundle` is minted |
| SHA-256 source integrity | Mutate 1 byte of a module source file, omit a declared file, include an undeclared extra file, or supply a `..` traversal path | Rejected fail-closed; no `VerifiedModuleBundle` is minted |
| `globalOutbound: null` egress lock | Inspect isolate loader options emitted by `@typicalday/owenbound/adapters/dynamic-worker` or attempt to supply an unsafe outbound override | Loader specification strictly enforces `globalOutbound: null`; unsafe overrides fail closed |
| Output schema enforcement | Dynamic isolate returns a JSON value violating the step's declared Draft 2020-12 output schema | Rejected by `runWorkflow` at the unchanged `src/core/` validation boundary |
| Zero `@cloudflare/workers-types` & boundary purity | Inspect root `package.json` `dependencies`, packed `.tgz` contents, and run `npm run lint:isolation` | Only `@cfworker/json-schema` is in `dependencies`; zero Node built-ins, `eval`, `Function`, `setTimeout`, or global `fetch` leaks in `src/dynamic/` or `src/adapters/dynamic-worker/` |
