# Persistent Content-Addressed Verification Receipts

Owenbound supports **content-addressed verification receipts** so passing verification suites can be reused safely across commits and branches whenever every input that could affect a suite's verdict is provably identical. Receipts never weaken static isolation checks, never trust dirty working trees, and fail closed on any schema, digest, signature, filesystem, or closure anomaly.

## Layered architecture

Verification receipts follow Owenbound's strict pure-core vs. trusted-host separation:

```mermaid
flowchart TB
  subgraph Core["Portable Pure Core (src/verification/) — Node & workerd"]
    Canonical["canonical-json.ts — RFC 8785 canonicalJson & canonicalDigest (SHA-256)"]
    Identity["identity.ts — owenbound.verification-identity.v1 & RFC 8785 SHA-256"]
    Receipt["receipt.ts — owenbound.verification-receipt.v1 & Ed25519 verify"]
    Store["store.ts — ReceiptStore, RemoteReceiptTrustPolicy, MemoryReceiptStore, WebCrypto"]
    HttpStore["http-store.ts — HttpReceiptStore (scoped fetch allowlist)"]
    R2Store["r2-store.ts — structural R2ReceiptStore (zero SDK)"]
    CompositeStore["composite-store.ts — CompositeReceiptStore (read/write-through)"]
    Index["index.ts — @typicalday/owenbound/verification exports"]
  end

  subgraph Tooling["Trusted Node CLI & Local Store (tools/*.mjs)"]
    LocalStore["receipt-store.mjs — node:crypto, 0o700/0o600 FileReceiptStore & remote/composite wiring"]
    Closure["receipt-closure.mjs — per-subject AST closure, --app scope & dirty guards"]
    Select["check-selection.mjs — resolveCheckScope, additive plan.receipts & execution"]
    CLI["check.mjs — owenbound-check CLI flags (--app, remote & local stores)"]
  end

  Canonical --> Identity
  Identity --> Receipt
  Receipt --> Store
  Store --> HttpStore
  Store --> R2Store
  Store --> CompositeStore
  HttpStore --> Index
  R2Store --> Index
  CompositeStore --> Index
  LocalStore --> Index
  Closure --> LocalStore
  Select --> Closure
  Select --> LocalStore
  CLI --> Select
```

| Layer | Modules | Runtime Target | Responsibility |
| --- | --- | --- | --- |
| Pure core & portable stores | `src/verification/{canonical-json,identity,receipt,store,http-store,r2-store,composite-store,index}.ts` | Node.js, `workerd` | Versioned v1 schemas, RFC 8785 `canonicalJson` and shared `canonicalDigest` (SHA-256), fail-closed Ed25519 verification, `ReceiptStore` / `ReceiptCrypto` / `RemoteReceiptTrustPolicy` contracts, `MemoryReceiptStore`, `HttpReceiptStore`, structural `R2ReceiptStore`, `CompositeReceiptStore`, and WebCrypto adapter. Zero `node:*` imports; `fetch` allowlist in `.dev/runtime-boundaries.mjs` is scoped solely to `src/verification/http-store.ts`. |
| Local & configured stores | `tools/receipt-store.mjs` | Node.js (trusted verification env) | `node:crypto` SHA-256 and Ed25519 key loading/signing/verification, `FileReceiptStore` with `0o700`/`0o600` atomic hard-link writes and immutable `EEXIST` checks, and `createConfiguredReceiptStore` / `readRemoteAuthHeaderFromEnv` for local, remote, and composite CLI wiring. |
| Subject closure | `tools/receipt-closure.mjs` | Node.js (trusted verification env) | Per-subject TypeScript AST import and `new URL(..., import.meta.url)` closure over handlers, helpers, contracts, declarations, tests, fixtures, policy, configs, lockfiles, and runtime across standalone and `--app <root-rel>` monorepo scopes, plus Git dirty/untracked/symlink guards. |
| CLI & planner | `tools/check-selection.mjs`, `tools/check.mjs` | Node.js (trusted verification env) | `--app <root-rel>` scoping via `resolveCheckScope` (reusing `tools/step-scope.mjs`), opt-in local/remote/composite receipt CLI flags, additive sanitized `plan.receipts` inside `owenbound.verification-plan.v1`, mandatory lint-first ordering, and post-run cleanliness re-verification before receipt persistence. |

## Identity and receipt schemas

### `owenbound.verification-identity.v1`

An identity captures every input that can affect a verification suite's verdict:

- `schema`: `"owenbound.verification-identity.v1"`
- `subject`: `{ kind: "unit" | "acceptance" | "integration", suite, owner?, workflows? }`
- `files`: strictly sorted, deduplicated list of `{ path, role, digest }` entries using `sha256:<64-hex>` digests over raw file bytes
- `runtime`: `{ node, platform, arch, owenboundVersion, owenboundDigest?, runnerArgs }`
- `policyDigest`: `sha256:<64-hex>` digest of `.owenbound-policy.json`
- `toolVersion`: version of the verification tool

`identityDigest` is computed as `sha256:` followed by the lowercase hex SHA-256 of the UTF-8 bytes of `canonicalJson(identity)` (RFC 8785 JSON Canonicalization Scheme). `@typicalday/owenbound/verification` also exports this shared RFC 8785 + SHA-256 primitive directly as `canonicalDigest`, which is reused identically across progressive rollout cohort sampling and output comparison ([Progressive Step Rollout](./progressive-rollout.md)), dynamic module verification ([Verified Dynamic Modules](./verified-dynamic-execution.md)), and cross-module registry impact planning (`planRegistryImpact` / `owenbound-registry impact` -> `owenbound.impact-plan.v1` in [Split-Plane Module Registry](./module-registry.md)).

### `owenbound.verification-receipt.v1`

A receipt binds an identity digest, its full identity document, a passing verdict, provenance, an integrity digest, and an optional Ed25519 signature:

- `schema`: `"owenbound.verification-receipt.v1"`
- `identityDigest`: `sha256:<64-hex>` (must match recomputed `computeIdentityDigest(identity)`)
- `identity`: validated `owenbound.verification-identity.v1`
- `verdict`: `{ status: "passed", exitCode: 0, durationMs, testsRun? }` (only passing verdicts are valid receipts)
- `provenance`: `{ recordedAt, commit, tool, toolVersion }`
- `integrity`: `{ canonicalization: "rfc8785", algorithm: "sha256", digest }` where `digest` is the SHA-256 of the RFC 8785 canonical JSON of `{ schema, identityDigest, identity, verdict, provenance }`
- `signature` (optional): `{ algorithm: "ed25519", keyId, value }` where `value` is an 86-character unpadded base64url encoding of the 64-byte Ed25519 signature

### Domain-separated Ed25519 signing

Ed25519 signatures are computed over the exact UTF-8 message:

```text
owenbound.verification-receipt.v1\n<integrity.digest>
```

For example:

```text
owenbound.verification-receipt.v1
sha256:0123...abcd
```

Verification fails closed on any schema violation, unknown property, `identityDigest` mismatch, `expectedIdentityDigest` mismatch, `integrity.digest` mismatch, non-passing verdict, missing signature when verification is required, unknown `keyId`, or invalid signature bytes.

## Content-addressed local store (`tools/receipt-store.mjs`)

`FileReceiptStore` stores receipts in a sharded directory layout:

```text
<storeDir>/v1/<aa>/<identityHex>.json
```

where `<identityHex>` is the 64-character lowercase hex portion of `identityDigest` and `<aa>` is its first two hex characters.

Storage invariants:

1. **Private permissions:** Store directories (`<storeDir>`, `v1`, `v1/<aa>`) are created with mode `0o700`; receipt files are written with mode `0o600`.
2. **Symlink refusal:** Every directory component, receipt file, and PEM key file is checked with `lstat` and opened with `O_NOFOLLOW`. Symlinks and non-regular files fail closed.
3. **Atomic hard-link writes:** Receipts are serialized canonically to a unique temporary file (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0o600`), synced (`fsync`), atomically linked to `<identityHex>.json` via `linkSync`, and the temporary path is always unlinked.
4. **Immutable `EEXIST` verification:** If `<identityHex>.json` already exists, the store never unlinks or overwrites it. Instead, it reads and verifies the existing file:
   - If the existing receipt is valid and has the exact same `integrity.digest` and signature state, `put` returns `{ status: "existing" }`.
   - If the existing receipt is corrupt, has a different `integrity.digest`, or differs in signature state (including an unsigned-to-signed or signed-to-unsigned transition), `put` throws `ReceiptConflictError` and leaves the existing file untouched.

## Per-subject AST closure and dirty guards (`tools/receipt-closure.mjs`)

For each enrolled suite in `.owenbound-policy.json`, Owenbound computes an independent closure:

- **Unit suites** seed from the unit test file, its `unitSupport` files, the owning step handler, its `private` helper modules, and its `contract` declaration.
- **Acceptance and integration suites** seed from the suite file, all workflows registering that suite, and all scheduled step handlers, private helpers, and contracts.
- **Static AST traversal** follows all static `import` / `export ... from` / `import type` / static `import()` / static `require()` edges and `new URL('./...', import.meta.url)` file and directory-prefix references (such as CLI entry points and JSON fixture folders). Dynamic non-literal imports, syntax errors, triple-slash references, unresolved relative imports, and symlinks fail closed.
- **Shared configuration & runtime inputs** always include `.owenbound-policy.json`, `package.json`, `tsconfig*.json` / `jsconfig.json`, opaque bundler configs, and lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `npm-shrinkwrap.json`, `.npmrc`, `yarn.lock`, `bun.lock`, `bun.lockb`) walking up to the Git checkout root, plus Node version/platform/arch, test runner arguments, and `@typicalday/owenbound` version and content digest.
- **Fail-closed dirty/untracked guard:** Any staged, unstaged, untracked, hidden (`assume-unchanged` / `skip-worktree`), or unmerged path affecting a subject's closure, directories, scanned fixture folders, or ancestor configs/lockfiles marks the subject dirty and forces a receipt miss (`dirty-subject`)—even if uncommitted bytes match an earlier cached receipt. Dirty subjects also never persist new receipts.

## Portable remote and composite stores (`src/verification/{http-store,r2-store,composite-store}.ts`)

Remote and composite stores share the exact `v1/<aa>/<identityHex>.json` object key layout and run identically in Node.js and Cloudflare `workerd` with zero new runtime dependencies:

1. **Mandatory `RemoteReceiptTrustPolicy`:** Every remote/composite store constructor (`HttpReceiptStore`, `R2ReceiptStore`, `CompositeReceiptStore`) requires an explicit `trust` policy: either Ed25519 verification keys (`{ publicKey }` or `{ publicKeys }`, with optional `expectedKeyId`) or an explicit `{ allowUnsigned: true }` opt-in. Combining `allowUnsigned: true` with keys or omitting `trust` fails closed with `TypeError`.
2. **`HttpReceiptStore` (`src/verification/http-store.ts`):** The sole module under `src/` allowlisted to reference Web `fetch` in `.dev/runtime-boundaries.mjs`. Enforces:
   - `https://` URLs (or `http://` restricted strictly to loopback hosts `localhost`, `127.0.0.1`, `[::1]`), rejecting embedded credentials, query strings, and fragments.
   - `redirect: 'error'` on every request (plus explicit rejection of any `3xx` / redirected response).
   - Request timeouts via `AbortSignal.timeout(timeoutMs)` (no `setTimeout`).
   - Streaming UTF-8 byte cap (`maxBytes`, default 1 MiB) checked on both `Content-Length` and chunked `ReadableStream` reads.
   - Conditional `PUT` with `If-None-Match: *` and immutable `409`/`412` conflict verification via `receiptsEquivalentForPut`.
   - `Authorization` header values passed only in memory and never logged, serialized, or echoed in errors.
3. **Structural `R2ReceiptStore` (`src/verification/r2-store.ts`):** Accepts any structural `R2ReceiptBucket` (`get`, `put`, optional `head`) with zero SDK dependencies, optional clean relative key prefix, streaming/metadata `maxBytes` cap, and conditional `onlyIf: new Headers({ 'If-None-Match': '*' })` immutability checks.
4. **`CompositeReceiptStore` (`src/verification/composite-store.ts`):** Composes a local cache with a remote store:
   - **Local-first, trust-checked read-through:** Serves valid hits directly from `local` with zero remote traffic; on local `not-found`, reads from `remote`, verifies schema, digest, and `RemoteReceiptTrustPolicy` before backfilling `local` (untrusted or tampered remote receipts never poison `local`).
   - **Remote-first write-through:** Writes to `remote` first and only writes to `local` after `remote.put` succeeds, preventing silent local-only divergence on remote failures.

## CLI flags, `--app <root-rel>` scope, and additive `plan.receipts`

`owenbound-check` keeps its existing default behavior and `owenbound.verification-plan.v1` output unchanged unless receipt flags are supplied:

```bash
# Write signed receipts to a remote store (with auth header in env var) for a nested monorepo app
owenbound-check --app apps/starter --full --base main \
  --remote-receipt-store https://receipts.example.test/cache \
  --remote-receipt-auth-env OWENBOUND_RECEIPT_AUTH \
  --write-receipts --sign-key ./keys/ci-sign.pem

# Reuse verified signed receipts through a local + remote composite cache
owenbound-check --app apps/starter --full --base main \
  --receipt-store ~/.cache/owenbound-receipts \
  --remote-receipt-store https://receipts.example.test/cache \
  --remote-receipt-auth-env OWENBOUND_RECEIPT_AUTH \
  --use-receipts --verify-key ./keys/ci-verify.pem

# Inspect sanitized receipt hits/misses in machine-readable plan JSON
owenbound-check --app apps/starter --plan --json --full --base main \
  --receipt-store ~/.cache/owenbound-receipts \
  --remote-receipt-store https://receipts.example.test/cache \
  --use-receipts --verify-key ./keys/ci-verify.pem
```

Flag rules:

- `--app <root-rel>` resolves the nested application root via `resolveCheckScope` (reusing `tools/step-scope.mjs`), requiring the repository checkout root as cwd and rejecting traversal, symlinks, non-directories, or duplicate `--app` flags. Out-of-app changes still fail closed to `full` verification while nested subject closures hash ancestor configs/lockfiles up to the Git checkout root.
- `--use-receipts` and `--write-receipts` each require `--receipt-store <dir>` and/or `--remote-receipt-store <url>`.
- `--verify-key <pub.pem>` requires `--use-receipts` and a store, and enforces signature verification (unsigned receipts fail closed with `missing-signature`).
- `--sign-key <priv.pem>` requires `--write-receipts` and a store.
- `--remote-receipt-store <url>` requires an explicit trust policy: `--verify-key <pub.pem>` (with `--use-receipts`), `--sign-key <priv.pem>` (for write-only publishing), or explicit `--allow-unsigned-remote` (which cannot be combined with `--verify-key`).
- `--remote-receipt-auth-env <ENV_NAME>` requires `--remote-receipt-store <url>`, validates a strict environment variable name, reads the full `Authorization` header value from `process.env[ENV_NAME]`, and never logs or serializes the secret.
- Application isolation lint (`owenbound-policy lint [--app <root-rel>]`) always runs first; if lint fails, zero receipts are reused (`lint-failed`) and no receipts are written.
- When receipt options are active under `--plan --json`, `owenbound.verification-plan.v1` includes an additive sanitized `receipts` object reporting `enabled`, `storeKind` (`"local" | "remote" | "composite"`), `store`, `remote` (sanitized base URL without credentials/query/fragment), `allowUnsignedRemote`, `useReceipts`, `writeReceipts`, `requireSignature`, `verifyKeyId`, `summary` (`checked`, `reused`, `toRun`, `ineligible`), `reused`, and `misses`.

## Negative-control matrix

Every invariant is covered by executable unit, integration, packaging, and benchmark negative controls (`test/verification-receipts.test.ts`, `.dev/receipt-store.test.mjs`, `.dev/check-receipts.test.mjs`, `.dev/check-selection.test.mjs`, `.dev/runtime-boundaries.test.mjs`, `.dev/check-package.mjs`, and `.dev/bench-receipt-reuse.mjs`):

| Invariant | Negative Control | Expected Outcome |
| --- | --- | --- |
| Payload integrity | Modify 1 byte of stored local or remote receipt JSON | Rejected with `receipt-digest-mismatch` |
| Signature integrity | Flip 1 bit/char of Ed25519 signature or omit domain prefix | Rejected with `invalid-signature` |
| Mandatory signing & trust policy | Construct remote store without `trust`, or use `--remote-receipt-store` without `--verify-key`/`--allow-unsigned-remote`, or present unsigned receipt when key is required | Fails closed (`TypeError`, CLI exit `1`, or `missing-signature`) |
| Key binding | Verify receipt with a different Ed25519 public key | Rejected with `invalid-signature` |
| Store immutability | Write signed receipt over existing unsigned receipt (local, HTTP `412`, or R2 conditional put) | Rejected with `ReceiptConflictError`; existing entry unchanged |
| Remote transport hardening | Non-HTTPS non-localhost URL, embedded credentials, HTTP `302` redirect, timeout, HTTP `503`, or streaming response > `maxBytes` | Fails closed (`TypeError` / `ReceiptTransportError` / `remote-*` miss) |
| Composite cache safety | Tampered/untrusted remote receipt on read-through, or failing remote `put` on write-through | Local store remains completely untouched (zero cache poisoning or local-only divergence) |
| Auth secret hygiene | Supply `--remote-receipt-auth-env` with secret token or invalid var name; trigger 5xx/error/`--plan --json` | Secret value never appears in `plan.receipts`, stdout, stderr, or errors |
| Nested `--app` isolation | Traversal/symlink/duplicate `--app`, non-root cwd, sibling app change, or root `tsconfig.json`/`pnpm-workspace.yaml` edit | Unsafe `--app` exits `1`; out-of-app changes fail closed to `full`; root config edits invalidate nested receipts |
| Closure sensitivity | Edit 1 byte of handler, helper, contract, fixture, policy, or config | `identityDigest` changes -> `not-found` miss |
| Dirty working tree | Uncommitted edit (even matching an older cached receipt's bytes) or untracked file in subject directory | Forced miss with `dirty-subject`; write skipped |
| Mandatory lint | Introduce forbidden ambient global in step handler | Lint fails (exit `1`), zero receipts reused (`lint-failed`) |
| Symlink safety | Replace receipt, store dir, key file, `--app` dir, or closure source with symlink | Fails closed (`unsafe-path` / `closure-error` / CLI exit `1`) |
| `workerd` portability | Bundle `@typicalday/owenbound/verification` from single `.tgz` and exercise `HttpReceiptStore`, structural `R2ReceiptStore`, `CompositeReceiptStore`, Ed25519 sign/verify, and tamper controls in `workerd` | Passes with zero `node:*` imports (`fetch` allowlisted solely to `http-store.ts`) |
