# Persistent Content-Addressed Verification Receipts

Owenflow supports **content-addressed verification receipts** so passing verification suites can be reused safely across commits and branches whenever every input that could affect a suite's verdict is provably identical. Receipts never weaken static isolation checks, never trust dirty working trees, and fail closed on any schema, digest, signature, filesystem, or closure anomaly.

## Layered architecture

Verification receipts follow Owenflow's strict pure-core vs. trusted-host separation:

```mermaid
flowchart TB
    subgraph Core["Portable Pure Core (src/verification/) — Node & workerd"]
        Identity["identity.ts — owenflow.verification-identity.v1 & RFC 8785 SHA-256"]
        Receipt["receipt.ts — owenflow.verification-receipt.v1 & Ed25519 verify"]
        Store["store.ts — ReceiptStore, MemoryReceiptStore, WebCrypto adapter"]
        Index["index.ts — @typicalday/owenflow/verification exports"]
    end

    subgraph Tooling["Trusted Node CLI & Local Store (tools/*.mjs)"]
        LocalStore["receipt-store.mjs — node:crypto & 0o700/0o600 atomic store"]
        Closure["receipt-closure.mjs — per-subject AST closure & dirty guards"]
        Select["check-selection.mjs — additive plan.receipts & execution"]
        CLI["check.mjs — owenflow-check CLI flags"]
    end

    Identity --> Receipt
    Receipt --> Store
    Store --> Index
    LocalStore --> Index
    Closure --> LocalStore
    Select --> Closure
    Select --> LocalStore
    CLI --> Select
```

| Layer | Modules | Runtime Target | Responsibility |
| --- | --- | --- | --- |
| Pure core | `src/verification/{identity,receipt,store,index}.ts` | Node.js, `workerd` | Versioned v1 schemas, RFC 8785 canonical JSON digesting, fail-closed Ed25519 verification, `ReceiptStore` / `ReceiptCrypto` contracts, `MemoryReceiptStore`, WebCrypto adapter. Zero `node:*` imports. |
| Local store & crypto | `tools/receipt-store.mjs` | Node.js (trusted verification env) | `node:crypto` SHA-256 and Ed25519 key loading/signing/verification, and `FileReceiptStore` with `0o700`/`0o600` atomic hard-link writes and immutable `EEXIST` checks. |
| Subject closure | `tools/receipt-closure.mjs` | Node.js (trusted verification env) | Per-subject TypeScript AST import and `new URL(..., import.meta.url)` closure over handlers, helpers, contracts, declarations, tests, fixtures, policy, configs, lockfiles, and runtime, plus Git dirty/untracked/symlink guards. |
| CLI & planner | `tools/check-selection.mjs`, `tools/check.mjs` | Node.js (trusted verification env) | Opt-in receipt CLI flags, additive `plan.receipts` inside `owenflow.verification-plan.v1`, mandatory lint-first ordering, and post-run cleanliness re-verification before receipt persistence. |

## Identity and receipt schemas

### `owenflow.verification-identity.v1`

An identity captures every input that can affect a verification suite's verdict:

- `schema`: `"owenflow.verification-identity.v1"`
- `subject`: `{ kind: "unit" | "acceptance" | "integration", suite, owner?, workflows? }`
- `files`: strictly sorted, deduplicated list of `{ path, role, digest }` entries using `sha256:<64-hex>` digests over raw file bytes
- `runtime`: `{ node, platform, arch, owenflowVersion, owenflowDigest?, runnerArgs }`
- `policyDigest`: `sha256:<64-hex>` digest of `.owenflow-policy.json`
- `toolVersion`: version of the verification tool

`identityDigest` is computed as `sha256:` followed by the lowercase hex SHA-256 of the UTF-8 bytes of `canonicalJson(identity)` (RFC 8785 JSON Canonicalization Scheme).

### `owenflow.verification-receipt.v1`

A receipt binds an identity digest, its full identity document, a passing verdict, provenance, an integrity digest, and an optional Ed25519 signature:

- `schema`: `"owenflow.verification-receipt.v1"`
- `identityDigest`: `sha256:<64-hex>` (must match recomputed `computeIdentityDigest(identity)`)
- `identity`: validated `owenflow.verification-identity.v1`
- `verdict`: `{ status: "passed", exitCode: 0, durationMs, testsRun? }` (only passing verdicts are valid receipts)
- `provenance`: `{ recordedAt, commit, tool, toolVersion }`
- `integrity`: `{ canonicalization: "rfc8785", algorithm: "sha256", digest }` where `digest` is the SHA-256 of the RFC 8785 canonical JSON of `{ schema, identityDigest, identity, verdict, provenance }`
- `signature` (optional): `{ algorithm: "ed25519", keyId, value }` where `value` is an 86-character unpadded base64url encoding of the 64-byte Ed25519 signature

### Domain-separated Ed25519 signing

Ed25519 signatures are computed over the exact UTF-8 message:

```text
owenflow.verification-receipt.v1\n<integrity.digest>
```

For example:

```text
owenflow.verification-receipt.v1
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

For each enrolled suite in `.owenflow-policy.json`, Owenflow computes an independent closure:

- **Unit suites** seed from the unit test file, its `unitSupport` files, the owning step handler, its `private` helper modules, and its `contract` declaration.
- **Acceptance and integration suites** seed from the suite file, all workflows registering that suite, and all scheduled step handlers, private helpers, and contracts.
- **Static AST traversal** follows all static `import` / `export ... from` / `import type` / static `import()` / static `require()` edges and `new URL('./...', import.meta.url)` file and directory-prefix references (such as CLI entry points and JSON fixture folders). Dynamic non-literal imports, syntax errors, triple-slash references, unresolved relative imports, and symlinks fail closed.
- **Shared configuration & runtime inputs** always include `.owenflow-policy.json`, `package.json`, `tsconfig*.json` / `jsconfig.json`, opaque bundler configs, and lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `npm-shrinkwrap.json`, `.npmrc`, `yarn.lock`, `bun.lock`, `bun.lockb`) walking up to the Git checkout root, plus Node version/platform/arch, test runner arguments, and `@typicalday/owenflow` version and content digest.
- **Fail-closed dirty/untracked guard:** Any staged, unstaged, untracked, hidden (`assume-unchanged` / `skip-worktree`), or unmerged path affecting a subject's closure, directories, scanned fixture folders, or ancestor configs/lockfiles marks the subject dirty and forces a receipt miss (`dirty-subject`)—even if uncommitted bytes match an earlier cached receipt. Dirty subjects also never persist new receipts.

## CLI flags and additive `plan.receipts`

`owenflow-check` keeps its existing default behavior and `owenflow.verification-plan.v1` output unchanged unless receipt flags are supplied:

```bash
# Write signed receipts after passing verification
owenflow-check --full --base main \
  --receipt-store ~/.cache/owenflow-receipts \
  --write-receipts --sign-key ./keys/ci-sign.pem

# Reuse verified signed receipts across commits
owenflow-check --full --base main \
  --receipt-store ~/.cache/owenflow-receipts \
  --use-receipts --verify-key ./keys/ci-verify.pem

# Inspect receipt hits/misses in machine-readable plan JSON
owenflow-check --plan --json --full --base main \
  --receipt-store ~/.cache/owenflow-receipts \
  --use-receipts --verify-key ./keys/ci-verify.pem
```

Flag rules:

- `--use-receipts` and `--write-receipts` both require `--receipt-store <dir>`.
- `--verify-key <pub.pem>` requires `--use-receipts` and `--receipt-store <dir>`, and enforces signature verification (unsigned receipts fail closed with `missing-signature`).
- `--sign-key <priv.pem>` requires `--write-receipts` and `--receipt-store <dir>`.
- Application isolation lint (`owenflow-policy lint`) always runs first; if lint fails, zero receipts are reused (`lint-failed`) and no receipts are written.
- When receipt options are active under `--plan --json`, `owenflow.verification-plan.v1` includes an additive `receipts` object reporting `enabled`, `store`, `useReceipts`, `writeReceipts`, `requireSignature`, `verifyKeyId`, `summary` (`checked`, `reused`, `toRun`, `ineligible`), `reused`, and `misses`.

## Negative-control matrix

Every invariant is covered by executable unit, integration, packaging, and benchmark negative controls (`test/verification-receipts.test.ts`, `.dev/receipt-store.test.mjs`, `.dev/check-receipts.test.mjs`, `.dev/check-package.mjs`, and `.dev/bench-receipt-reuse.mjs`):

| Invariant | Negative Control | Expected Outcome |
| --- | --- | --- |
| Payload integrity | Modify 1 byte of stored receipt JSON | Rejected with `receipt-digest-mismatch` |
| Signature integrity | Flip 1 bit/char of Ed25519 signature or omit domain prefix | Rejected with `invalid-signature` |
| Mandatory signing | Present unsigned receipt when `--verify-key` is supplied | Rejected with `missing-signature` |
| Key binding | Verify receipt with a different Ed25519 public key | Rejected with `invalid-signature` |
| Store immutability | Write signed receipt over existing unsigned receipt for same `identityDigest` | Rejected with `ReceiptConflictError`; file unchanged |
| Closure sensitivity | Edit 1 byte of handler, helper, contract, fixture, policy, or config | `identityDigest` changes -> `not-found` miss |
| Dirty working tree | Uncommitted edit (even matching an older cached receipt's bytes) or untracked file in subject directory | Forced miss with `dirty-subject`; write skipped |
| Mandatory lint | Introduce forbidden ambient global in step handler | Lint fails (exit `1`), zero receipts reused (`lint-failed`) |
| Symlink safety | Replace receipt, store dir, key file, or closure source with symlink | Fails closed (`unsafe-path` / `closure-error`) |
| `workerd` portability | Bundle `@typicalday/owenflow/verification` from single `.tgz` and run Ed25519 sign/verify + tamper control in `workerd` | Passes with zero `node:*` imports |
