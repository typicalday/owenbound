# `@typicalday/owenbound-registry-worker`

Private, workspace-only reference Cloudflare Worker implementing Owenbound's split-plane registry service:

- **Immutable R2 object plane (`REGISTRY_BUCKET`):**
  - Verification receipts via `R2ReceiptStore` from `@typicalday/owenbound/verification` at `v1/<aa>/<hex>.json`, served on both:
    - `GET / HEAD / PUT /v1/:aa/:hex.json` (Phase D.2 `HttpReceiptStore` contract)
    - `GET / HEAD / PUT /v1/receipts/:hex` (canonical alias)
  - Module manifests (`owenbound.module-manifest.v1`) stored write-once at `manifests/v1/<aa>/<hex>.json` via conditional `If-None-Match: *` puts (`GET / PUT /v1/manifests/:hex`).
- **Mutable catalog index plane (`REGISTRY_CATALOG` / `RegistryCatalogDO`):**
  - SQLite-backed Durable Object maintaining `catalog_meta` (monotonic CAS `epoch`), `manifests` (write-once `(module_id, module_revision)` pointers), and `reverse_edges` (dependency index).
  - `GET /v1/reverse-deps?moduleId=<id>[&moduleRevision=<rev>]` resolves transitive reverse dependencies with cycle protection and cryptographically verifies every referenced R2 manifest blob before returning `owenbound.reverse-deps.v1` (failing closed with `502` on missing, tampered, unverified, or stale R2 blobs and `409` on dependency cycles).

## Security invariants

1. **Zero Node.js or Cloudflare SDK dependencies:** Worker sources (`src/*.ts`) use minimal structural types and import only `@typicalday/owenbound/verification`.
2. **Fail-closed Ed25519 verification:** Receipts (`owenbound.verification-receipt.v1\n<digest>`) and manifests (`owenbound.module-manifest.v1\n<digest>`) require valid Ed25519 signatures against `TRUSTED_PUBLIC_KEYS_JSON` unless unsigned dev opt-in is explicitly configured.
3. **Immutability and CAS:** Conflicting receipt puts, conflicting manifest puts for an existing `(moduleId, moduleRevision)`, or mismatched `X-Catalog-Expected-Epoch` values fail closed with `409 Conflict`.
4. **Excluded from core tarball:** This package is private (`"private": true`), self-contained (own `package.json`, `package-lock.json`, and `tsconfig.json`), and not published inside `@typicalday/owenbound`.

## Offline verification

```bash
npm --prefix packages/registry-worker ci --ignore-scripts
npx tsc -p packages/registry-worker/tsconfig.json --noEmit
npm --prefix packages/registry-worker run deploy:dry-run
npm run build && npm --prefix packages/registry-worker test
npm run lint:isolation
```
