# Retrieve the tested package

The **Checks** workflow verifies the checkout SHA before it packs. The package check packs the core package once, uses that tarball for the isolated runtime, TypeScript, policy, and create-order checks, and retains the same bytes after those checks pass. The artifact contains the `.tgz` and its `SHA256SUMS` file.

Full verification packs the optional inspector separately, installs it alongside the core tarball in a disposable consumer, and exercises the installed CLI and filesystem adapter. The release artifact and npm promotion workflow cover the core package only. Use the workspace inspector from this checkout. Publishing the inspector requires a separate release decision and promotion of its verified bytes.

The artifact name includes the verification mode. A selective run demonstrates the suites listed for that change. Release promotion requires a full run on the intended merged commit on `main`. PR and merge-group artifacts are for review only.

1. Locate the full **Checks** run for the approved commit on `main`. If the ordinary push ran selectively, dispatch **Checks** on that commit's current `main` ref with the full option and confirm the run used the intended SHA. Check the package and Workerd jobs.
2. Retrieve `owenbound-tested-package-<event>-<full-commit-sha>-<run-attempt>-full`. Verify its event, ref, SHA and attempt against GitHub. Inspect the verification record alongside the tarball and `SHA256SUMS`.
3. In the extracted directory, run `sha256sum -c SHA256SUMS` on Linux or `shasum -a 256 -c SHA256SUMS` on macOS. Compare the reported digest with the package check log. Promote those exact bytes through the separately approved release process.

The npm promotion workflow accepts one earlier artifact without the verification record or the `-full` suffix. It matches Checks run `47564318983`, attempt `1`, the main commit `03129dc69a97d7ba711b26fe69be9105d8e81287`, version `0.1.0-rc.3`, and SHA-256 `7de205ef8e80a1cc681ddf947f0ab8c24d33c35cf2ee73c370d1649b3548b9e6`. The workflow still requires the successful package and Workerd jobs and verifies the original tarball.

The checksum covers the npm `.tgz` rather than the GitHub wrapper ZIP. Use the artifact from the verified run if a separate build has a different compressed hash. Node's gzip implementation can produce different compressed bytes for identical package contents.

During local verification, `npm run check:package` uses disposable files as usual. To retain its tested package, run `npm run check:package -- --retain /path/to/new-directory` from the checkout. The destination must not already exist. The check creates it only after the consumer gates pass. Artifact retention does not sign or publish a package to a registry.

## Verify build provenance

Full **Checks** runs on `main` (`push` or `workflow_dispatch`) run the `attest-package` job after `checks` and `workerd-smoke` pass. That job downloads the verified `owenbound-tested-package` artifact, checks `SHA256SUMS` with `sha256sum --check --strict`, and publishes a GitHub Artifact Attestation (SLSA build provenance) for the `.tgz` tarball.

After extracting the artifact locally, verify its build provenance with the GitHub CLI:

```sh
gh attestation verify ./typicalday-owenbound-0.1.0-rc.4.tgz \
  --repo typicalday/owenbound \
  --signer-workflow typicalday/owenbound/.github/workflows/checks.yml
```

Confirm that the attested source ref is `refs/heads/main`, the commit SHA matches the approved `main` commit, and the tarball matches `SHA256SUMS`.

## Promote an RC through GitHub Actions

Confirm the release contribution has genuine signature coverage under the [Owenbound CLA](../CONTRIBUTING.md) before merge. A skipped CLA check does not demonstrate coverage. Enable publication only after the release decision approves the exact version and tarball SHA-256.

1. In GitHub, protect the `npm-next` environment. Restrict deployments to the `main` branch.
2. On the npm package settings page, add a [GitHub Actions trusted publisher](https://docs.npmjs.com/trusted-publishers/) for organization `typicalday`, repository `owenbound`, workflow file `npm-publish.yml`, and environment `npm-next`. Enable direct `npm publish`. The package must already exist before this configuration can be added. Complete the first OIDC publish within npm’s configuration validation window.
3. In GitHub Actions, dispatch **Publish npm release candidate** from `main`. Enter the full Checks run ID, its exact attempt, the RC version, and the approved tarball SHA-256. The source Checks commit can be an ancestor of the current `main`. Leave **Publish the verified tarball to npm** disabled to validate the artifact without writing to npm.
4. Match the verification job’s Checks link, version, commit, and SHA-256 against the approved release before dispatching with publication enabled. The publisher verifies the same tarball bytes, publishes with OIDC to `next`, and checks the registry integrity, `next` version, and prior `latest` value. The Checks run in the verification summary records the commit that produced the tarball. npm provenance identifies the promotion workflow run.
5. If publication reports a failure, inspect the registry receipt before retrying. When a new attempt is needed, rerun all jobs so verification can transfer the tarball to the publisher for that attempt.

## Bootstrap RC.3 on npm

If the package does not yet exist, an authorized npm maintainer can use the following one-time bootstrap after the exact RC.3 release is approved. Confirm publish access to the `@typicalday` scope, verify the run and checksum above, and complete any npm authentication or multi-factor prompt.

Once those prerequisites are met, run this from the verified artifact directory. This command publishes the existing tarball without rebuilding it and selects `next` explicitly.

```sh
npm publish ./typicalday-owenbound-0.1.0-rc.3.tgz \
  --registry https://registry.npmjs.org --access public --tag next --ignore-scripts
```

After publication, verify the registry receipt against the same approved tarball. If the package already exists, record its `latest` value before publication and confirm it remains unchanged. This release updates only `next`.

```sh
archive=./typicalday-owenbound-0.1.0-rc.3.tgz
expected=$(node -e 'const fs = require("node:fs"); const { createHash } = require("node:crypto"); console.log("sha512-" + createHash("sha512").update(fs.readFileSync(process.argv[1])).digest("base64"));' "$archive")
published=$(npm view @typicalday/owenbound@0.1.0-rc.3 dist.integrity --registry https://registry.npmjs.org)
next=$(npm view @typicalday/owenbound@next version --registry https://registry.npmjs.org)
test "$published" = "$expected" && test "$next" = '0.1.0-rc.3'
```

## Release candidate notes

### 0.1.0-rc.7

- Exported `canonicalDigest` from `@typicalday/owenbound/verification` (and re-exported it from `@typicalday/owenbound/registry`) for shared RFC 8785 + SHA-256 content digesting across Node.js and Cloudflare `workerd`.
- Added the `workerd`-safe `@typicalday/owenbound/rollout` subpath export (`src/rollout/`) with `createRolloutController` and `wrapStepWithRollout` for progressive `legacy`, `compare`, and `candidate` step rollouts using deterministic `uint32` cohort sampling, `capturedJsonSize`-bounded comparisons, cooperative `AbortSignal.timeout`/`AbortSignal.any` deadlines, and metadata-only telemetry without modifying `src/core/`.
- Added `@typicalday/owenbound/dynamic` (`src/dynamic/`) for Ed25519 + SHA-256 dynamic module admission (`verifyDynamicModule`), private `WeakMap`-branded immutable `VerifiedModuleBundle` handles, and standard step execution (`createVerifiedDynamicRunner`, `defineVerifiedDynamicStep`), paired with the structural `@typicalday/owenbound/adapters/dynamic-worker` adapter (`src/adapters/dynamic-worker/`, zero `@cloudflare/workers-types` dependency) enforcing fail-closed `globalOutbound: null` egress isolation.
- Added `planRegistryImpact` (`owenbound.impact-plan.v1`) to `@typicalday/owenbound/registry` and the `owenbound-registry impact` CLI command (`tools/registry.mjs`) to combine transitive reverse-dependency obligations with Ed25519-verified receipt reuse and fail-closed fallback.
- Retained `@cfworker/json-schema` as the sole runtime dependency, kept `packages/registry-worker/` excluded from the core `@typicalday/owenbound` tarball, extended runtime boundary enforcement and single-tarball `workerd` qualification, and documented the new capabilities in `docs/architecture/progressive-rollout.md`, `docs/architecture/verified-dynamic-execution.md`, and `docs/architecture/module-registry.md`.

### 0.1.0-rc.6

- Added the portable, `workerd`-safe `@typicalday/owenbound/registry` subpath export (`src/registry/`) with versioned `ModuleManifestV1`, `ReleaseCatalogEntryV1`, and `ReverseDepResultV1` schemas, RFC-8785 and SHA-256 integrity digesting, domain-separated Ed25519 signing and verification, and a deterministic, cycle-safe, fail-closed reverse-dependency resolver.
- Added the `owenbound-registry` CLI (`tools/registry.mjs`) for `publish`, `verify`, `query`, and `reuse` workflows, reusing `tools/receipt-store.mjs` for Ed25519 key loading, symlink guards, and secret-safe remote HTTP transport.
- Added the repository-only Cloudflare Worker reference service under `packages/registry-worker/` (combining immutable R2 manifests, dual `R2ReceiptStore` receipt routes, and SQLite `RegistryCatalogDO` with compare-and-swap catalog epochs), kept outside root npm `workspaces` and excluded from the core `@typicalday/owenbound` tarball while retaining `@cfworker/json-schema` as the sole runtime dependency.
- Updated the npm release candidate verifier to accept both legacy and current full `VERIFICATION.txt` formats and documented the split-plane registry architecture in `docs/architecture/module-registry.md`.

### 0.1.0-rc.5

- Added persistent content-addressed verification receipts under `@typicalday/owenbound/verification` (`owenbound.verification-identity.v1` and `owenbound.verification-receipt.v1`) with RFC-8785 canonicalization, SHA-256 digesting, domain-separated Ed25519 signing and verification, `MemoryReceiptStore`, and WebCrypto support across Node.js and Cloudflare `workerd`.
- Added portable remote and composite receipt stores (`HttpReceiptStore` with scoped `fetch` boundary, HTTPS/loopback enforcement, `redirect: 'error'`, and streaming byte caps; structural zero-SDK `R2ReceiptStore`; and local-first/remote-first `CompositeReceiptStore`) with mandatory `RemoteReceiptTrustPolicy`, plus the hardened `0o700`/`0o600` local `FileReceiptStore`.
- Added per-subject TypeScript AST closure and fail-closed dirty working tree guards, nested `--app <root-rel>` repository scoping, local/remote/composite receipt CLI flags, and additive sanitized `plan.receipts` output in `owenbound-check`.
- Qualified `HttpReceiptStore`, `R2ReceiptStore`, and `CompositeReceiptStore` on `workerd` from the single packed core tarball and documented the architecture in `docs/architecture/verification-receipts.md`.

### 0.1.0-rc.4

- Added the `attest-package` job in **Checks** to publish SLSA build provenance attestations for full `main` release artifacts after `checks` and `workerd-smoke` pass, and documented verification with `gh attestation verify`.
- Qualified the single packed core tarball across npm and pnpm on Node.js and Cloudflare `workerd`, reusing the retained tarball in `workerd-smoke` without rebuilding.
- Added `owenbound-check --plan --json` verification-plan v1 output, `--app` workspace scoping, and per-step npm and pnpm lockfile dependency reporting.
- Added the two-decision starter under `examples/starter`, the five-step `examples/create-order` workflow, quickstart and architecture documentation, the support matrix ADR, isolated step boundary enforcement, RFC-8785 JCS canonicalization, deterministic clock and ID injection, v1 recording metadata and storage adapters, and the workspace `@typicalday/owenbound-inspect` local inspector package.

### 0.1.0-rc.3

The candidate is configured for public npm distribution on the `next` channel.

### 0.1.0-rc.2

- Added `owenbound-policy` for checking one delegated step in a separate application against its owner-approved Git baseline.
- Added a three-step order example that joins independent quote and stock results and exposes the same operation through Hono and a CLI.
- Corrected empty and duplicate `enum` handling and added a pinned audit of the supported JSON Schema profile.
- Added an optional per-run live trace observer and kept private host error causes out of sibling step signals. The observer delivers events in process and has no hosted console exporter.
