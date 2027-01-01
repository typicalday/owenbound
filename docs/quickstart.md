# Quickstart

This guide walks through running the two-decision starter (`examples/starter`), installing `@typicalday/owenbound` in a fresh npm or pnpm application, running selective verification, and checking Worker (`workerd`) compatibility.

## Prerequisites

- **Node.js 22.13 or later** (used for `--experimental-strip-types` and `node:test`)
- **npm** or **pnpm**

## 1. Run the starter from this checkout

The starter under [`examples/starter`](../examples/starter) compiles a two-step workflow (`assess-request -> decide-request`):

```mermaid
flowchart LR
    ingress[starter.request] --> assess[assess-request]
    assess -->|starter.assessment| decide[decide-request]
    ingress --> decide
    decide --> outcome[starter.decision]
```

Install dependencies, build the package once, and run the CLI adapter with the sample fixtures:

```sh
npm ci --ignore-scripts
npm run build
node --experimental-strip-types examples/starter/cli.ts \
  "$(cat examples/starter/fixtures/approve.json)"
```

Expected stdout (exit code `0`):

```json
{"approved":true,"requestId":"req-1001","risk":"low","approvedCents":4500}
```

Run a typed business refusal fixture:

```sh
node --experimental-strip-types examples/starter/cli.ts \
  "$(cat examples/starter/fixtures/refuse-over-limit.json)"
```

Expected stdout (exit code `3`):

```json
{"approved":false,"requestId":"req-1003","reason":"over-limit"}
```

### Outcome mapping across adapters

The programmatic adapter ([`starter.ts`](../examples/starter/starter.ts)), Web Fetch Worker ([`worker.ts`](../examples/starter/worker.ts)), and CLI ([`cli.ts`](../examples/starter/cli.ts)) all invoke the same compiled workflow ([`workflow.ts`](../examples/starter/workflow.ts)):

| Outcome | Programmatic | Worker (`POST /requests`) | CLI exit code |
| --- | --- | --- | --- |
| Approved (`approved: true`) | Returns `RequestDecision` | HTTP `200` | `0` |
| Typed refusal (`high-risk`, `insufficient-summary`, `over-limit`) | Returns `RequestDecision` | HTTP `409` | `3` |
| Malformed JSON or schema-invalid input | Rejects with `WorkflowRunError` (`phase: 'input'`) | HTTP `400` | `2` |
| Wrong HTTP method or path | — | HTTP `404` | — |

Business refusals are normal, schema-validated output artifacts produced by `decide-request`. Ingress schema errors fail before any step executes.

## 2. Understand the layout

Every file in `examples/starter` has an explicit role declared in [`.owenbound-policy.json`](../examples/starter/.owenbound-policy.json):

| Path | Role | Responsibility |
| --- | --- | --- |
| `interfaces.ts`, `schemas.ts`, `artifacts.ts` | `declarations` | TypeScript types, JSON Schemas, and named artifact definitions (`starter.request`, `starter.assessment`, `starter.decision`). |
| `steps/assess-request/{contract,run,run.test}.ts` | Step 1 | Classifies risk (`low`, `elevated`, `high`), auto-approval cap, and summary completeness. |
| `steps/decide-request/{contract,run,run.test}.ts` | Step 2 | Approves eligible requests or returns a typed refusal with deterministic precedence (`high-risk`, then `insufficient-summary`, then `over-limit`). |
| `workflow.ts` | `workflows` | Registers both steps with their approved contracts and compiles the workflow graph. |
| `starter.ts`, `worker.ts`, `cli.ts` | `adapters` | Thin transport wrappers that decode inputs, run the workflow, and map outputs to responses or exit codes. |
| `fixtures/*.json`, `fixtures/cases.ts` | `verification` | Public-safe JSON inputs and expected outcomes shared across tests. |
| `workflow.test.ts`, `integration.test.ts` | `acceptance` / `integration` | End-to-end graph, trace provenance, refusal, Worker, and CLI tests. |

## 3. Run in a standalone npm or pnpm app

The core package `@typicalday/owenbound` has a single runtime dependency (`@cfworker/json-schema`). It does not require TypeScript or the optional local inspector (`@typicalday/owenbound-inspect`) at runtime.

Pack the core tarball from this checkout and copy the starter into a fresh project directory:

```sh
demo=$(mktemp -d)
npm pack --pack-destination "$demo"
cp -R examples/starter "$demo/app"
cd "$demo/app"
npm init -y
npm pkg set type=module
```

Install the packed tarball with **npm**:

```sh
npm install --omit=dev --ignore-scripts ../typicalday-owenbound-*.tgz
```

Or install the same packed tarball with **pnpm**:

```sh
pnpm add --prod --ignore-scripts ../typicalday-owenbound-*.tgz
```

Run the starter CLI and tests directly against the installed runtime package:

```sh
node --experimental-strip-types cli.ts "$(cat fixtures/approve.json)"
node --experimental-strip-types --test \
  steps/assess-request/run.test.ts \
  steps/decide-request/run.test.ts \
  workflow.test.ts \
  integration.test.ts
```

## 4. Verify changes selectively and enforce step scope

Install `@typicalday/owenbound` and pinned `typescript@5.9.3` in a separate trusted tooling directory so TypeScript stays out of your runtime dependency graph:

```sh
tools="$demo/tools"
mkdir -p "$tools"
npm --prefix "$tools" init -y
npm --prefix "$tools" install --save-dev --ignore-scripts "$demo"/typicalday-owenbound-*.tgz typescript@5.9.3
```

Initialize Git in your standalone app and record an owner-approved baseline commit:

```sh
git init --quiet
git add package.json .owenbound-policy.json interfaces.ts schemas.ts artifacts.ts \
  workflow.ts starter.ts worker.ts cli.ts workflow.test.ts integration.test.ts \
  fixtures steps README.md
git commit --quiet -m "Initial starter baseline"
base=$(git rev-parse HEAD)
```

Run the full check once against the baseline:

```sh
"$tools/node_modules/.bin/owenbound-check" --full --base "$base"
```

Now make a change inside `steps/assess-request/run.ts` only, and inspect the selective verification plan:

```sh
"$tools/node_modules/.bin/owenbound-check" --base "$base" --plan
```

Because only `steps/assess-request/run.ts` changed:

- `steps/assess-request/run.test.ts` is **selected** (owning step unit suite).
- `workflow.test.ts` and `integration.test.ts` are **selected** (consuming workflow acceptance and integration suites).
- `steps/decide-request/run.test.ts` is **deferred**.

Verify the delegated single-file edit boundary with `owenbound-policy`:

```sh
"$tools/node_modules/.bin/owenbound-policy" "$PWD" "$base" steps/assess-request/run.ts
```

`owenbound-policy` fails closed if the diff touches any file outside the authorized step (such as `workflow.ts`, `.owenbound-policy.json`, or a test file) or introduces forbidden imports or ambient effects (such as `fetch` or `@typicalday/owenbound-inspect/filesystem`).

Lockfile or workspace configuration changes (npm or pnpm) always require full verification.

## 5. Run on Cloudflare Workers (`workerd`)

[`examples/starter/worker.ts`](../examples/starter/worker.ts) uses only standard Web Fetch APIs (`Request`, `Response`, `URL`) and `@typicalday/owenbound`, with no Node-only modules and no inspector imports.

To verify the single packed tarball across fresh npm and pnpm consumers on both Node and `workerd` — including stale `dist/` detection and inspector-in-runtime negative controls — run from the repository root:

```sh
npm run check:package
```

## Next steps

- [Starter overview](../examples/starter/README.md)
- [Order and delivery workflows](../examples/create-order/README.md) (fork/join, reusable domain steps, Hono host, and local recording)
- [Engineering charter](charter.md)
- [Execution model](execution-model.md)
- [Application and delegated-step checks](trusted-pr-scope.md)
- [Recording architecture](recording.md)
- [Release verification](release-artifact.md)
