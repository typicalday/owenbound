# Two-decision request starter

This starter demonstrates a minimal, zero-dependency two-decision Owenbound workflow: `assess-request -> decide-request`.

```mermaid
flowchart LR
    ingress[starter.request] --> assess[assess-request]
    assess -->|starter.assessment| decide[decide-request]
    ingress --> decide
    decide --> outcome[starter.decision]
```

## Responsibilities

| File | Role | Purpose |
| --- | --- | --- |
| [interfaces.ts](interfaces.ts), [schemas.ts](schemas.ts), [artifacts.ts](artifacts.ts) | Declaration | TypeScript types, JSON Schemas, and named artifact roles (`starter.request`, `starter.assessment`, `starter.decision`). |
| [steps/assess-request/](steps/assess-request/) | Step 1 | Classifies request risk (`low`, `elevated`, `high`), auto-approval limit, and summary completeness. |
| [steps/decide-request/](steps/decide-request/) | Step 2 | Approves eligible requests or emits a typed refusal (`high-risk`, `insufficient-summary`, `over-limit`). |
| [workflow.ts](workflow.ts) | Workflow | Compiles the two registered steps and binds workflow inputs and outputs. |
| [starter.ts](starter.ts), [worker.ts](worker.ts), [cli.ts](cli.ts) | Adapters | Programmatic entry point, standard Fetch Worker (`POST /requests`), and CLI runner. |
| [fixtures/](fixtures/) | Fixtures | Sample JSON requests and typed expected outcomes for approval and each typed refusal. |
| [workflow.test.ts](workflow.test.ts), [integration.test.ts](integration.test.ts) | Verification | Whole-workflow acceptance, metadata-only trace checks, and fixture integration across all three adapters. |
| [.owenbound-policy.json](.owenbound-policy.json) | Inventory | Owner-controlled enrollment for `owenbound-policy` and `owenbound-check`. |

## Run from this checkout

Requires Node.js 22.13 or later.

```sh
npm ci --ignore-scripts
npm run build
node --experimental-strip-types examples/starter/cli.ts "$(cat examples/starter/fixtures/approve.json)"
```

Expected output (exit code `0`):

```json
{"approved":true,"requestId":"req-1001","risk":"low","approvedCents":4500}
```

Try a typed refusal (exit code `3`, HTTP `409` on `POST /requests`):

```sh
node --experimental-strip-types examples/starter/cli.ts "$(cat examples/starter/fixtures/refuse-over-limit.json)"
```

Expected output:

```json
{"approved":false,"requestId":"req-1003","reason":"over-limit"}
```

Invalid ingress payloads fail schema validation before any step runs (exit code `2`, HTTP `400`).

See the [Quickstart guide](../../docs/quickstart.md) for standalone npm/pnpm setup, selective verification, and Cloudflare `workerd` usage.
