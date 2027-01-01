import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { repositoryLayoutFindings, runtimeBoundaryFiles, runtimeBoundaryFindings } from './runtime-boundaries.mjs';

test('example and adapter source must have a repository owner', () => {
  assert.deepEqual(repositoryLayoutFindings(['examples/create-order/hosts/http.ts', 'src/adapters/r2/index.ts',
    'packages/inspect/filesystem/store.mjs', 'guides/example.md', 'tsconfig.json']), []);
  for (const path of ['hosts/create-order/http.ts', 'adapters/filesystem/store.mjs']) {
    assert.ok(repositoryLayoutFindings([path])[0].startsWith(path));
  }
});

test('the sink can consume the immutable record contract and the core can use the type-only recording handle', () => {
  assert.deepEqual(runtimeBoundaryFindings('src/adapters/r2/index.ts',
    'import type { RecordingSink } from "../../recording/types.ts";'), []);
  assert.deepEqual(runtimeBoundaryFindings('packages/inspect/filesystem/store.mjs',
    'import { decodeInvocationRecord } from "@typicalday/owenbound/recording/format";'), []);
  assert.deepEqual(runtimeBoundaryFindings('packages/inspect/server.mjs',
    'import { loadRecording } from "./filesystem/store.mjs";'), []);
  assert.deepEqual(runtimeBoundaryFindings('packages/inspect/cli.mjs',
    'import { serve } from "./server.mjs";'), []);
  assert.deepEqual(runtimeBoundaryFindings('src/core/workflow.ts',
    'import type { InvocationRecorder } from "../recording/types.ts";'), []);
});

test('the v1 format shares wire types and JSON helpers without taking dependencies on the producer', () => {
  for (const [file, source] of [
    ['src/recording/types.ts', 'export interface RecordedOccurrence { readonly artifactId: string }'],
    ['src/recording/types.ts', 'export type ArtifactId = string;'],
    ['src/recording/consistency.ts', 'import type { RecordedStepTrace } from "./types.ts";'],
    ['src/recording/consistency.ts', 'import { capturedJsonSize } from "./byte-budget.ts";'],
    ['src/recording/format.ts', 'export type { InvocationRecord } from "./types.ts";'],
    ['src/recording/format.ts', 'import { snapshotJson } from "../core/json.ts";'],
    ['src/recording/recorder.ts', 'import type { TraceEvent } from "../core/trace.ts";'],
  ]) assert.deepEqual(runtimeBoundaryFindings(file, source), [], `${file}: ${source}`);
  for (const [file, source] of [
    ['src/recording/types.ts', 'import type { TraceEvent } from "../core/trace.ts";'],
    ['src/recording/types.ts', 'type Graph = import("../core/workflow.ts").WorkflowDescription;'],
    ['src/recording/types.ts', 'export const formatVersion = 1;'],
    ['src/recording/types.ts', 'export function isVersionOne(version: number) { return version === 1; }'],
    ['src/recording/consistency.ts', 'import { runWorkflow } from "../core/workflow.ts";'],
    ['src/recording/consistency.ts', 'import type { WorkflowBinding } from "../core/workflow.ts";'],
    ['src/recording/consistency.ts', 'import { createCapture } from "./capture.ts";'],
    ['src/recording/format.ts', 'export { createInvocationRecorder } from "./recorder.ts";'],
    ['src/recording/byte-budget.ts', 'import type { JsonValue } from "../core/artifact.ts";'],
  ]) assert.ok(runtimeBoundaryFindings(file, source).length, `${file}: ${source}`);
});
test('storage dependencies, loaders and delivery cannot leak across the portable boundaries', () => {
  for (const [file, source] of [
    ['src/core/workflow.ts', 'export * from "../recording/recorder.ts";'],
    ['src/recording/recorder.ts', 'import { readFile } from "node:fs";'],
    ['src/recording/recorder.ts', 'import("node:fs");'],
    ['src/recording/recorder.ts', 'import { fileRecordingSink } from "@typicalday/owenbound-inspect/filesystem";'],
    ['src/recording/capture.ts', 'fetch("/recordings");'],
    ['src/adapters/r2/index.ts', 'import { createCapture } from "../../recording/capture.ts";'],
    ['packages/inspect/filesystem/store.mjs', 'import "../cloud/queue.mjs";'],
    ['packages/inspect/ui/record.mjs', 'import "../filesystem/store.mjs";'],
    ['packages/inspect/ui/dom.mjs', 'import "../server.mjs";'],
    ['packages/inspect/ui/dom.mjs', 'element.innerHTML = artifact.value;'],
  ]) assert.ok(runtimeBoundaryFindings(file, source).length, `${file}: ${source}`);
});

test('src/verification is linted as a workerd-compatible layer limited to itself and src/core', () => {
  const root = fileURLToPath(new URL('../', import.meta.url));
  const discovered = runtimeBoundaryFiles(root);
  assert.ok(discovered.includes('src/verification/index.ts'));
  assert.ok(discovered.includes('src/verification/canonical-json.ts'));
  for (const file of discovered.filter((path) => path.startsWith('src/verification/'))) {
    assert.deepEqual(runtimeBoundaryFindings(file, readFileSync(join(root, file), 'utf8')), [], file);
  }

  for (const [file, source] of [
    ['src/verification/index.ts', 'import { describeWorkflow } from "../core/index.ts";'],
    ['src/verification/index.ts', 'import type { WorkflowDescription } from "../core/index.ts";'],
    ['src/verification/index.ts', 'import { canonicalJson } from "./canonical-json.ts";'],
    ['src/verification/index.ts', 'export { canonicalJson } from "./canonical-json.ts";'],
    ['src/verification/canonical-json.ts', 'export function canonicalJson(value: unknown): string { return JSON.stringify(value); }'],
  ]) assert.deepEqual(runtimeBoundaryFindings(file, source), [], `${file}: ${source}`);

  // Explicit negative controls: node:*, unapproved internal layers, third-party deps, dynamic loaders, host globals.
  for (const [file, source] of [
    ['src/verification/index.ts', 'import { readFile } from "node:fs";'],
    ['src/verification/index.ts', 'import { createHash } from "node:crypto";'],
    ['src/verification/canonical-json.ts', 'import type { Stats } from "node:fs";'],
    ['src/verification/canonical-json.ts', 'type Fs = import("node:fs").Stats;'],
    ['src/verification/index.ts', 'import("node:fs");'],
    ['src/verification/index.ts', 'require("node:fs");'],
    ['src/verification/index.ts', 'import { Validator } from "@cfworker/json-schema";'],
    ['src/verification/index.ts', 'import { createInvocationRecorder } from "../recording/recorder.ts";'],
    ['src/verification/index.ts', 'import type { InvocationRecord } from "../recording/types.ts";'],
    ['src/verification/index.ts', 'import { r2RecordingSink } from "../adapters/r2/index.ts";'],
    ['src/verification/index.ts', 'import { planChecks } from "../../tools/check-selection.mjs";'],
    ['src/verification/index.ts', 'import { fileRecordingSink } from "@typicalday/owenbound-inspect/filesystem";'],
    ['src/verification/index.ts', 'import { describeWorkflow } from "src/core/index.ts";'],
    ['src/verification/index.ts', 'import { x } from ".hidden-package";'],
    ['src/verification/index.ts', 'fetch("/verify");'],
    ['src/verification/store.ts', 'fetch("/verify");'],
    ['src/verification/r2-store.ts', 'fetch("/verify");'],
    ['src/verification/composite-store.ts', 'fetch("/verify");'],
    ['src/verification/http-store.ts', 'const env = process.env;'],
    ['src/verification/http-store.ts', 'console.log("debug");'],
    ['src/verification/http-store.ts', 'setTimeout(() => {}, 0);'],
    ['src/verification/http-store.ts', 'new WebSocket("wss://example.test");'],
    ['src/verification/http-store.ts', 'new XMLHttpRequest();'],
    ['src/verification/http-store.ts', 'import { request } from "node:https";'],
    ['src/verification/index.ts', 'const env = process.env;'],
    ['src/verification/index.ts', 'console.log("debug");'],
    ['src/verification/canonical-json.ts', 'setTimeout(() => {}, 0);'],
    ['src/core/workflow.ts', 'import { planVerification } from "../verification/index.ts";'],
    ['src/recording/recorder.ts', 'import { canonicalJson } from "../verification/canonical-json.ts";'],
    ['src/adapters/r2/index.ts', 'import { canonicalJson } from "../../verification/index.ts";'],
  ]) assert.ok(runtimeBoundaryFindings(file, source).length, `${file}: ${source}`);

  // fetch is allowlisted solely to src/verification/http-store.ts.
  assert.deepEqual(
    runtimeBoundaryFindings(
      'src/verification/http-store.ts',
      'export async function probe(url: string) { return fetch(url, { redirect: "error" }); }',
    ),
    [],
  );
});

test('src/registry is linted as a workerd-compatible layer limited to src/{registry,verification,core}', () => {
  const root = fileURLToPath(new URL('../', import.meta.url));
  const discovered = runtimeBoundaryFiles(root);
  assert.ok(discovered.includes('src/registry/index.ts'));
  assert.ok(discovered.includes('src/registry/manifest.ts'));
  assert.ok(discovered.includes('src/registry/catalog.ts'));
  assert.ok(discovered.includes('src/registry/reverse-deps.ts'));
  for (const file of discovered.filter((path) => path.startsWith('src/registry/'))) {
    assert.deepEqual(runtimeBoundaryFindings(file, readFileSync(join(root, file), 'utf8')), [], file);
  }

  for (const [file, source] of [
    ['src/registry/index.ts', 'import { canonicalJson } from "../verification/index.ts";'],
    ['src/registry/index.ts', 'import type { ReceiptCrypto } from "../verification/index.ts";'],
    ['src/registry/common.ts', 'import { moduleLabel } from "../core/declaration.ts";'],
    ['src/registry/manifest.ts', 'import { assertModuleId } from "./common.ts";'],
    ['src/registry/index.ts', 'export { decodeModuleManifest } from "./manifest.ts";'],
  ]) assert.deepEqual(runtimeBoundaryFindings(file, source), [], `${file}: ${source}`);

  // Negative controls: node:*, third-party deps, recording/adapters/tools/packages, dynamic loaders, host globals, reverse imports.
  for (const [file, source] of [
    ['src/registry/index.ts', 'import { readFile } from "node:fs";'],
    ['src/registry/index.ts', 'import { createHash } from "node:crypto";'],
    ['src/registry/manifest.ts', 'import type { Stats } from "node:fs";'],
    ['src/registry/manifest.ts', 'type Fs = import("node:fs").Stats;'],
    ['src/registry/index.ts', 'import("node:crypto");'],
    ['src/registry/index.ts', 'require("node:fs");'],
    ['src/registry/index.ts', 'import { Validator } from "@cfworker/json-schema";'],
    ['src/registry/index.ts', 'import { createInvocationRecorder } from "../recording/recorder.ts";'],
    ['src/registry/index.ts', 'import type { InvocationRecord } from "../recording/types.ts";'],
    ['src/registry/index.ts', 'import { r2RecordingSink } from "../adapters/r2/index.ts";'],
    ['src/registry/index.ts', 'import { createFileReceiptStore } from "../../tools/receipt-store.mjs";'],
    ['src/registry/index.ts', 'import { fileRecordingSink } from "@typicalday/owenbound-inspect/filesystem";'],
    ['src/registry/index.ts', 'import { canonicalJson } from "src/verification/index.ts";'],
    ['src/registry/index.ts', 'import { x } from ".hidden-package";'],
    ['src/registry/index.ts', 'fetch("https://registry.example.test");'],
    ['src/registry/manifest.ts', 'const env = process.env;'],
    ['src/registry/catalog.ts', 'console.log("debug");'],
    ['src/registry/reverse-deps.ts', 'setTimeout(() => {}, 0);'],
    ['src/registry/reverse-deps.ts', 'new WebSocket("wss://example.test");'],
    ['src/registry/reverse-deps.ts', 'new XMLHttpRequest();'],
    ['src/core/workflow.ts', 'import { decodeModuleManifest } from "../registry/index.ts";'],
    ['src/recording/recorder.ts', 'import { decodeModuleManifest } from "../registry/index.ts";'],
    ['src/adapters/r2/index.ts', 'import { decodeModuleManifest } from "../../registry/index.ts";'],
    ['src/verification/index.ts', 'import { decodeModuleManifest } from "../registry/index.ts";'],
  ]) assert.ok(runtimeBoundaryFindings(file, source).length, `${file}: ${source}`);
});

test('packages/registry-worker/src is restricted to own src, @typicalday/owenbound/{registry,verification}, and cloudflare:workers', () => {
  for (const [file, source] of [
    ['packages/registry-worker/src/index.ts', 'import { DurableObject } from "cloudflare:workers";'],
    ['packages/registry-worker/src/index.ts', 'import { verifyModuleManifest } from "@typicalday/owenbound/registry";'],
    ['packages/registry-worker/src/index.ts', 'import { R2ReceiptStore } from "@typicalday/owenbound/verification";'],
    ['packages/registry-worker/src/index.ts', 'import { RegistryCatalogDO } from "./catalog-do.ts";'],
    ['packages/registry-worker/src/routes/receipts.ts', 'import type { Env } from "../types.ts";'],
    ['packages/registry-worker/src/index.ts', 'export default { async fetch(request: Request) { return new Response(request.url); } };'],
  ]) assert.deepEqual(runtimeBoundaryFindings(file, source), [], `${file}: ${source}`);

  // Negative controls: node:*, direct repo src/*, unapproved owenbound subpaths, inspector, third-party deps, dynamic loaders.
  for (const [file, source] of [
    ['packages/registry-worker/src/index.ts', 'import { readFile } from "node:fs";'],
    ['packages/registry-worker/src/index.ts', 'import { createHash } from "node:crypto";'],
    ['packages/registry-worker/src/index.ts', 'import { compileWorkflow } from "@typicalday/owenbound";'],
    ['packages/registry-worker/src/index.ts', 'import { createInvocationRecorder } from "@typicalday/owenbound/recording";'],
    ['packages/registry-worker/src/index.ts', 'import { r2RecordingSink } from "@typicalday/owenbound/adapters/r2";'],
    ['packages/registry-worker/src/index.ts', 'import { fileRecordingSink } from "@typicalday/owenbound-inspect/filesystem";'],
    ['packages/registry-worker/src/index.ts', 'import { Hono } from "hono";'],
    ['packages/registry-worker/src/index.ts', 'import { Validator } from "@cfworker/json-schema";'],
    ['packages/registry-worker/src/index.ts', 'import { verifyModuleManifest } from "../../../src/registry/index.ts";'],
    ['packages/registry-worker/src/index.ts', 'import { helper } from "../test/helper.ts";'],
    ['packages/registry-worker/src/index.ts', 'import { x } from ".hidden-package";'],
    ['packages/registry-worker/src/index.ts', 'import("node:crypto");'],
    ['packages/registry-worker/src/index.ts', 'require("node:fs");'],
    ['packages/registry-worker/src/index.ts', 'type S = import("node:fs").Stats;'],
  ]) assert.ok(runtimeBoundaryFindings(file, source).length, `${file}: ${source}`);
});

test('src/rollout, src/dynamic, and src/adapters/dynamic-worker obey workerd-safe layer boundaries', () => {
  const root = fileURLToPath(new URL('../', import.meta.url));
  const discovered = runtimeBoundaryFiles(root);
  assert.ok(discovered.includes('src/rollout/index.ts'));
  assert.ok(discovered.includes('src/dynamic/index.ts'));
  assert.ok(discovered.includes('src/adapters/dynamic-worker/index.ts'));
  assert.ok(discovered.includes('src/registry/impact.ts'));

  for (const file of discovered.filter((path) =>
    path.startsWith('src/rollout/') ||
    path.startsWith('src/dynamic/') ||
    path.startsWith('src/adapters/dynamic-worker/'),
  )) {
    assert.deepEqual(runtimeBoundaryFindings(file, readFileSync(join(root, file), 'utf8')), [], file);
  }

  // Approved layer imports and structural binding .fetch in src/adapters/dynamic-worker/.
  for (const [file, source] of [
    ['src/rollout/controller.ts', 'import { canonicalDigest } from "../verification/index.ts";'],
    ['src/rollout/controller.ts', 'import { capturedJsonSize } from "../recording/byte-budget.ts";'],
    ['src/rollout/controller.ts', 'import type { RecordedJsonValue } from "../recording/types.ts";'],
    ['src/dynamic/bundle.ts', 'import { verifyModuleManifest } from "../registry/index.ts";'],
    ['src/dynamic/runner.ts', 'import { StepDefinition } from "../core/index.ts";'],
    ['src/adapters/dynamic-worker/index.ts', 'import { readVerifiedModuleBundle } from "../../dynamic/index.ts";'],
    ['src/adapters/dynamic-worker/index.ts', 'export interface E { fetch(r: Request): Promise<Response>; } export function f(e: E, r: Request) { return e.fetch(r); }'],
  ]) assert.deepEqual(runtimeBoundaryFindings(file, source), [], `${file}: ${source}`);

  // Negative controls: node:*, third-party deps, @cloudflare/workers-types, ambient globals, bare/globalThis fetch, reverse imports.
  for (const [file, source] of [
    ['src/rollout/controller.ts', 'import { createHash } from "node:crypto";'],
    ['src/rollout/controller.ts', 'setTimeout(() => {}, 10);'],
    ['src/rollout/controller.ts', 'fetch("https://example.test");'],
    ['src/rollout/controller.ts', 'import { verifyDynamicModule } from "../dynamic/index.ts";'],
    ['src/rollout/controller.ts', 'import { decodeModuleManifest } from "../registry/index.ts";'],
    ['src/rollout/controller.ts', 'import { createCapture } from "../recording/capture.ts";'],
    ['src/dynamic/bundle.ts', 'import { createHash } from "node:crypto";'],
    ['src/dynamic/bundle.ts', 'import { createRolloutController } from "../rollout/index.ts";'],
    ['src/dynamic/bundle.ts', 'import { createDynamicWorkerExecutor } from "../adapters/dynamic-worker/index.ts";'],
    ['src/dynamic/bundle.ts', 'eval("1+1");'],
    ['src/dynamic/runner.ts', 'setTimeout(() => {}, 10);'],
    ['src/dynamic/runner.ts', 'fetch("https://example.test");'],
    ['src/adapters/dynamic-worker/index.ts', 'import type { Fetcher } from "@cloudflare/workers-types";'],
    ['src/adapters/dynamic-worker/index.ts', 'import { WorkerEntrypoint } from "cloudflare:workers";'],
    ['src/adapters/dynamic-worker/index.ts', 'import { readFile } from "node:fs";'],
    ['src/adapters/dynamic-worker/index.ts', 'fetch("https://example.test");'],
    ['src/adapters/dynamic-worker/index.ts', 'globalThis.fetch("https://example.test");'],
    ['src/adapters/dynamic-worker/index.ts', 'self.fetch("https://example.test");'],
    ['src/adapters/dynamic-worker/index.ts', 'setTimeout(() => {}, 10);'],
    ['src/adapters/dynamic-worker/index.ts', 'console.log("debug");'],
    ['src/core/workflow.ts', 'import { createRolloutController } from "../rollout/index.ts";'],
    ['src/core/workflow.ts', 'import { verifyDynamicModule } from "../dynamic/index.ts";'],
    ['src/verification/index.ts', 'import { createRolloutController } from "../rollout/index.ts";'],
    ['src/registry/index.ts', 'import { verifyDynamicModule } from "../dynamic/index.ts";'],
  ]) assert.ok(runtimeBoundaryFindings(file, source).length, `${file}: ${source}`);
});
