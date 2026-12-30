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
    'import { decodeInvocationRecord } from "@typicalday/owenflow/recording/format";'), []);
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
    ['src/recording/recorder.ts', 'import { fileRecordingSink } from "@typicalday/owenflow-inspect/filesystem";'],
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
    ['src/verification/index.ts', 'import { fileRecordingSink } from "@typicalday/owenflow-inspect/filesystem";'],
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
