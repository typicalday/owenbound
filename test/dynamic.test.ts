import assert from 'node:assert/strict';
import test from 'node:test';
import {
  compileWorkflow,
  defineArtifact,
  runWorkflow,
} from '../src/core/index.ts';
import {
  DYNAMIC_STEP_REQUEST_SCHEMA,
  DYNAMIC_STEP_RESPONSE_SCHEMA,
  createDynamicStepWorkerHandler,
  createDynamicWorkerExecutor,
} from '../src/adapters/dynamic-worker/index.ts';
import type {
  DynamicWorkerCode,
  DynamicWorkerLoader,
} from '../src/adapters/dynamic-worker/index.ts';
import {
  DYNAMIC_BUNDLE_SCHEMA,
  DynamicModuleError,
  computeDynamicBundleContentDigest,
  createVerifiedDynamicRunner,
  defineVerifiedDynamicStep,
  isVerifiedModuleBundle,
  readVerifiedModuleBundle,
  verifyDynamicModule,
} from '../src/dynamic/index.ts';
import type { VerifiedModuleBundle } from '../src/dynamic/index.ts';
import { createModuleManifest } from '../src/registry/index.ts';
import { createWebCryptoReceiptCrypto } from '../src/verification/index.ts';

const crypto = createWebCryptoReceiptCrypto();

async function generateTestKeyPair() {
  return globalThis.crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
}

const inputArtifact = defineArtifact<{ readonly text: string }>('dynamic.input', {
  type: 'object',
  properties: { text: { type: 'string', minLength: 1 } },
  required: ['text'],
  additionalProperties: false,
});

const outputArtifact = defineArtifact<{ readonly normalized: string; readonly length: number }>('dynamic.output', {
  type: 'object',
  properties: {
    normalized: { type: 'string', minLength: 1 },
    length: { type: 'integer', minimum: 1 },
  },
  required: ['normalized', 'length'],
  additionalProperties: false,
});

async function createSignedBundleFixture(keyPair: CryptoKeyPair, keyId = 'ed25519:test-key') {
  const modules = {
    'index.js': 'import { clean } from "./helper.js"; export default { fetch(req) { return clean(req); } };',
    'helper.js': 'export function clean(s) { return s.trim().toUpperCase(); }',
  };
  const computed = await computeDynamicBundleContentDigest(modules, 'index.js', crypto);
  const manifest = await createModuleManifest({
    moduleId: 'step.normalize-dynamic',
    revision: '1.2.0',
    kind: 'step',
    contentDigest: computed.contentDigest,
    files: computed.files,
    dependencies: [],
    receiptDigests: [],
    publishedAt: '2026-12-31T00:00:00.000Z',
    provenance: { commit: 'a'.repeat(40), tool: 'owenbound-registry', toolVersion: '0.1.0-rc.6' },
    crypto,
    signing: { keyId, privateKey: keyPair.privateKey },
  });
  return { modules, computed, manifest };
}

test('verifyDynamicModule verifies Ed25519 + SHA-256 and mints an immutable WeakMap-branded VerifiedModuleBundle', async () => {
  const keyPair = await generateTestKeyPair();
  const { modules, manifest } = await createSignedBundleFixture(keyPair);

  // Pass Uint8Array module bytes and mutate the caller buffer afterwards to prove immutability.
  const mutableBytes = new TextEncoder().encode(modules['helper.js']);
  const verified = await verifyDynamicModule({
    manifest,
    mainModule: 'index.js',
    modules: {
      'index.js': modules['index.js'],
      'helper.js': mutableBytes,
    },
    crypto,
    publicKey: keyPair.publicKey,
    expectedKeyId: 'ed25519:test-key',
  });

  assert.equal(verified.ok, true);
  if (!verified.ok) return;

  mutableBytes[0] = 0x58; // 'X' — post-verification caller mutation
  assert.equal(isVerifiedModuleBundle(verified.bundle), true);
  assert.equal(verified.bundle.schema, DYNAMIC_BUNDLE_SCHEMA);
  assert.equal(verified.bundle.moduleId, 'step.normalize-dynamic');
  assert.equal(verified.bundle.revision, '1.2.0');
  assert.equal(verified.bundle.keyId, 'ed25519:test-key');

  const snapshot = readVerifiedModuleBundle(verified.bundle);
  assert.equal(snapshot.modules['helper.js'], modules['helper.js']);
  assert.ok(Object.isFrozen(verified.bundle));
  assert.ok(Object.isFrozen(snapshot));
  assert.ok(Object.isFrozen(snapshot.modules));
});

test('verifyDynamicModule fails closed on unsigned manifests, wrong key, 1-byte tamper, mainModule swap, extra files, and path traversal', async () => {
  const keyPair = await generateTestKeyPair();
  const otherKey = await generateTestKeyPair();
  const { modules, computed, manifest } = await createSignedBundleFixture(keyPair);

  // 1. Unsigned manifest must be rejected unconditionally.
  const unsignedManifest = await createModuleManifest({
    moduleId: 'step.unsigned',
    revision: '1.0.0',
    kind: 'step',
    contentDigest: computed.contentDigest,
    files: computed.files,
    publishedAt: '2026-12-31T00:00:00.000Z',
    provenance: { commit: null, tool: 'owenbound-registry', toolVersion: '0.1.0-rc.6' },
    crypto,
  });
  const resUnsigned = await verifyDynamicModule({
    manifest: unsignedManifest,
    mainModule: 'index.js',
    modules,
    crypto,
    publicKey: keyPair.publicKey,
  });
  assert.equal(resUnsigned.ok, false);
  if (!resUnsigned.ok) assert.equal(resUnsigned.code, 'missing-signature');

  // 2. Wrong verification key rejected.
  const resWrongKey = await verifyDynamicModule({
    manifest,
    mainModule: 'index.js',
    modules,
    crypto,
    publicKey: otherKey.publicKey,
  });
  assert.equal(resWrongKey.ok, false);
  if (!resWrongKey.ok) assert.equal(resWrongKey.code, 'invalid-signature');

  // 3. 1-byte source tamper rejected.
  const resTamper = await verifyDynamicModule({
    manifest,
    mainModule: 'index.js',
    modules: { ...modules, 'helper.js': `${modules['helper.js']} ` },
    crypto,
    publicKey: keyPair.publicKey,
  });
  assert.equal(resTamper.ok, false);
  if (!resTamper.ok) assert.equal(resTamper.code, 'file-digest-mismatch');

  // 4. mainModule swap rejected (contentDigest binds mainModule!).
  const resMainSwap = await verifyDynamicModule({
    manifest,
    mainModule: 'helper.js',
    modules,
    crypto,
    publicKey: keyPair.publicKey,
  });
  assert.equal(resMainSwap.ok, false);
  if (!resMainSwap.ok) assert.equal(resMainSwap.code, 'content-digest-mismatch');

  // 5. Extra unverified module rejected.
  const resExtra = await verifyDynamicModule({
    manifest,
    mainModule: 'index.js',
    modules: { ...modules, 'evil.js': 'export const pwn = 1;' },
    crypto,
    publicKey: keyPair.publicKey,
  });
  assert.equal(resExtra.ok, false);
  if (!resExtra.ok) assert.equal(resExtra.code, 'file-set-mismatch');

  // 6. Path traversal rejected.
  const resTraversal = await verifyDynamicModule({
    manifest,
    mainModule: 'index.js',
    modules: { '../escape.js': 'export default 1;' },
    crypto,
    publicKey: keyPair.publicKey,
  });
  assert.equal(resTraversal.ok, false);
  if (!resTraversal.ok) assert.equal(resTraversal.code, 'invalid-modules');
});

test('WeakMap brand rejects forged bundles across runner, defineVerifiedDynamicStep, and dynamic-worker adapter', async () => {
  const keyPair = await generateTestKeyPair();
  const { modules, manifest } = await createSignedBundleFixture(keyPair);
  const verified = await verifyDynamicModule({
    manifest,
    mainModule: 'index.js',
    modules,
    crypto,
    publicKey: keyPair.publicKey,
  });
  assert.equal(verified.ok, true);
  if (!verified.ok) return;

  // Shallow clone copies every enumerable property, but lacks WeakMap membership.
  const forged = Object.freeze({ ...verified.bundle }) as VerifiedModuleBundle;
  assert.equal(isVerifiedModuleBundle(forged), false);
  assert.throws(
    () => readVerifiedModuleBundle(forged),
    (err) => err instanceof DynamicModuleError && err.code === 'UNVERIFIED_BUNDLE',
  );

  let loaderInvoked = false;
  const fakeLoader: DynamicWorkerLoader = {
    get() {
      loaderInvoked = true;
      throw new Error('loader must not be invoked for forged bundles');
    },
  };
  const executor = createDynamicWorkerExecutor({ loader: fakeLoader });
  const runner = createVerifiedDynamicRunner({ executor });

  await assert.rejects(
    () => runner.run({
      bundle: forged,
      stepId: 'normalize',
      inputs: { input: { text: 'hello' } },
      signal: new AbortController().signal,
    }),
    (err) => err instanceof DynamicModuleError && err.code === 'UNVERIFIED_BUNDLE',
  );
  await assert.rejects(
    () => executor.execute({
      bundle: forged,
      stepId: 'normalize',
      inputs: { input: { text: 'hello' } },
      signal: new AbortController().signal,
    }),
    (err) => err instanceof DynamicModuleError && err.code === 'UNVERIFIED_BUNDLE',
  );
  assert.throws(
    () => defineVerifiedDynamicStep({
      id: 'normalize',
      inputs: { input: inputArtifact },
      outputs: { output: outputArtifact },
      bundle: forged,
      runner,
    }),
    (err) => err instanceof DynamicModuleError && err.code === 'UNVERIFIED_BUNDLE',
  );
  assert.equal(loaderInvoked, false);
});

test('createDynamicWorkerExecutor locks globalOutbound:null, runs defineVerifiedDynamicStep inside compileWorkflow/runWorkflow, and enforces allowlists/budgets', async () => {
  const keyPair = await generateTestKeyPair();
  const { modules, manifest } = await createSignedBundleFixture(keyPair, 'ed25519:prod-key');
  const verified = await verifyDynamicModule({
    manifest,
    mainModule: 'index.js',
    modules,
    crypto,
    publicKey: keyPair.publicKey,
  });
  assert.equal(verified.ok, true);
  if (!verified.ok) return;

  // Negative control: overriding globalOutbound to anything other than null must throw.
  assert.throws(
    () => createDynamicWorkerExecutor({
      loader: { get: () => ({ getEntrypoint: () => ({ fetch: async () => new Response() }) }) },
      globalOutbound: 'inherit' as unknown as null,
    }),
    /globalOutbound is locked to null/u,
  );

  let capturedCode: DynamicWorkerCode | undefined;
  let capturedIsolateId = '';
  let capturedSchema = '';
  const workerHandler = createDynamicStepWorkerHandler(({ inputs }) => {
    const req = inputs['input'] as { readonly text: string };
    const normalized = req.text.trim().toUpperCase();
    return { output: { normalized, length: normalized.length } };
  });

  const loader: DynamicWorkerLoader = {
    get(id, getCode) {
      capturedIsolateId = id;
      const code = getCode();
      if (code instanceof Promise) throw new Error('Expected synchronous worker code');
      capturedCode = code;
      return {
        getEntrypoint() {
          return {
            async fetch(request) {
              const req = typeof request === 'string' ? new Request(request) : request;
              const clone = req.clone();
              const body = (await clone.json()) as { schema: string };
              capturedSchema = body.schema;
              return workerHandler.fetch(req);
            },
          };
        },
      };
    },
  };

  const executor = createDynamicWorkerExecutor({
    loader,
    compatibilityDate: '2025-06-17',
    env: { region: 'edge-test' },
  });
  const runner = createVerifiedDynamicRunner({
    executor,
    allowedModuleIds: ['step.normalize-dynamic'],
    allowedKeyIds: ['ed25519:prod-key'],
    defaultTimeoutMs: 1_000,
  });

  const dynamicStep = defineVerifiedDynamicStep({
    id: 'normalize',
    inputs: { input: inputArtifact },
    outputs: { output: outputArtifact },
    bundle: verified.bundle,
    runner,
  });
  assert.equal(dynamicStep.moduleId, 'step.normalize-dynamic');
  assert.equal(dynamicStep.moduleRevision, '1.2.0');

  const workflow = compileWorkflow({
    inputs: { input: inputArtifact },
    outputs: { output: outputArtifact },
    steps: [dynamicStep],
  });

  const run = await runWorkflow(workflow, {
    inputs: { input: { text: '  hello owenbound  ' } },
  });
  assert.deepEqual(run.outputs.output, { normalized: 'HELLO OWENBOUND', length: 15 });
  assert.equal(capturedSchema, DYNAMIC_STEP_REQUEST_SCHEMA);
  assert.ok(capturedIsolateId.startsWith('owenbound-dynamic:'));
  assert.ok(capturedCode !== undefined);
  assert.equal(capturedCode.globalOutbound, null);
  assert.equal(capturedCode.compatibilityDate, '2025-06-17');
  assert.equal(capturedCode.mainModule, 'index.js');
  assert.equal(capturedCode.modules['helper.js'], modules['helper.js']);
  assert.deepEqual(capturedCode.env, { region: 'edge-test' });

  // Negative control: allowlist rejection.
  const restrictedRunner = createVerifiedDynamicRunner({
    executor,
    allowedKeyIds: ['ed25519:other-key'],
  });
  await assert.rejects(
    () => restrictedRunner.run({
      bundle: verified.bundle,
      stepId: 'normalize',
      inputs: { input: { text: 'hi' } },
      signal: new AbortController().signal,
    }),
    (err) => err instanceof DynamicModuleError && err.code === 'KEY_NOT_ALLOWED',
  );

  // Negative control: response exceeding maxResponseBytes fails closed.
  const tinyResponseExecutor = createDynamicWorkerExecutor({
    loader: {
      get: () => ({
        getEntrypoint: () => ({
          async fetch() {
            return Response.json({
              schema: DYNAMIC_STEP_RESPONSE_SCHEMA,
              ok: true,
              outputs: { output: { normalized: 'A'.repeat(500), length: 500 } },
            });
          },
        }),
      }),
    },
    maxResponseBytes: 64,
  });
  await assert.rejects(
    () => tinyResponseExecutor.execute({
      bundle: verified.bundle,
      stepId: 'normalize',
      inputs: { input: { text: 'hi' } },
      signal: new AbortController().signal,
    }),
    (err) => err instanceof DynamicModuleError && err.code === 'OUTPUT_BUDGET_EXCEEDED',
  );
});
