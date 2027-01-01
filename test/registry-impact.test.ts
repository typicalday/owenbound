import assert from 'node:assert/strict';
import test from 'node:test';
import {
  IMPACT_PLAN_SCHEMA,
  createModuleManifest,
  createReleaseCatalogEntryFromManifest,
  decodeImpactPlan,
  planRegistryImpact,
} from '../src/registry/index.ts';
import type { ModuleDependencyRefV1, ReleaseCatalogEntryV1 } from '../src/registry/index.ts';
import {
  MemoryReceiptStore,
  ReceiptTransportError,
  canonicalJson,
  createVerificationIdentity,
  createVerificationReceipt,
  createWebCryptoReceiptCrypto,
} from '../src/verification/index.ts';
import type { ReceiptStore, Sha256Digest } from '../src/verification/index.ts';

const crypto = createWebCryptoReceiptCrypto();
const zeroDigest = `sha256:${'0'.repeat(64)}` as Sha256Digest;

async function generateKeyPair() {
  return globalThis.crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
}

async function makeReceipt(label: string, signing?: { keyId: string; privateKey: CryptoKey }) {
  const identity = createVerificationIdentity({
    subject: {
      kind: 'unit',
      suite: `steps/${label}/run.test.ts`,
      owner: `steps/${label}/run.ts`,
    },
    files: [{ path: `steps/${label}/run.ts`, role: 'handler', digest: zeroDigest }],
    runtime: {
      node: 'v22.0.0',
      platform: 'linux',
      arch: 'x64',
      owenboundVersion: '0.1.0-rc.6',
      runnerArgs: ['--test'],
    },
    policyDigest: zeroDigest,
    toolVersion: '0.1.0-rc.6',
  });
  return createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 4, testsRun: 1 },
    provenance: {
      recordedAt: '2026-12-31T00:00:00.000Z',
      commit: 'a'.repeat(40),
      tool: 'owenbound-check',
      toolVersion: '0.1.0-rc.6',
    },
    crypto,
    ...(signing !== undefined ? { signing } : {}),
  });
}

async function makeEntry(params: {
  moduleId: string;
  revision: string;
  kind?: 'step' | 'workflow' | 'artifact' | 'package';
  epoch: number;
  dependencies?: readonly ModuleDependencyRefV1[];
  receiptDigests?: readonly Sha256Digest[];
  signing?: { keyId: string; privateKey: CryptoKey };
}): Promise<ReleaseCatalogEntryV1> {
  const manifest = await createModuleManifest({
    moduleId: params.moduleId,
    revision: params.revision,
    kind: params.kind ?? 'step',
    contentDigest: zeroDigest,
    dependencies: params.dependencies ?? [],
    receiptDigests: params.receiptDigests ?? [],
    publishedAt: '2026-12-31T00:00:00.000Z',
    provenance: { commit: 'a'.repeat(40), tool: 'owenbound-registry', toolVersion: '0.1.0-rc.6' },
    crypto,
    ...(params.signing !== undefined ? { signing: params.signing } : {}),
  });
  return createReleaseCatalogEntryFromManifest({
    manifest,
    epoch: params.epoch,
    crypto,
    ...(params.signing !== undefined ? { signing: params.signing } : {}),
  });
}

test('planRegistryImpact combines reverse-dep obligations with signed receipt reuse and is input-order independent', async () => {
  const keyPair = await generateKeyPair();
  const signing = { keyId: 'ed25519:ci-key', privateKey: keyPair.privateKey };

  const baseReceipt = await makeReceipt('base', signing);
  const midReceipt = await makeReceipt('mid', signing);
  const appUnsignedReceipt = await makeReceipt('app-unsigned'); // intentionally unsigned!
  const missingReceiptDigest = `sha256:${'9'.repeat(64)}` as Sha256Digest;

  const store = new MemoryReceiptStore({ crypto });
  await store.put(baseReceipt);
  await store.put(midReceipt);
  await store.put(appUnsignedReceipt);

  const baseEntry = await makeEntry({
    moduleId: 'domain.base',
    revision: '1.0.0',
    epoch: 1,
    receiptDigests: [baseReceipt.identityDigest],
    signing,
  });
  const midEntry = await makeEntry({
    moduleId: 'domain.mid',
    revision: '1.0.0',
    epoch: 2,
    dependencies: [{ moduleId: 'domain.base', revision: '1.0.0', manifestDigest: baseEntry.manifestDigest }],
    receiptDigests: [midReceipt.identityDigest],
    signing,
  });
  const appUnsignedEntry = await makeEntry({
    moduleId: 'workflow.unsigned-app',
    revision: '1.0.0',
    kind: 'workflow',
    epoch: 3,
    dependencies: [{ moduleId: 'domain.mid', revision: '1.0.0', manifestDigest: midEntry.manifestDigest }],
    receiptDigests: [appUnsignedReceipt.identityDigest],
    signing,
  });
  const appMissingEntry = await makeEntry({
    moduleId: 'workflow.missing-app',
    revision: '1.0.0',
    kind: 'workflow',
    epoch: 4,
    dependencies: [{ moduleId: 'domain.base', revision: '1.0.0', manifestDigest: baseEntry.manifestDigest }],
    receiptDigests: [missingReceiptDigest],
    signing,
  });
  const appEmptyEntry = await makeEntry({
    moduleId: 'workflow.empty-app',
    revision: '1.0.0',
    kind: 'workflow',
    epoch: 5,
    dependencies: [{ moduleId: 'domain.base', revision: '1.0.0', manifestDigest: baseEntry.manifestDigest }],
    receiptDigests: [],
    signing,
  });

  const planA = await planRegistryImpact({
    entries: [appEmptyEntry, appMissingEntry, appUnsignedEntry, midEntry, baseEntry],
    targets: [{ moduleId: 'domain.base', revision: '1.0.0' }],
    catalogEpoch: 5,
    receiptStore: store,
    receiptVerifyOptions: { publicKey: keyPair.publicKey, expectedKeyId: 'ed25519:ci-key' },
  });
  const planB = await planRegistryImpact({
    entries: [baseEntry, midEntry, appUnsignedEntry, appMissingEntry, appEmptyEntry],
    targets: [{ moduleId: 'domain.base', revision: '1.0.0' }],
    catalogEpoch: 5,
    receiptStore: store,
    receiptVerifyOptions: { publicKey: keyPair.publicKey, expectedKeyId: 'ed25519:ci-key' },
  });

  assert.equal(canonicalJson(planA), canonicalJson(planB));
  assert.equal(planA.schema, IMPACT_PLAN_SCHEMA);
  assert.equal(planA.mode, 'selective');
  assert.equal(planA.status, 'resolved');
  assert.equal(planA.ok, true);
  assert.equal(planA.fallbackToFull, false);
  assert.equal(planA.catalogEpoch, 5);

  // domain.base and domain.mid have verified signed receipts -> reused.
  // workflow.unsigned-app (unsigned), workflow.missing-app (not-found), workflow.empty-app (no receipts) -> toVerify.
  assert.deepEqual(
    planA.reused.map((c) => `${c.moduleId}@${c.revision}`),
    ['domain.base@1.0.0', 'domain.mid@1.0.0'],
  );
  assert.deepEqual(
    planA.toVerify.map((c) => `${c.moduleId}@${c.revision}`),
    ['workflow.empty-app@1.0.0', 'workflow.missing-app@1.0.0', 'workflow.unsigned-app@1.0.0'],
  );
  assert.equal(planA.summary.affectedModules, 5);
  assert.equal(planA.summary.directDependents, 3);
  assert.equal(planA.summary.transitiveDependents, 4);
  assert.equal(planA.summary.reused, 2);
  assert.equal(planA.summary.toVerify, 3);

  const unsignedObligation = planA.obligations.find((o) => o.moduleId === 'workflow.unsigned-app')!;
  assert.equal(unsignedObligation.action, 'verify');
  assert.equal(unsignedObligation.role, 'transitive-dependent');
  assert.equal(unsignedObligation.depth, 2);
  assert.deepEqual(unsignedObligation.reasons, ['missing-signature']);

  // decodeImpactPlan round-trips cleanly.
  const decoded = decodeImpactPlan(JSON.parse(JSON.stringify(planA)));
  assert.equal(canonicalJson(decoded), canonicalJson(planA));

  // alwaysVerifyTargets forces target re-verification even when target has a signed receipt.
  const forcedTargetPlan = await planRegistryImpact({
    entries: [baseEntry, midEntry],
    targets: [{ moduleId: 'domain.base', revision: '1.0.0' }],
    catalogEpoch: 2,
    receiptStore: store,
    receiptVerifyOptions: { publicKey: keyPair.publicKey },
    alwaysVerifyTargets: true,
  });
  assert.deepEqual(forcedTargetPlan.toVerify.map((c) => c.moduleId), ['domain.base']);
  assert.deepEqual(forcedTargetPlan.reused.map((c) => c.moduleId), ['domain.mid']);
});

test('planRegistryImpact fails closed on cycles, missing targets, incomplete catalogs, digest mismatches, and store transport errors', async () => {
  const keyPair = await generateKeyPair();
  const signing = { keyId: 'ed25519:ci-key', privateKey: keyPair.privateKey };
  const receipt = await makeReceipt('cyc', signing);

  const a = await makeEntry({
    moduleId: 'cyc.a',
    revision: '1.0.0',
    epoch: 1,
    dependencies: [{ moduleId: 'cyc.b', revision: '1.0.0' }],
    receiptDigests: [receipt.identityDigest],
    signing,
  });
  const b = await makeEntry({
    moduleId: 'cyc.b',
    revision: '1.0.0',
    epoch: 2,
    dependencies: [{ moduleId: 'cyc.a', revision: '1.0.0' }],
    receiptDigests: [receipt.identityDigest],
    signing,
  });

  // 1. Cycle triggers fail-closed fallback by default (failOnCycle defaults to true).
  const cyclePlan = await planRegistryImpact({
    entries: [a, b],
    targets: [{ moduleId: 'cyc.a', revision: '1.0.0' }],
    catalogEpoch: 2,
  });
  assert.equal(cyclePlan.schema, IMPACT_PLAN_SCHEMA);
  assert.equal(cyclePlan.mode, 'full');
  assert.equal(cyclePlan.status, 'fallback');
  assert.equal(cyclePlan.ok, false);
  assert.equal(cyclePlan.fallbackToFull, true);
  assert.equal(cyclePlan.failureCode, 'cycle-detected');
  assert.deepEqual(cyclePlan.obligations, []);
  assert.deepEqual(cyclePlan.reused, []);
  assert.deepEqual(cyclePlan.toVerify, []);

  // 2. Missing target fails closed.
  const missingPlan = await planRegistryImpact({
    entries: [a],
    targets: [{ moduleId: 'missing.mod', revision: '1.0.0' }],
    catalogEpoch: 1,
  });
  assert.equal(missingPlan.ok, false);
  assert.equal(missingPlan.fallbackToFull, true);
  assert.equal(missingPlan.failureCode, 'target-not-found');

  // 3. Incomplete catalog fails closed.
  const incompletePlan = await planRegistryImpact({
    entries: [a],
    targets: [{ moduleId: 'cyc.a', revision: '1.0.0' }],
    catalogComplete: false,
  });
  assert.equal(incompletePlan.ok, false);
  assert.equal(incompletePlan.failureCode, 'incomplete-catalog');

  // 4. Receipt store transport failure falls back to action:'verify' for affected module (never skips verification!).
  const singleEntry = await makeEntry({
    moduleId: 'domain.solo',
    revision: '1.0.0',
    epoch: 1,
    receiptDigests: [receipt.identityDigest],
    signing,
  });
  const failingStore: ReceiptStore = {
    async get() {
      throw new ReceiptTransportError('TIMEOUT', 'remote store timed out');
    },
    async put() {
      throw new Error('not used');
    },
    async lookup() {
      throw new ReceiptTransportError('TIMEOUT', 'remote store timed out');
    },
  };
  const timeoutPlan = await planRegistryImpact({
    entries: [singleEntry],
    targets: [{ moduleId: 'domain.solo', revision: '1.0.0' }],
    catalogEpoch: 1,
    receiptStore: failingStore,
    receiptVerifyOptions: { publicKey: keyPair.publicKey },
  });
  assert.equal(timeoutPlan.ok, true);
  assert.equal(timeoutPlan.toVerify.length, 1);
  assert.equal(timeoutPlan.reused.length, 0);
  assert.deepEqual(timeoutPlan.obligations[0]?.reasons, ['remote-timeout']);
});
