import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from 'node:crypto';
import test from 'node:test';
import {
  DEFAULT_REVERSE_DEP_MAX_DEPTH,
  DEFAULT_REVERSE_DEP_MAX_NODES,
  MODULE_MANIFEST_SCHEMA,
  MODULE_MANIFEST_SIGNATURE_PREFIX,
  RELEASE_CATALOG_ENTRY_SCHEMA,
  RELEASE_CATALOG_ENTRY_SIGNATURE_PREFIX,
  REVERSE_DEP_RESULT_SCHEMA,
  canonicalJson,
  catalogEntriesEquivalentForPut,
  catalogEntrySigningMessage,
  createModuleManifest,
  createReleaseCatalogEntry,
  createReleaseCatalogEntryFromManifest,
  createWebCryptoReceiptCrypto,
  decodeModuleManifest,
  decodeReleaseCatalogEntry,
  decodeReverseDepResult,
  extractReverseEdges,
  extractSha256Hex,
  manifestObjectKey,
  manifestSigningBytes,
  manifestSigningMessage,
  manifestsEquivalentForPut,
  resolveReverseDependencies,
  verifyModuleManifest,
  verifyReleaseCatalogEntry,
} from '../src/registry/index.ts';
import type {
  ModuleManifestV1,
  ReceiptCrypto,
  ReleaseCatalogEntryV1,
  Sha256Digest,
} from '../src/registry/index.ts';

function sha256Digest(text: string): Sha256Digest {
  return `sha256:${createHash('sha256').update(text).digest('hex')}`;
}

const nodeCrypto: ReceiptCrypto = {
  sha256(bytes: Uint8Array): string {
    return createHash('sha256').update(bytes).digest('hex');
  },
  signEd25519(message: Uint8Array, privateKey: unknown): Uint8Array {
    return new Uint8Array(nodeSign(null, Buffer.from(message), privateKey as Parameters<typeof nodeSign>[2]));
  },
  verifyEd25519(message: Uint8Array, signature: Uint8Array, publicKey: unknown): boolean {
    return nodeVerify(
      null,
      Buffer.from(message),
      publicKey as Parameters<typeof nodeVerify>[2],
      Buffer.from(signature),
    );
  },
};

async function makeEntry(options: {
  readonly moduleId: string;
  readonly revision?: string;
  readonly kind?: 'step' | 'artifact' | 'workflow' | 'package';
  readonly dependencies?: readonly { readonly moduleId: string; readonly revision: string; readonly manifestDigest?: Sha256Digest }[];
  readonly epoch?: number;
  readonly status?: 'active' | 'deprecated' | 'yanked';
  readonly manifestDigest?: Sha256Digest;
}): Promise<ReleaseCatalogEntryV1> {
  const revision = options.revision ?? '1.0.0';
  return createReleaseCatalogEntry({
    moduleId: options.moduleId,
    revision,
    kind: options.kind ?? 'step',
    manifestDigest: options.manifestDigest ?? sha256Digest(`manifest:${options.moduleId}@${revision}`),
    contentDigest: sha256Digest(`content:${options.moduleId}@${revision}`),
    epoch: options.epoch ?? 1,
    status: options.status ?? 'active',
    dependencies: options.dependencies ?? [],
    receiptDigests: [],
    recordedAt: '2026-12-31T00:00:00.000Z',
    crypto: nodeCrypto,
  });
}

test('ModuleManifestV1 canonicalizes inputs deterministically, computes sharded object keys, and verifies Ed25519 signatures', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const receiptA = sha256Digest('receipt-a');
  const receiptB = sha256Digest('receipt-b');
  const depA = { moduleId: '@typicalday/core-step', revision: '1.0.0', manifestDigest: sha256Digest('dep-a'), kind: 'step' as const };
  const depB = { moduleId: 'domain.pricing', revision: '2.1.0', manifestDigest: sha256Digest('dep-b'), kind: 'contract' as const };
  const fileA = { path: 'a/handler.ts', role: 'handler', digest: sha256Digest('a') };
  const fileB = { path: 'b/contract.ts', role: 'contract', digest: sha256Digest('b') };

  const first = await createModuleManifest({
    moduleId: 'workflow.checkout',
    revision: '1.2.3',
    kind: 'workflow',
    contentDigest: sha256Digest('checkout-bundle'),
    dependencies: [depB, depA],
    receiptDigests: [receiptB, receiptA],
    files: [fileB, fileA],
    publishedAt: '2026-12-31T00:00:00.000Z',
    provenance: {
      commit: 'a'.repeat(40),
      repository: 'typicalday/owenbound',
      tool: 'owenbound-registry',
      toolVersion: '0.1.0-rc.5',
    },
    crypto: nodeCrypto,
    signing: { keyId: 'ci-key-1', privateKey },
  });

  const second = await createModuleManifest({
    moduleId: 'workflow.checkout',
    revision: '1.2.3',
    kind: 'workflow',
    contentDigest: sha256Digest('checkout-bundle'),
    dependencies: [depA, depB],
    receiptDigests: [receiptA, receiptB],
    files: [fileA, fileB],
    publishedAt: '2026-12-31T00:00:00.000Z',
    provenance: {
      commit: 'a'.repeat(40),
      repository: 'typicalday/owenbound',
      tool: 'owenbound-registry',
      toolVersion: '0.1.0-rc.5',
    },
    crypto: nodeCrypto,
    signing: { keyId: 'ci-key-1', privateKey },
  });

  assert.equal(first.schema, MODULE_MANIFEST_SCHEMA);
  assert.equal(canonicalJson(first), canonicalJson(second));
  assert.equal(first.integrity.digest, second.integrity.digest);
  assert.equal(manifestsEquivalentForPut(first, second), true);

  const hex = extractSha256Hex(first.integrity.digest);
  assert.equal(manifestObjectKey(first.integrity.digest), `manifests/v1/${hex.slice(0, 2)}/${hex}.json`);
  assert.equal(manifestObjectKey(first.integrity.digest, '/prod/registry/'), `prod/registry/manifests/v1/${hex.slice(0, 2)}/${hex}.json`);
  assert.equal(manifestSigningMessage(first.integrity.digest), `${MODULE_MANIFEST_SIGNATURE_PREFIX}${first.integrity.digest}`);

  const verified = await verifyModuleManifest(first, {
    crypto: nodeCrypto,
    publicKey,
    expectedKeyId: 'ci-key-1',
    expectedDigest: first.integrity.digest,
    expectedModuleId: 'workflow.checkout',
    expectedRevision: '1.2.3',
  });
  assert.equal(verified.ok, true);
  if (verified.ok) {
    assert.equal(verified.signed, true);
    assert.equal(verified.signatureVerified, true);
    assert.equal(verified.keyId, 'ci-key-1');
  }

  // Unsigned vs signed manifest must not be considered equivalent for immutable put.
  const unsigned = await createModuleManifest({
    moduleId: 'workflow.checkout',
    revision: '1.2.3',
    kind: 'workflow',
    contentDigest: sha256Digest('checkout-bundle'),
    dependencies: [depA, depB],
    receiptDigests: [receiptA, receiptB],
    files: [fileA, fileB],
    publishedAt: '2026-12-31T00:00:00.000Z',
    provenance: {
      commit: 'a'.repeat(40),
      repository: 'typicalday/owenbound',
      tool: 'owenbound-registry',
      toolVersion: '0.1.0-rc.5',
    },
    crypto: nodeCrypto,
  });
  assert.equal(unsigned.integrity.digest, first.integrity.digest);
  assert.equal(manifestsEquivalentForPut(unsigned, first), false);
});

test('ModuleManifestV1 fails closed on tampering, domain-prefix omission, wrong key, and schema violations', async () => {
  const keyA = generateKeyPairSync('ed25519');
  const keyB = generateKeyPairSync('ed25519');

  const manifest = await createModuleManifest({
    moduleId: 'step.assess',
    revision: '1.0.0',
    kind: 'step',
    contentDigest: sha256Digest('assess'),
    publishedAt: '2026-12-31T00:00:00.000Z',
    provenance: { commit: null, tool: 'owenbound-registry', toolVersion: '0.1.0-rc.5' },
    crypto: nodeCrypto,
    signing: { keyId: 'key-a', privateKey: keyA.privateKey },
  });

  // 1. Payload tampering -> manifest-digest-mismatch
  const tampered = await verifyModuleManifest(
    { ...manifest, contentDigest: sha256Digest('tampered') },
    { crypto: nodeCrypto, publicKey: keyA.publicKey },
  );
  assert.deepEqual(tampered.ok ? null : tampered.code, 'manifest-digest-mismatch');

  // 2. Wrong verification key -> invalid-signature
  const wrongKey = await verifyModuleManifest(manifest, { crypto: nodeCrypto, publicKey: keyB.publicKey });
  assert.deepEqual(wrongKey.ok ? null : wrongKey.code, 'invalid-signature');

  // 3. Unknown keyId in key map -> unknown-key
  const unknownKey = await verifyModuleManifest(manifest, {
    crypto: nodeCrypto,
    publicKeys: { 'key-b': keyB.publicKey },
  });
  assert.deepEqual(unknownKey.ok ? null : unknownKey.code, 'unknown-key');

  // 4. Signature without domain prefix -> invalid-signature
  const rawSigWithoutPrefix = new Uint8Array(
    nodeSign(null, Buffer.from(manifest.integrity.digest, 'utf8'), keyA.privateKey),
  );
  const badDomainSig = Buffer.from(rawSigWithoutPrefix).toString('base64url');
  const missingPrefixResult = await verifyModuleManifest(
    { ...manifest, signature: { algorithm: 'ed25519', keyId: 'key-a', value: badDomainSig } },
    { crypto: nodeCrypto, publicKey: keyA.publicKey },
  );
  assert.deepEqual(missingPrefixResult.ok ? null : missingPrefixResult.code, 'invalid-signature');

  // 5. Unsigned manifest rejected when public key, expectedKeyId, or requireSignature is set
  const unsigned: ModuleManifestV1 = await createModuleManifest({
    moduleId: 'step.assess',
    revision: '1.0.0',
    kind: 'step',
    contentDigest: sha256Digest('assess'),
    publishedAt: '2026-12-31T00:00:00.000Z',
    provenance: { commit: null, tool: 'owenbound-registry', toolVersion: '0.1.0-rc.5' },
    crypto: nodeCrypto,
  });
  const missingSig = await verifyModuleManifest(unsigned, { crypto: nodeCrypto, publicKey: keyA.publicKey });
  assert.deepEqual(missingSig.ok ? null : missingSig.code, 'missing-signature');

  // 5b. expectedKeyId without publicKey must fail closed for mismatched keyId, unverified key, and unsigned manifests
  const mismatchKeyIdNoKey = await verifyModuleManifest(manifest, {
    crypto: nodeCrypto,
    expectedKeyId: 'different-key',
  });
  assert.deepEqual(mismatchKeyIdNoKey.ok ? null : mismatchKeyIdNoKey.code, 'unknown-key');
  const matchKeyIdNoKey = await verifyModuleManifest(manifest, {
    crypto: nodeCrypto,
    expectedKeyId: 'key-a',
  });
  assert.deepEqual(matchKeyIdNoKey.ok ? null : matchKeyIdNoKey.code, 'unknown-key');
  const unsignedExpectedKeyId = await verifyModuleManifest(unsigned, {
    crypto: nodeCrypto,
    expectedKeyId: 'key-a',
  });
  assert.deepEqual(unsignedExpectedKeyId.ok ? null : unsignedExpectedKeyId.code, 'missing-signature');

  // 6. Expected module/digest mismatch
  const wrongModule = await verifyModuleManifest(manifest, {
    crypto: nodeCrypto,
    publicKey: keyA.publicKey,
    expectedModuleId: 'other.module',
  });
  assert.deepEqual(wrongModule.ok ? null : wrongModule.code, 'expected-module-mismatch');
  const wrongDigest = await verifyModuleManifest(manifest, {
    crypto: nodeCrypto,
    publicKey: keyA.publicKey,
    expectedDigest: sha256Digest('other'),
  });
  assert.deepEqual(wrongDigest.ok ? null : wrongDigest.code, 'expected-digest-mismatch');

  // 7. Schema violations (traversal in moduleId, extra properties)
  assert.throws(() => decodeModuleManifest({ ...manifest, extraField: true }), /unexpected property/u);
  await assert.rejects(
    () => createModuleManifest({
      moduleId: '../escape',
      revision: '1.0.0',
      kind: 'step',
      contentDigest: sha256Digest('x'),
      publishedAt: '2026-12-31T00:00:00.000Z',
      provenance: { commit: null, tool: 'owenbound-registry', toolVersion: '0.1.0-rc.5' },
      crypto: nodeCrypto,
    }),
    /static module label/u,
  );
});

test('ReleaseCatalogEntryV1 supports WebCrypto Ed25519 signing, domain separation, and equivalence checks', async () => {
  const webCrypto = createWebCryptoReceiptCrypto();
  const keyPair = await globalThis.crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);

  const manifest = await createModuleManifest({
    moduleId: 'domain.rate',
    revision: '1.0.0',
    kind: 'step',
    contentDigest: sha256Digest('rate-step'),
    publishedAt: '2026-12-31T00:00:00.000Z',
    provenance: { commit: 'b'.repeat(40), tool: 'owenbound-registry', toolVersion: '0.1.0-rc.5' },
    crypto: webCrypto,
    signing: { keyId: 'web-key-1', privateKey: keyPair.privateKey },
  });

  const entry = await createReleaseCatalogEntryFromManifest({
    manifest,
    epoch: 7,
    crypto: webCrypto,
    signing: { keyId: 'web-key-1', privateKey: keyPair.privateKey },
  });

  assert.equal(entry.schema, RELEASE_CATALOG_ENTRY_SCHEMA);
  assert.equal(entry.manifestDigest, manifest.integrity.digest);
  assert.equal(entry.epoch, 7);
  assert.equal(catalogEntrySigningMessage(entry.integrity.digest), `${RELEASE_CATALOG_ENTRY_SIGNATURE_PREFIX}${entry.integrity.digest}`);

  const verified = await verifyReleaseCatalogEntry(entry, {
    crypto: webCrypto,
    publicKey: keyPair.publicKey,
    expectedManifestDigest: manifest.integrity.digest,
    expectedEpoch: 7,
  });
  assert.equal(verified.ok, true);
  if (verified.ok) {
    assert.equal(verified.signatureVerified, true);
    assert.equal(verified.keyId, 'web-key-1');
  }

  // Cross-domain signature replay: signing the entry digest with the MANIFEST prefix must fail!
  const crossDomainSig = await webCrypto.signEd25519!(manifestSigningBytes(entry.integrity.digest), keyPair.privateKey);
  const replayed = await verifyReleaseCatalogEntry(
    {
      ...entry,
      signature: {
        algorithm: 'ed25519',
        keyId: 'web-key-1',
        value: Buffer.from(crossDomainSig).toString('base64url'),
      },
    },
    { crypto: webCrypto, publicKey: keyPair.publicKey },
  );
  assert.deepEqual(replayed.ok ? null : replayed.code, 'invalid-signature');

  // Epoch mismatch fails closed.
  const wrongEpoch = await verifyReleaseCatalogEntry(entry, {
    crypto: webCrypto,
    publicKey: keyPair.publicKey,
    expectedEpoch: 8,
  });
  assert.deepEqual(wrongEpoch.ok ? null : wrongEpoch.code, 'expected-epoch-mismatch');

  // expectedKeyId without publicKey must fail closed on catalog entries (mismatched keyId, no key, and unsigned).
  const catalogMismatchKeyIdNoKey = await verifyReleaseCatalogEntry(entry, {
    crypto: webCrypto,
    expectedKeyId: 'different-key',
  });
  assert.deepEqual(catalogMismatchKeyIdNoKey.ok ? null : catalogMismatchKeyIdNoKey.code, 'unknown-key');
  const catalogMatchKeyIdNoKey = await verifyReleaseCatalogEntry(entry, {
    crypto: webCrypto,
    expectedKeyId: 'web-key-1',
  });
  assert.deepEqual(catalogMatchKeyIdNoKey.ok ? null : catalogMatchKeyIdNoKey.code, 'unknown-key');
  const unsignedEntry = await createReleaseCatalogEntryFromManifest({
    manifest,
    epoch: 7,
    crypto: webCrypto,
  });
  const catalogUnsignedExpectedKeyId = await verifyReleaseCatalogEntry(unsignedEntry, {
    crypto: webCrypto,
    expectedKeyId: 'web-key-1',
  });
  assert.deepEqual(catalogUnsignedExpectedKeyId.ok ? null : catalogUnsignedExpectedKeyId.code, 'missing-signature');

  const decoded = decodeReleaseCatalogEntry(JSON.parse(canonicalJson(entry)));
  assert.equal(catalogEntriesEquivalentForPut(entry, decoded), true);
});

test('resolveReverseDependencies resolves diamond DAGs deterministically and is invariant to input permutation', async () => {
  const a = await makeEntry({ moduleId: 'core.a', revision: '1.0.0', kind: 'artifact' });
  const b = await makeEntry({
    moduleId: 'step.b',
    revision: '1.0.0',
    dependencies: [{ moduleId: 'core.a', revision: '1.0.0', manifestDigest: a.manifestDigest }],
  });
  const c = await makeEntry({
    moduleId: 'step.c',
    revision: '1.0.0',
    dependencies: [{ moduleId: 'core.a', revision: '1.0.0', manifestDigest: a.manifestDigest }],
  });
  const d = await makeEntry({
    moduleId: 'wf.d',
    revision: '2.0.0',
    kind: 'workflow',
    dependencies: [
      { moduleId: 'step.c', revision: '1.0.0', manifestDigest: c.manifestDigest },
      { moduleId: 'step.b', revision: '1.0.0', manifestDigest: b.manifestDigest },
    ],
  });
  const unrelated = await makeEntry({ moduleId: 'other.z', revision: '1.0.0' });

  const forward = resolveReverseDependencies({
    entries: [a, b, c, d, unrelated],
    targets: [{ moduleId: 'core.a', revision: '1.0.0' }],
    catalogEpoch: 5,
  });
  const reversed = resolveReverseDependencies({
    entries: [unrelated, d, c, b, a],
    targets: [{ moduleId: 'core.a', revision: '1.0.0' }],
    catalogEpoch: 5,
  });

  assert.equal(forward.schema, REVERSE_DEP_RESULT_SCHEMA);
  assert.equal(forward.status, 'resolved');
  assert.equal(forward.ok, true);
  assert.equal(forward.fallbackToFull, false);
  assert.equal(forward.cycleDetected, false);
  assert.deepEqual(forward.cycles, []);
  assert.equal(canonicalJson(forward), canonicalJson(reversed));

  assert.deepEqual(
    forward.directDependents.map((item) => item.moduleId),
    ['step.b', 'step.c'],
  );
  assert.deepEqual(
    forward.transitiveDependents.map((item) => ({ id: item.moduleId, depth: item.depth, via: item.via.map((v) => v.moduleId) })),
    [
      { id: 'step.b', depth: 1, via: ['core.a'] },
      { id: 'step.c', depth: 1, via: ['core.a'] },
      { id: 'wf.d', depth: 2, via: ['step.b', 'step.c'] },
    ],
  );
  assert.deepEqual(
    forward.affectedModules.map((m) => m.moduleId),
    ['core.a', 'step.b', 'step.c', 'wf.d'],
  );

  // Round-trip decode validation.
  const decoded = decodeReverseDepResult(JSON.parse(canonicalJson(forward)));
  assert.equal(canonicalJson(decoded), canonicalJson(forward));

  // extractReverseEdges produces deterministic sorted edges.
  const edges = extractReverseEdges(d);
  assert.deepEqual(
    edges.map((e) => `${e.targetModuleId}@${e.targetRevision} <- ${e.dependentModuleId}@${e.dependentRevision}`),
    ['step.b@1.0.0 <- wf.d@2.0.0', 'step.c@1.0.0 <- wf.d@2.0.0'],
  );
});

test('resolveReverseDependencies is cycle-safe for self-loops and multi-node cycles and supports failOnCycle', async () => {
  // 3-node cycle: A -> B -> C -> A (so reverse edges: A <- C <- B <- A)
  const a = await makeEntry({ moduleId: 'mod.a', dependencies: [{ moduleId: 'mod.b', revision: '1.0.0' }] });
  const b = await makeEntry({ moduleId: 'mod.b', dependencies: [{ moduleId: 'mod.c', revision: '1.0.0' }] });
  const c = await makeEntry({ moduleId: 'mod.c', dependencies: [{ moduleId: 'mod.a', revision: '1.0.0' }] });
  const leaf = await makeEntry({ moduleId: 'mod.leaf', dependencies: [{ moduleId: 'mod.c', revision: '1.0.0' }] });

  const resolved = resolveReverseDependencies({
    entries: [leaf, c, b, a],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
    catalogEpoch: 4,
  });
  const permuted = resolveReverseDependencies({
    entries: [a, b, c, leaf],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
    catalogEpoch: 4,
  });

  assert.equal(resolved.ok, true);
  assert.equal(resolved.cycleDetected, true);
  assert.equal(resolved.cycles.length, 1);
  assert.deepEqual(
    resolved.cycles[0]?.map((n) => n.moduleId),
    ['mod.a', 'mod.c', 'mod.b', 'mod.a'],
  );
  assert.equal(canonicalJson(resolved), canonicalJson(permuted));
  assert.deepEqual(
    resolved.affectedModules.map((m) => m.moduleId),
    ['mod.a', 'mod.b', 'mod.c', 'mod.leaf'],
  );

  // failOnCycle: true fails closed with empty dependents.
  const failed = resolveReverseDependencies({
    entries: [a, b, c, leaf],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
    failOnCycle: true,
  });
  assert.equal(failed.status, 'fallback');
  assert.equal(failed.ok, false);
  assert.equal(failed.fallbackToFull, true);
  assert.equal(failed.failureCode, 'cycle-detected');
  assert.equal(failed.cycleDetected, true);
  assert.deepEqual(failed.directDependents, []);
  assert.deepEqual(failed.transitiveDependents, []);
  assert.deepEqual(failed.affectedModules, []);

  // Self-loop: S -> S terminates cleanly and detects [S, S].
  const selfLoop = await makeEntry({ moduleId: 'mod.self', dependencies: [{ moduleId: 'mod.self', revision: '1.0.0' }] });
  const selfResult = resolveReverseDependencies({
    entries: [selfLoop],
    targets: [{ moduleId: 'mod.self', revision: '1.0.0' }],
  });
  assert.equal(selfResult.ok, true);
  assert.equal(selfResult.cycleDetected, true);
  assert.deepEqual(selfResult.cycles[0]?.map((n) => n.moduleId), ['mod.self', 'mod.self']);
});

test('resolveReverseDependencies fails closed on incomplete catalogs, conflicts, digest mismatches, missing targets, and budget limits', async () => {
  const a = await makeEntry({ moduleId: 'mod.a', revision: '1.0.0' });
  const b = await makeEntry({
    moduleId: 'mod.b',
    revision: '1.0.0',
    dependencies: [{ moduleId: 'mod.a', revision: '1.0.0', manifestDigest: a.manifestDigest }],
  });
  const c = await makeEntry({
    moduleId: 'mod.c',
    revision: '1.0.0',
    dependencies: [{ moduleId: 'mod.b', revision: '1.0.0', manifestDigest: b.manifestDigest }],
  });

  // 1. Incomplete catalog
  const incomplete = resolveReverseDependencies({
    entries: [a, b],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
    catalogComplete: false,
  });
  assert.equal(incomplete.ok, false);
  assert.equal(incomplete.fallbackToFull, true);
  assert.equal(incomplete.failureCode, 'incomplete-catalog');

  // 2. Duplicate conflicting catalog entries (including status-only conflict with identical digests/deps)
  const conflictingA = await makeEntry({
    moduleId: 'mod.a',
    revision: '1.0.0',
    manifestDigest: sha256Digest('different-manifest'),
  });
  const dup = resolveReverseDependencies({
    entries: [a, conflictingA],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
  });
  assert.equal(dup.ok, false);
  assert.equal(dup.failureCode, 'duplicate-entry');

  // Regression: two structurally valid duplicate entries sharing manifestDigest, integrity.digest,
  // and dependencies but differing in status (active vs yanked) must fail closed in both input orders.
  const activeDep = b;
  const yankedSameDigestDep: ReleaseCatalogEntryV1 = Object.freeze({
    ...b,
    status: 'yanked',
  });
  const dupActiveFirst = resolveReverseDependencies({
    entries: [a, activeDep, yankedSameDigestDep],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
  });
  const dupYankedFirst = resolveReverseDependencies({
    entries: [a, yankedSameDigestDep, activeDep],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
  });
  for (const res of [dupActiveFirst, dupYankedFirst]) {
    assert.equal(res.status, 'fallback');
    assert.equal(res.ok, false);
    assert.equal(res.fallbackToFull, true);
    assert.equal(res.failureCode, 'duplicate-entry');
    assert.deepEqual(res.directDependents, []);
    assert.deepEqual(res.transitiveDependents, []);
    assert.deepEqual(res.affectedModules, []);
  }
  assert.equal(canonicalJson(dupActiveFirst), canonicalJson(dupYankedFirst));

  // Identical duplicate entries still deduplicate deterministically.
  const dupIdentical = resolveReverseDependencies({
    entries: [a, b, { ...b }],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
  });
  assert.equal(dupIdentical.ok, true);
  assert.deepEqual(dupIdentical.directDependents.map((d) => d.moduleId), ['mod.b']);

  // 3. Dependency manifestDigest mismatch
  const badRef = await makeEntry({
    moduleId: 'mod.bad',
    revision: '1.0.0',
    dependencies: [{ moduleId: 'mod.a', revision: '1.0.0', manifestDigest: sha256Digest('wrong-digest') }],
  });
  const mismatch = resolveReverseDependencies({
    entries: [a, badRef],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
  });
  assert.equal(mismatch.ok, false);
  assert.equal(mismatch.failureCode, 'dependency-digest-mismatch');

  // 4. Target not found
  const missingTarget = resolveReverseDependencies({
    entries: [a, b],
    targets: [{ moduleId: 'mod.missing', revision: '1.0.0' }],
  });
  assert.equal(missingTarget.ok, false);
  assert.equal(missingTarget.failureCode, 'target-not-found');

  // 5. Unresolved dependency when requireCompleteGraph: true
  const dangling = await makeEntry({
    moduleId: 'mod.dangling',
    revision: '1.0.0',
    dependencies: [{ moduleId: 'mod.external', revision: '9.9.9' }],
  });
  const unresolved = resolveReverseDependencies({
    entries: [a, dangling],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
    requireCompleteGraph: true,
  });
  assert.equal(unresolved.ok, false);
  assert.equal(unresolved.failureCode, 'unresolved-dependency');

  // 6. Depth limit exceeded
  const depthFail = resolveReverseDependencies({
    entries: [a, b, c],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
    maxDepth: 1,
  });
  assert.equal(depthFail.ok, false);
  assert.equal(depthFail.failureCode, 'depth-limit-exceeded');
  assert.deepEqual(depthFail.transitiveDependents, []);

  // 7. Node limit exceeded
  const nodeFail = resolveReverseDependencies({
    entries: [a, b, c],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
    maxNodes: 2,
  });
  assert.equal(nodeFail.ok, false);
  assert.equal(nodeFail.failureCode, 'node-limit-exceeded');
  assert.deepEqual(nodeFail.affectedModules, []);

  // 8. Yanked exclusion vs includeYanked
  const yankedDep = await makeEntry({
    moduleId: 'mod.yanked',
    revision: '1.0.0',
    status: 'yanked',
    dependencies: [{ moduleId: 'mod.a', revision: '1.0.0' }],
  });
  const withoutYanked = resolveReverseDependencies({
    entries: [a, b, yankedDep],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
  });
  assert.deepEqual(withoutYanked.directDependents.map((d) => d.moduleId), ['mod.b']);
  const withYanked = resolveReverseDependencies({
    entries: [a, b, yankedDep],
    targets: [{ moduleId: 'mod.a', revision: '1.0.0' }],
    includeYanked: true,
  });
  assert.deepEqual(withYanked.directDependents.map((d) => d.moduleId), ['mod.b', 'mod.yanked']);

  assert.equal(DEFAULT_REVERSE_DEP_MAX_DEPTH, 64);
  assert.equal(DEFAULT_REVERSE_DEP_MAX_NODES, 10_000);
});
