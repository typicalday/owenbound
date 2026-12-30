import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from 'node:crypto';
import test from 'node:test';
import {
  MemoryReceiptStore,
  ReceiptConflictError,
  ReceiptIntegrityError,
  VERIFICATION_IDENTITY_SCHEMA,
  VERIFICATION_RECEIPT_SCHEMA,
  VERIFICATION_RECEIPT_SIGNATURE_PREFIX,
  canonicalizeVerificationIdentity,
  computeIdentityDigest,
  createVerificationIdentity,
  createVerificationReceipt,
  createWebCryptoReceiptCrypto,
  decodeBase64Url,
  decodeVerificationReceipt,
  encodeBase64Url,
  extractSha256Hex,
  isSha256Digest,
  receiptSigningMessage,
  validateVerificationIdentity,
  verifyVerificationReceipt,
} from '../src/verification/index.ts';
import type { ReceiptCrypto, Sha256Digest, VerificationIdentityV1 } from '../src/verification/index.ts';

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

function sampleIdentity(): VerificationIdentityV1 {
  return createVerificationIdentity({
    subject: {
      kind: 'unit',
      suite: 'steps/assess-request/run.test.ts',
      owner: 'steps/assess-request/run.ts',
    },
    files: [
      { path: 'steps/assess-request/run.ts', role: 'handler', digest: sha256Digest('export const assess = () => {};') },
      { path: 'steps/assess-request/contract.ts', role: 'contract', digest: sha256Digest('export type Assess = unknown;') },
      { path: 'steps/assess-request/run.test.ts', role: 'unit', digest: sha256Digest('test("ok", () => {});') },
      { path: '.owenflow-policy.json', role: 'policy', digest: sha256Digest('{"steps":[]}') },
    ],
    runtime: {
      node: 'v22.23.3',
      platform: 'darwin',
      arch: 'arm64',
      owenflowVersion: '0.1.0-rc.4',
      owenflowDigest: sha256Digest('owenflow-runtime'),
      runnerArgs: ['--disable-warning=ExperimentalWarning', '--experimental-strip-types', '--test'],
    },
    policyDigest: sha256Digest('{"steps":[]}'),
    toolVersion: '0.1.0-rc.4',
  });
}

test('createVerificationIdentity normalizes file ordering and produces deterministic RFC 8785 SHA-256 digests', async () => {
  const first = sampleIdentity();
  assert.equal(first.schema, VERIFICATION_IDENTITY_SCHEMA);
  assert.deepEqual(first.files.map((file) => file.path), [
    '.owenflow-policy.json',
    'steps/assess-request/contract.ts',
    'steps/assess-request/run.test.ts',
    'steps/assess-request/run.ts',
  ]);

  const reversed = createVerificationIdentity({
    subject: {
      kind: 'unit',
      suite: 'steps/assess-request/run.test.ts',
      owner: 'steps/assess-request/run.ts',
    },
    files: [...first.files].reverse(),
    runtime: first.runtime,
    policyDigest: first.policyDigest,
    toolVersion: first.toolVersion,
  });

  assert.equal(canonicalizeVerificationIdentity(first), canonicalizeVerificationIdentity(reversed));
  const digestA = await computeIdentityDigest(first, nodeCrypto);
  const digestB = await computeIdentityDigest(reversed, nodeCrypto);
  assert.equal(digestA, digestB);
  assert.ok(isSha256Digest(digestA));
  assert.equal(extractSha256Hex(digestA).length, 64);

  // Changing 1 byte in any file digest changes the identity digest.
  const modified = createVerificationIdentity({
    ...first,
    files: first.files.map((file) => (
      file.path === 'steps/assess-request/run.ts'
        ? { ...file, digest: sha256Digest('export const assess = () => { return 1; };') }
        : file
    )),
  });
  const digestModified = await computeIdentityDigest(modified, nodeCrypto);
  assert.notEqual(digestModified, digestA);
});

test('validateVerificationIdentity rejects malformed schemas, unsorted/duplicate files, traversal, and extra properties', () => {
  const valid = sampleIdentity();
  assert.throws(() => validateVerificationIdentity({ ...valid, schema: 'wrong.v1' }), /schema/);
  assert.throws(() => validateVerificationIdentity({ ...valid, extra: true }), /unexpected property/);
  assert.throws(() => validateVerificationIdentity({ ...valid, files: [] }), /non-empty array/);
  assert.throws(() => validateVerificationIdentity({
    ...valid,
    files: [valid.files[1], valid.files[0]],
  }), /strictly sorted/);
  assert.throws(() => validateVerificationIdentity({
    ...valid,
    files: [valid.files[0], valid.files[0]],
  }), /strictly sorted/);
  assert.throws(() => validateVerificationIdentity({
    ...valid,
    files: [{ path: '../escape.ts', role: 'handler', digest: sha256Digest('x') }],
  }), /dot traversal/);
  assert.throws(() => validateVerificationIdentity({
    ...valid,
    files: [{ path: '/abs/escape.ts', role: 'handler', digest: sha256Digest('x') }],
  }), /relative POSIX path/);
  assert.throws(() => validateVerificationIdentity({
    ...valid,
    subject: { kind: 'unit', suite: 'steps/a/run.test.ts' },
  }), /owner is required/);
  assert.throws(() => validateVerificationIdentity({
    ...valid,
    subject: { kind: 'acceptance', suite: 'workflow.test.ts' },
  }), /workflows is required/);
});

test('unsigned receipt creation, verification, and fail-closed tamper controls', async () => {
  const identity = sampleIdentity();
  const receipt = await createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 42, testsRun: 3 },
    provenance: {
      recordedAt: '2026-12-30T12:00:00.000Z',
      commit: 'a'.repeat(40),
      tool: 'owenflow-check',
      toolVersion: '0.1.0-rc.4',
    },
    crypto: nodeCrypto,
  });

  assert.equal(receipt.schema, VERIFICATION_RECEIPT_SCHEMA);
  assert.equal(receipt.signature, undefined);
  assert.equal(receipt.integrity.canonicalization, 'rfc8785');
  assert.equal(receipt.integrity.algorithm, 'sha256');
  assert.equal(
    receiptSigningMessage(receipt.integrity.digest),
    `${VERIFICATION_RECEIPT_SIGNATURE_PREFIX}${receipt.integrity.digest}`,
  );

  const ok = await verifyVerificationReceipt(receipt, {
    crypto: nodeCrypto,
    expectedIdentityDigest: receipt.identityDigest,
  });
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.signed, false);
    assert.equal(ok.signatureVerified, false);
  }

  // Negative control: requiring signature fails closed on unsigned receipt.
  const missingSig = await verifyVerificationReceipt(receipt, {
    crypto: nodeCrypto,
    requireSignature: true,
  });
  assert.equal(missingSig.ok, false);
  if (!missingSig.ok) assert.equal(missingSig.code, 'missing-signature');

  // Negative control: 1-byte tamper in verdict fails closed with receipt-digest-mismatch.
  const tamperedVerdict = await verifyVerificationReceipt(
    { ...receipt, verdict: { ...receipt.verdict, durationMs: 43 } },
    { crypto: nodeCrypto },
  );
  assert.equal(tamperedVerdict.ok, false);
  if (!tamperedVerdict.ok) assert.equal(tamperedVerdict.code, 'receipt-digest-mismatch');

  // Negative control: tamper in identity without updating identityDigest fails closed with identity-digest-mismatch.
  const tamperedIdentity = await verifyVerificationReceipt(
    { ...receipt, identity: { ...receipt.identity, toolVersion: '9.9.9' } },
    { crypto: nodeCrypto },
  );
  assert.equal(tamperedIdentity.ok, false);
  if (!tamperedIdentity.ok) assert.equal(tamperedIdentity.code, 'identity-digest-mismatch');

  // Negative control: expectedIdentityDigest mismatch fails closed.
  const wrongExpected = await verifyVerificationReceipt(receipt, {
    crypto: nodeCrypto,
    expectedIdentityDigest: sha256Digest('other-identity'),
  });
  assert.equal(wrongExpected.ok, false);
  if (!wrongExpected.ok) assert.equal(wrongExpected.code, 'expected-identity-mismatch');

  // Negative control: non-passing verdict fails closed.
  const failedVerdict = await verifyVerificationReceipt(
    { ...receipt, verdict: { status: 'failed', exitCode: 1, durationMs: 10 } },
    { crypto: nodeCrypto },
  );
  assert.equal(failedVerdict.ok, false);
  if (!failedVerdict.ok) assert.equal(failedVerdict.code, 'invalid-verdict');

  // Negative control: extra unknown top-level field fails closed.
  const extraField = await verifyVerificationReceipt(
    { ...receipt, forged: true },
    { crypto: nodeCrypto },
  );
  assert.equal(extraField.ok, false);
  if (!extraField.ok) assert.equal(extraField.code, 'invalid-schema');
});

test('Ed25519 signing binds exact domain-separated message and fails closed on wrong key or signature tamper', async () => {
  const identity = sampleIdentity();
  const keyPairA = generateKeyPairSync('ed25519');
  const keyPairB = generateKeyPairSync('ed25519');

  const signedReceipt = await createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 18 },
    provenance: {
      recordedAt: '2026-12-30T12:05:00.000Z',
      commit: 'b'.repeat(40),
      tool: 'owenflow-check',
      toolVersion: '0.1.0-rc.4',
    },
    crypto: nodeCrypto,
    signing: {
      keyId: 'key-a',
      privateKey: keyPairA.privateKey,
    },
  });

  assert.ok(signedReceipt.signature);
  assert.equal(signedReceipt.signature.algorithm, 'ed25519');
  assert.equal(signedReceipt.signature.keyId, 'key-a');

  // Independently verify exact signed message bytes using node:crypto directly.
  const exactMessage = Buffer.from(`owenflow.verification-receipt.v1\n${signedReceipt.integrity.digest}`, 'utf8');
  const rawSig = decodeBase64Url(signedReceipt.signature.value);
  assert.equal(rawSig.length, 64);
  assert.equal(nodeVerify(null, exactMessage, keyPairA.publicKey, Buffer.from(rawSig)), true);

  // Valid verification with matching key.
  const verified = await verifyVerificationReceipt(signedReceipt, {
    crypto: nodeCrypto,
    publicKey: keyPairA.publicKey,
    expectedKeyId: 'key-a',
  });
  assert.equal(verified.ok, true);
  if (verified.ok) {
    assert.equal(verified.signed, true);
    assert.equal(verified.signatureVerified, true);
    assert.equal(verified.keyId, 'key-a');
  }

  // Valid verification via publicKeys lookup map.
  const mapVerified = await verifyVerificationReceipt(signedReceipt, {
    crypto: nodeCrypto,
    publicKeys: new Map([['key-a', keyPairA.publicKey]]),
  });
  assert.equal(mapVerified.ok, true);

  // Negative control: wrong public key fails closed.
  const wrongKey = await verifyVerificationReceipt(signedReceipt, {
    crypto: nodeCrypto,
    publicKey: keyPairB.publicKey,
  });
  assert.equal(wrongKey.ok, false);
  if (!wrongKey.ok) assert.equal(wrongKey.code, 'invalid-signature');

  // Negative control: unknown keyId fails closed.
  const unknownKey = await verifyVerificationReceipt(signedReceipt, {
    crypto: nodeCrypto,
    publicKeys: { 'key-other': keyPairA.publicKey },
  });
  assert.equal(unknownKey.ok, false);
  if (!unknownKey.ok) assert.equal(unknownKey.code, 'unknown-key');

  // Negative control: 1-bit flip in Ed25519 signature fails closed.
  const flippedBytes = new Uint8Array(rawSig);
  flippedBytes[0] = flippedBytes[0]! ^ 0x01;
  const tamperedSig = await verifyVerificationReceipt(
    {
      ...signedReceipt,
      signature: { ...signedReceipt.signature, value: encodeBase64Url(flippedBytes) },
    },
    { crypto: nodeCrypto, publicKey: keyPairA.publicKey },
  );
  assert.equal(tamperedSig.ok, false);
  if (!tamperedSig.ok) assert.equal(tamperedSig.code, 'invalid-signature');

  // Negative control: signature over digest WITHOUT domain prefix fails closed.
  const bareDigestSig = new Uint8Array(
    nodeSign(null, Buffer.from(signedReceipt.integrity.digest, 'utf8'), keyPairA.privateKey),
  );
  const wrongDomain = await verifyVerificationReceipt(
    {
      ...signedReceipt,
      signature: { ...signedReceipt.signature, value: encodeBase64Url(bareDigestSig) },
    },
    { crypto: nodeCrypto, publicKey: keyPairA.publicKey },
  );
  assert.equal(wrongDomain.ok, false);
  if (!wrongDomain.ok) assert.equal(wrongDomain.code, 'invalid-signature');
});

test('MemoryReceiptStore enforces idempotent puts, immutability, and rejects unsigned->signed overwrite', async () => {
  const identity = sampleIdentity();
  const keyPair = generateKeyPairSync('ed25519');
  const store = new MemoryReceiptStore({ crypto: nodeCrypto });

  const unsignedReceipt = await createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 11 },
    provenance: {
      recordedAt: '2026-12-30T12:10:00.000Z',
      commit: 'c'.repeat(40),
      tool: 'owenflow-check',
      toolVersion: '0.1.0-rc.4',
    },
    crypto: nodeCrypto,
  });

  assert.equal(await store.has(unsignedReceipt.identityDigest), false);
  assert.equal(await store.get(unsignedReceipt.identityDigest), null);

  const firstPut = await store.put(unsignedReceipt);
  assert.equal(firstPut.status, 'written');
  assert.equal(store.size(), 1);
  assert.equal(await store.has(unsignedReceipt.identityDigest), true);

  // Re-putting identical receipt is idempotent ('existing').
  const secondPut = await store.put(decodeVerificationReceipt(JSON.parse(JSON.stringify(unsignedReceipt))));
  assert.equal(secondPut.status, 'existing');

  // Attempting to overwrite unsigned receipt with a signed receipt for same identityDigest must fail closed.
  const signedSamePayload = await createVerificationReceipt({
    identity,
    verdict: unsignedReceipt.verdict,
    provenance: unsignedReceipt.provenance,
    crypto: nodeCrypto,
    signing: { keyId: 'key-a', privateKey: keyPair.privateKey },
  });
  assert.equal(signedSamePayload.identityDigest, unsignedReceipt.identityDigest);
  assert.equal(signedSamePayload.integrity.digest, unsignedReceipt.integrity.digest);
  await assert.rejects(() => store.put(signedSamePayload), ReceiptConflictError);

  // Attempting to overwrite with a different receipt digest for the same identityDigest must fail closed.
  const differentTimestamp = await createVerificationReceipt({
    identity,
    verdict: unsignedReceipt.verdict,
    provenance: { ...unsignedReceipt.provenance, recordedAt: '2026-12-30T12:11:00.000Z' },
    crypto: nodeCrypto,
  });
  await assert.rejects(() => store.put(differentTimestamp), ReceiptConflictError);

  // Attempting to store a tampered receipt fails closed with ReceiptIntegrityError.
  await assert.rejects(
    () => store.put({ ...unsignedReceipt, verdict: { ...unsignedReceipt.verdict, durationMs: 999 } }),
    ReceiptIntegrityError,
  );

  // Lookup succeeds without key and fails closed when publicKey is required.
  const hit = await store.lookup(unsignedReceipt.identityDigest);
  assert.equal(hit.status, 'hit');
  const missUnsigned = await store.lookup(unsignedReceipt.identityDigest, { publicKey: keyPair.publicKey });
  assert.equal(missUnsigned.status, 'miss');
  if (missUnsigned.status === 'miss') assert.equal(missUnsigned.reason, 'missing-signature');
});

test('createWebCryptoReceiptCrypto works end-to-end for SHA-256 and Ed25519 signing/verification', async () => {
  const webCrypto = createWebCryptoReceiptCrypto();
  const keyPair = await globalThis.crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const identity = sampleIdentity();

  const receipt = await createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 7 },
    provenance: {
      recordedAt: '2026-12-30T12:15:00.000Z',
      commit: null,
      tool: 'owenflow-check',
      toolVersion: '0.1.0-rc.4',
    },
    crypto: webCrypto,
    signing: { keyId: 'webcrypto-key', privateKey: keyPair.privateKey },
  });

  // Digest matches nodeCrypto byte-for-byte.
  assert.equal(receipt.identityDigest, await computeIdentityDigest(identity, nodeCrypto));

  const verified = await verifyVerificationReceipt(receipt, {
    crypto: webCrypto,
    publicKey: keyPair.publicKey,
    expectedIdentityDigest: receipt.identityDigest,
  });
  assert.equal(verified.ok, true);
  if (verified.ok) {
    assert.equal(verified.signatureVerified, true);
  }
});
