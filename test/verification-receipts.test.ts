import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from 'node:crypto';
import test from 'node:test';
import {
  CompositeReceiptStore,
  HttpReceiptStore,
  MemoryReceiptStore,
  R2ReceiptStore,
  ReceiptConflictError,
  ReceiptIntegrityError,
  ReceiptTransportError,
  VERIFICATION_IDENTITY_SCHEMA,
  VERIFICATION_RECEIPT_SCHEMA,
  VERIFICATION_RECEIPT_SIGNATURE_PREFIX,
  canonicalJson,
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
  normalizeRemoteReceiptTrustPolicy,
  receiptObjectKey,
  receiptSigningMessage,
  sanitizeRemoteStoreUrl,
  validateHttpReceiptBaseUrl,
  validateVerificationIdentity,
  verifyVerificationReceipt,
} from '../src/verification/index.ts';
import type {
  R2ReceiptBucket,
  R2ReceiptObjectBody,
  ReceiptCrypto,
  ReceiptFetch,
  RemoteReceiptTrustPolicy,
  Sha256Digest,
  VerificationIdentityV1,
  VerificationReceiptV1,
} from '../src/verification/index.ts';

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
      { path: '.owenbound-policy.json', role: 'policy', digest: sha256Digest('{"steps":[]}') },
    ],
    runtime: {
      node: 'v22.23.3',
      platform: 'darwin',
      arch: 'arm64',
      owenboundVersion: '0.1.0-rc.4',
      owenboundDigest: sha256Digest('owenbound-runtime'),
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
    '.owenbound-policy.json',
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
      tool: 'owenbound-check',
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
      tool: 'owenbound-check',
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
  const exactMessage = Buffer.from(`owenbound.verification-receipt.v1\n${signedReceipt.integrity.digest}`, 'utf8');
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
      tool: 'owenbound-check',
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
      tool: 'owenbound-check',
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

test('RemoteReceiptTrustPolicy enforces explicit signing keys or explicit allowUnsigned: true', () => {
  const keyPair = generateKeyPairSync('ed25519');

  // Valid trust policies.
  assert.equal(normalizeRemoteReceiptTrustPolicy({ publicKey: keyPair.publicKey }, nodeCrypto).requireSignature, true);
  assert.equal(
    normalizeRemoteReceiptTrustPolicy({ publicKeys: new Map([['k1', keyPair.publicKey]]) }, nodeCrypto).requireSignature,
    true,
  );
  assert.equal(
    normalizeRemoteReceiptTrustPolicy({ publicKeys: { k1: keyPair.publicKey } }, nodeCrypto).requireSignature,
    true,
  );
  assert.equal(normalizeRemoteReceiptTrustPolicy({ allowUnsigned: true }, nodeCrypto).allowUnsigned, true);

  // Invalid / ambiguous trust policies fail closed.
  for (const invalid of [
    undefined,
    null,
    {},
    { allowUnsigned: false },
    { allowUnsigned: true, publicKey: keyPair.publicKey },
    { allowUnsigned: true, publicKeys: { k1: keyPair.publicKey } },
    { allowUnsigned: true, expectedKeyId: 'k1' },
    { publicKey: keyPair.publicKey, publicKeys: { k1: keyPair.publicKey } },
    { publicKeys: {} },
    { publicKeys: new Map() },
    { publicKey: keyPair.publicKey, expectedKeyId: ' ' },
    { publicKey: keyPair.publicKey, unknownProp: true },
  ]) {
    assert.throws(() => normalizeRemoteReceiptTrustPolicy(invalid, nodeCrypto), TypeError);
  }

  // Crypto without verifyEd25519 is rejected when signatures are required.
  const hashOnlyCrypto: ReceiptCrypto = { sha256: nodeCrypto.sha256 };
  assert.throws(() => normalizeRemoteReceiptTrustPolicy({ publicKey: keyPair.publicKey }, hashOnlyCrypto), TypeError);
});

test('HttpReceiptStore enforces URL policy, trust policy, conditional PUT, and tamper/timeout/5xx/redirect/oversize controls', async () => {
  const identity = sampleIdentity();
  const keyPairA = generateKeyPairSync('ed25519');
  const keyPairB = generateKeyPairSync('ed25519');

  const signedReceipt = await createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 21 },
    provenance: {
      recordedAt: '2026-12-30T12:20:00.000Z',
      commit: 'd'.repeat(40),
      tool: 'owenbound-check',
      toolVersion: '0.1.0-rc.5',
    },
    crypto: nodeCrypto,
    signing: { keyId: 'ci-key-a', privateKey: keyPairA.privateKey },
  });

  const unsignedReceipt = await createVerificationReceipt({
    identity,
    verdict: signedReceipt.verdict,
    provenance: signedReceipt.provenance,
    crypto: nodeCrypto,
  });

  // URL policy validation.
  assert.equal(validateHttpReceiptBaseUrl('https://receipts.example.test/cache/'), 'https://receipts.example.test/cache');
  assert.equal(sanitizeRemoteStoreUrl('http://localhost:8787/r/'), 'http://localhost:8787/r');
  assert.equal(sanitizeRemoteStoreUrl('http://127.0.0.1:8787'), 'http://127.0.0.1:8787');
  assert.equal(sanitizeRemoteStoreUrl('http://[::1]:8787/prefix/'), 'http://[::1]:8787/prefix');

  for (const badUrl of [
    'http://receipts.example.test/cache',
    'http://10.0.0.5:8787/cache',
    'http://0.0.0.0:8787',
    'http://localhost.evil.test/cache',
    'file:///tmp/receipts',
    'https://user:secret@receipts.example.test/cache',
    'https://receipts.example.test/cache?token=secret',
    'https://receipts.example.test/cache#frag',
    'not-a-url',
  ]) {
    assert.throws(
      () => new HttpReceiptStore({ baseUrl: badUrl, crypto: nodeCrypto, trust: { allowUnsigned: true } }),
      TypeError,
      `expected URL rejection for ${badUrl}`,
    );
  }

  // Missing trust policy fails closed at construction.
  assert.throws(
    () => new HttpReceiptStore({
      baseUrl: 'https://receipts.example.test',
      crypto: nodeCrypto,
      trust: undefined as unknown as RemoteReceiptTrustPolicy,
    }),
    TypeError,
  );

  // In-memory mock fetch simulating conditional HTTP object store.
  const objects = new Map<string, string>();
  const observedRequests: { method: string; url: string; auth: string | null; redirect?: RequestRedirect; ifNoneMatch: string | null }[] = [];
  const authSecret = 'Bearer super-secret-ci-token-xyz';

  const mockFetch: ReceiptFetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.href;
    const headers = new Headers(init?.headers);
    const method = init?.method ?? 'GET';
    observedRequests.push({
      method,
      url,
      auth: headers.get('authorization'),
      ...(init?.redirect !== undefined ? { redirect: init.redirect } : {}),
      ifNoneMatch: headers.get('if-none-match'),
    });

    if (method === 'HEAD') {
      return new Response(null, { status: objects.has(url) ? 200 : 404 });
    }
    if (method === 'GET') {
      const value = objects.get(url);
      if (value === undefined) return new Response('Not Found', { status: 404 });
      return new Response(value, { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (method === 'PUT') {
      if (headers.get('if-none-match') === '*' && objects.has(url)) {
        return new Response('Precondition Failed', { status: 412 });
      }
      objects.set(url, String(init?.body ?? ''));
      return new Response(null, { status: 201 });
    }
    return new Response('Method Not Allowed', { status: 405 });
  };

  const store = new HttpReceiptStore({
    baseUrl: 'https://receipts.example.test/cache/',
    crypto: nodeCrypto,
    trust: { publicKey: keyPairA.publicKey },
    authorization: authSecret,
    fetch: mockFetch,
  });

  assert.equal(store.baseUrl, 'https://receipts.example.test/cache');
  const expectedUrl = `https://receipts.example.test/cache/${receiptObjectKey(signedReceipt.identityDigest)}`;
  assert.equal(store.receiptUrl(signedReceipt.identityDigest), expectedUrl);

  assert.equal(await store.has(signedReceipt.identityDigest), false);
  assert.equal(await store.get(signedReceipt.identityDigest), null);

  // Signed put succeeds with If-None-Match: *, redirect: 'error', and Authorization header.
  const putRes = await store.put(signedReceipt);
  assert.equal(putRes.status, 'written');
  const putReq = observedRequests.find((req) => req.method === 'PUT');
  assert.equal(putReq?.url, expectedUrl);
  assert.equal(putReq?.ifNoneMatch, '*');
  assert.equal(putReq?.redirect, 'error');
  assert.equal(putReq?.auth, authSecret);

  // Idempotent re-put handles 412 by verifying existing remote receipt -> 'existing'.
  const putAgain = await store.put(signedReceipt);
  assert.equal(putAgain.status, 'existing');

  // Signed get/has/lookup succeed.
  assert.equal(await store.has(signedReceipt.identityDigest), true);
  const loaded = await store.get(signedReceipt.identityDigest);
  assert.deepEqual(loaded, signedReceipt);
  const lookupHit = await store.lookup(signedReceipt.identityDigest);
  assert.equal(lookupHit.status, 'hit');
  if (lookupHit.status === 'hit') {
    assert.equal(lookupHit.signatureVerified, true);
    assert.equal(lookupHit.keyId, 'ci-key-a');
  }

  // Attempting to put an unsigned receipt into a signed-trust remote store fails closed.
  await assert.rejects(() => store.put(unsignedReceipt), ReceiptIntegrityError);

  // Conflict: different receipt for same identityDigest on 412 fails closed with ReceiptConflictError.
  const newerSigned = await createVerificationReceipt({
    identity,
    verdict: signedReceipt.verdict,
    provenance: { ...signedReceipt.provenance, recordedAt: '2026-12-30T12:25:00.000Z' },
    crypto: nodeCrypto,
    signing: { keyId: 'ci-key-a', privateKey: keyPairA.privateKey },
  });
  await assert.rejects(() => store.put(newerSigned), ReceiptConflictError);

  // Wrong verification key fails closed on both get() and lookup().
  const wrongKeyStore = new HttpReceiptStore({
    baseUrl: 'https://receipts.example.test/cache',
    crypto: nodeCrypto,
    trust: { publicKey: keyPairB.publicKey },
    fetch: mockFetch,
  });
  await assert.rejects(() => wrongKeyStore.get(signedReceipt.identityDigest), ReceiptIntegrityError);
  const wrongKeyLookup = await wrongKeyStore.lookup(signedReceipt.identityDigest);
  assert.equal(wrongKeyLookup.status, 'miss');
  if (wrongKeyLookup.status === 'miss') assert.equal(wrongKeyLookup.reason, 'invalid-signature');

  // 1-byte remote tamper fails closed with receipt-digest-mismatch.
  const originalJson = objects.get(expectedUrl)!;
  objects.set(expectedUrl, originalJson.replace('"durationMs":21', '"durationMs":22'));
  await assert.rejects(() => store.get(signedReceipt.identityDigest), ReceiptIntegrityError);
  const tamperedLookup = await store.lookup(signedReceipt.identityDigest);
  assert.equal(tamperedLookup.status, 'miss');
  if (tamperedLookup.status === 'miss') assert.equal(tamperedLookup.reason, 'receipt-digest-mismatch');

  // Unsigned remote entry fails closed under signed trust policy, but works under explicit { allowUnsigned: true }.
  objects.set(expectedUrl, canonicalJson(unsignedReceipt));
  await assert.rejects(() => store.get(unsignedReceipt.identityDigest), ReceiptIntegrityError);
  const unsignedMiss = await store.lookup(unsignedReceipt.identityDigest);
  assert.equal(unsignedMiss.status, 'miss');
  if (unsignedMiss.status === 'miss') assert.equal(unsignedMiss.reason, 'missing-signature');

  const unsignedAllowedStore = new HttpReceiptStore({
    baseUrl: 'https://receipts.example.test/cache',
    crypto: nodeCrypto,
    trust: { allowUnsigned: true },
    fetch: mockFetch,
  });
  const unsignedHit = await unsignedAllowedStore.lookup(unsignedReceipt.identityDigest);
  assert.equal(unsignedHit.status, 'hit');

  // Negative control: HTTP 5xx fails closed and NEVER leaks authSecret in errors.
  const store503 = new HttpReceiptStore({
    baseUrl: 'https://receipts.example.test/cache',
    crypto: nodeCrypto,
    trust: { publicKey: keyPairA.publicKey },
    authorization: authSecret,
    fetch: async () => new Response('Service Unavailable', { status: 503 }),
  });
  await assert.rejects(
    () => store503.get(signedReceipt.identityDigest),
    (error: unknown) => {
      assert.ok(error instanceof ReceiptTransportError);
      assert.equal(error.code, 'HTTP_ERROR');
      assert.equal(error.status, 503);
      assert.equal(error.message.includes(authSecret), false);
      return true;
    },
  );
  const miss503 = await store503.lookup(signedReceipt.identityDigest);
  assert.equal(miss503.status, 'miss');
  if (miss503.status === 'miss') {
    assert.equal(miss503.reason, 'remote-http-error');
    assert.equal(miss503.message.includes(authSecret), false);
  }

  // Negative control: HTTP redirect (302 status or fetch redirect error) fails closed.
  const storeRedirect = new HttpReceiptStore({
    baseUrl: 'https://receipts.example.test/cache',
    crypto: nodeCrypto,
    trust: { publicKey: keyPairA.publicKey },
    fetch: async () => new Response(null, { status: 302, headers: { location: 'https://evil.example.test/r.json' } }),
  });
  await assert.rejects(
    () => storeRedirect.get(signedReceipt.identityDigest),
    (error: unknown) => error instanceof ReceiptTransportError && error.code === 'REDIRECT_REJECTED',
  );
  const redirectLookup = await storeRedirect.lookup(signedReceipt.identityDigest);
  assert.equal(redirectLookup.status, 'miss');
  if (redirectLookup.status === 'miss') assert.equal(redirectLookup.reason, 'remote-redirect');

  // Negative control: timeout aborts via AbortSignal.timeout and classifies as TIMEOUT / remote-timeout.
  const storeTimeout = new HttpReceiptStore({
    baseUrl: 'https://receipts.example.test/cache',
    crypto: nodeCrypto,
    trust: { publicKey: keyPairA.publicKey },
    timeoutMs: 25,
    fetch: async (_url, init) => new Promise<Response>((_resolve, reject) => {
      const keepAlive = setTimeout(() => reject(new Error('keepAlive fallback')), 5_000);
      init?.signal?.addEventListener('abort', () => {
        clearTimeout(keepAlive);
        reject(init.signal?.reason ?? new DOMException('Timed out', 'TimeoutError'));
      });
    }),
  });
  await assert.rejects(
    () => storeTimeout.get(signedReceipt.identityDigest),
    (error: unknown) => error instanceof ReceiptTransportError && error.code === 'TIMEOUT',
  );
  const timeoutLookup = await storeTimeout.lookup(signedReceipt.identityDigest);
  assert.equal(timeoutLookup.status, 'miss');
  if (timeoutLookup.status === 'miss') assert.equal(timeoutLookup.reason, 'remote-timeout');

  // Negative control: streaming byte cap rejects chunked oversize response without Content-Length.
  let chunksEmitted = 0;
  const storeOversize = new HttpReceiptStore({
    baseUrl: 'https://receipts.example.test/cache',
    crypto: nodeCrypto,
    trust: { publicKey: keyPairA.publicKey },
    maxBytes: 128,
    fetch: async () => {
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          chunksEmitted += 1;
          controller.enqueue(new Uint8Array(64).fill(0x61));
        },
      });
      return new Response(stream, { status: 200 });
    },
  });
  await assert.rejects(
    () => storeOversize.get(signedReceipt.identityDigest),
    (error: unknown) => error instanceof ReceiptTransportError && error.code === 'RESPONSE_TOO_LARGE',
  );
  assert.ok(chunksEmitted <= 4, `Expected streaming cap to abort early, got ${chunksEmitted} chunks`);
  const oversizeLookup = await storeOversize.lookup(signedReceipt.identityDigest);
  assert.equal(oversizeLookup.status, 'miss');
  if (oversizeLookup.status === 'miss') assert.equal(oversizeLookup.reason, 'remote-oversize');
});

test('R2ReceiptStore works structurally (zero SDK) with conditional put, trust checks, prefixing, and oversize cap', async () => {
  const identity = sampleIdentity();
  const keyPairA = generateKeyPairSync('ed25519');
  const keyPairB = generateKeyPairSync('ed25519');
  const signedReceipt = await createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 14 },
    provenance: {
      recordedAt: '2026-12-30T12:30:00.000Z',
      commit: 'e'.repeat(40),
      tool: 'owenbound-check',
      toolVersion: '0.1.0-rc.5',
    },
    crypto: nodeCrypto,
    signing: { keyId: 'r2-key-a', privateKey: keyPairA.privateKey },
  });

  const bucketMap = new Map<string, string>();
  const fakeBucket: R2ReceiptBucket = {
    async head(key) {
      const val = bucketMap.get(key);
      return val === undefined ? null : { size: Buffer.byteLength(val) };
    },
    async get(key): Promise<R2ReceiptObjectBody | null> {
      const val = bucketMap.get(key);
      if (val === undefined) return null;
      const bytes = new TextEncoder().encode(val);
      return {
        size: bytes.byteLength,
        body: new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(bytes);
            controller.close();
          },
        }),
        async text() { return val; },
      };
    },
    async put(key, value, options) {
      assert.equal(options?.onlyIf?.get('If-None-Match'), '*');
      assert.equal(options?.httpMetadata?.contentType, 'application/json');
      if (bucketMap.has(key)) return null;
      bucketMap.set(key, value);
      return { key };
    },
  };

  // Requires explicit trust policy.
  assert.throws(
    () => new R2ReceiptStore({
      bucket: fakeBucket,
      crypto: nodeCrypto,
      trust: undefined as unknown as RemoteReceiptTrustPolicy,
    }),
    TypeError,
  );

  // Rejects traversal in prefix.
  assert.throws(
    () => new R2ReceiptStore({
      bucket: fakeBucket,
      crypto: nodeCrypto,
      trust: { publicKey: keyPairA.publicKey },
      prefix: '../escape',
    }),
    TypeError,
  );

  const store = new R2ReceiptStore({
    bucket: fakeBucket,
    crypto: nodeCrypto,
    trust: { publicKey: keyPairA.publicKey },
    prefix: 'ci/receipts',
  });
  const key = store.keyFor(signedReceipt.identityDigest);
  assert.ok(key.startsWith('ci/receipts/v1/'));

  assert.equal(await store.has(signedReceipt.identityDigest), false);
  assert.equal((await store.put(signedReceipt)).status, 'written');
  assert.equal((await store.put(signedReceipt)).status, 'existing');
  assert.equal(await store.has(signedReceipt.identityDigest), true);
  assert.deepEqual(await store.get(signedReceipt.identityDigest), signedReceipt);

  const hit = await store.lookup(signedReceipt.identityDigest);
  assert.equal(hit.status, 'hit');
  if (hit.status === 'hit') assert.equal(hit.signatureVerified, true);

  // Conflict on different receipt for same identityDigest.
  const conflicting = await createVerificationReceipt({
    identity,
    verdict: signedReceipt.verdict,
    provenance: { ...signedReceipt.provenance, recordedAt: '2026-12-30T12:31:00.000Z' },
    crypto: nodeCrypto,
    signing: { keyId: 'r2-key-a', privateKey: keyPairA.privateKey },
  });
  await assert.rejects(() => store.put(conflicting), ReceiptConflictError);

  // Wrong key fails closed.
  const wrongKeyR2 = new R2ReceiptStore({
    bucket: fakeBucket,
    crypto: nodeCrypto,
    trust: { publicKey: keyPairB.publicKey },
    prefix: 'ci/receipts',
  });
  await assert.rejects(() => wrongKeyR2.get(signedReceipt.identityDigest), ReceiptIntegrityError);

  // Oversize object fails closed.
  const tinyCapR2 = new R2ReceiptStore({
    bucket: fakeBucket,
    crypto: nodeCrypto,
    trust: { publicKey: keyPairA.publicKey },
    prefix: 'ci/receipts',
    maxBytes: 32,
  });
  await assert.rejects(
    () => tinyCapR2.get(signedReceipt.identityDigest),
    (error: unknown) => error instanceof ReceiptTransportError && error.code === 'RESPONSE_TOO_LARGE',
  );
  const oversizeMiss = await tinyCapR2.lookup(signedReceipt.identityDigest);
  assert.equal(oversizeMiss.status, 'miss');
  if (oversizeMiss.status === 'miss') assert.equal(oversizeMiss.reason, 'remote-oversize');

  // 1-byte tamper in bucket fails closed.
  const original = bucketMap.get(key)!;
  bucketMap.set(key, original.replace('"durationMs":14', '"durationMs":15'));
  await assert.rejects(() => store.get(signedReceipt.identityDigest), ReceiptIntegrityError);
});

test('CompositeReceiptStore performs local-first trust-checked read-through and remote-first write-through', async () => {
  const identity = sampleIdentity();
  const keyPairA = generateKeyPairSync('ed25519');
  const keyPairB = generateKeyPairSync('ed25519');
  const signedReceipt = await createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 12 },
    provenance: {
      recordedAt: '2026-12-30T12:40:00.000Z',
      commit: 'f'.repeat(40),
      tool: 'owenbound-check',
      toolVersion: '0.1.0-rc.5',
    },
    crypto: nodeCrypto,
    signing: { keyId: 'comp-key', privateKey: keyPairA.privateKey },
  });

  // 1. Remote-first write-through: failing remote MUST NOT write to local.
  const localForFail = new MemoryReceiptStore({ crypto: nodeCrypto });
  const callOrder: string[] = [];
  const failingRemote = {
    async get() { return null; },
    async put() {
      callOrder.push('remote.put');
      throw new ReceiptTransportError('HTTP_ERROR', 'Remote 503', { status: 503 });
    },
  };
  const compositeFailWrite = new CompositeReceiptStore({
    local: localForFail,
    remote: failingRemote,
    crypto: nodeCrypto,
    trust: { publicKey: keyPairA.publicKey },
  });
  await assert.rejects(() => compositeFailWrite.put(signedReceipt), ReceiptTransportError);
  assert.deepEqual(callOrder, ['remote.put']);
  assert.equal(localForFail.size(), 0);

  // 2. Successful remote-first write-through writes remote BEFORE local.
  const localStore = new MemoryReceiptStore({ crypto: nodeCrypto });
  const remoteBacking = new MemoryReceiptStore({ crypto: nodeCrypto });
  const writeOrder: string[] = [];
  let remoteReads = 0;
  const instrumentedLocal = {
    has: (d: Sha256Digest) => localStore.has(d),
    get: (d: Sha256Digest) => localStore.get(d),
    lookup: (d: Sha256Digest, opts?: Parameters<MemoryReceiptStore['lookup']>[1]) => localStore.lookup(d, opts),
    put: async (r: VerificationReceiptV1) => {
      writeOrder.push('local.put');
      return localStore.put(r);
    },
  };
  const instrumentedRemote = {
    has: (d: Sha256Digest) => remoteBacking.has(d),
    get: async (d: Sha256Digest) => {
      remoteReads += 1;
      return remoteBacking.get(d);
    },
    lookup: async (d: Sha256Digest, opts?: Parameters<MemoryReceiptStore['lookup']>[1]) => {
      remoteReads += 1;
      return remoteBacking.lookup(d, opts);
    },
    put: async (r: VerificationReceiptV1) => {
      writeOrder.push('remote.put');
      return remoteBacking.put(r);
    },
  };

  const composite = new CompositeReceiptStore({
    local: instrumentedLocal,
    remote: instrumentedRemote,
    crypto: nodeCrypto,
    trust: { publicKey: keyPairA.publicKey },
  });

  const putResult = await composite.put(signedReceipt);
  assert.equal(putResult.status, 'written');
  assert.deepEqual(writeOrder, ['remote.put', 'local.put']);

  // Local-first hit does NOT call remote at all!
  const hitLocal = await composite.lookup(signedReceipt.identityDigest);
  assert.equal(hitLocal.status, 'hit');
  assert.equal(remoteReads, 0);

  // 3. Cold local + warm trusted remote -> reads remote once, backfills local, second read hits local with 0 new remote reads.
  const freshLocal = new MemoryReceiptStore({ crypto: nodeCrypto });
  const compositeReadThrough = new CompositeReceiptStore({
    local: freshLocal,
    remote: instrumentedRemote,
    crypto: nodeCrypto,
    trust: { publicKey: keyPairA.publicKey },
  });
  const firstRead = await compositeReadThrough.lookup(signedReceipt.identityDigest);
  assert.equal(firstRead.status, 'hit');
  assert.equal(remoteReads, 1);
  assert.equal(freshLocal.size(), 1);

  const secondRead = await compositeReadThrough.lookup(signedReceipt.identityDigest);
  assert.equal(secondRead.status, 'hit');
  assert.equal(remoteReads, 1);

  // 4. Negative control: untrusted / wrong-key remote receipt MUST NOT poison local cache!
  const untrustedLocal = new MemoryReceiptStore({ crypto: nodeCrypto });
  const compositeWrongKey = new CompositeReceiptStore({
    local: untrustedLocal,
    remote: remoteBacking,
    crypto: nodeCrypto,
    trust: { publicKey: keyPairB.publicKey },
  });
  const rejected = await compositeWrongKey.lookup(signedReceipt.identityDigest);
  assert.equal(rejected.status, 'miss');
  if (rejected.status === 'miss') assert.equal(rejected.reason, 'invalid-signature');
  assert.equal(untrustedLocal.size(), 0);
  await assert.rejects(() => compositeWrongKey.get(signedReceipt.identityDigest), ReceiptIntegrityError);
  assert.equal(untrustedLocal.size(), 0);

  // 5. Negative control: malicious remote returning tampered receipt via get() is caught by defense-in-depth and NOT backfilled.
  const tamperedLocal = new MemoryReceiptStore({ crypto: nodeCrypto });
  const maliciousRemote = {
    async get() {
      return { ...signedReceipt, verdict: { ...signedReceipt.verdict, durationMs: 999 } };
    },
    async put() {
      throw new Error('unused');
    },
  };
  const compositeDefense = new CompositeReceiptStore({
    local: tamperedLocal,
    remote: maliciousRemote,
    crypto: nodeCrypto,
    trust: { publicKey: keyPairA.publicKey },
  });
  const defenseMiss = await compositeDefense.lookup(signedReceipt.identityDigest);
  assert.equal(defenseMiss.status, 'miss');
  if (defenseMiss.status === 'miss') assert.equal(defenseMiss.reason, 'receipt-digest-mismatch');
  assert.equal(tamperedLocal.size(), 0);
});
