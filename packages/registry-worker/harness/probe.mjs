import {
  HttpReceiptStore,
  ReceiptConflictError,
  canonicalJson,
  createVerificationIdentity,
  createVerificationReceipt,
  createWebCryptoReceiptCrypto,
  extractSha256Hex,
  receiptObjectKey,
} from '@typicalday/owenbound/verification';
import {
  REVERSE_DEPS_SCHEMA,
  computeEd25519KeyId,
  createModuleManifest,
  manifestObjectKey,
} from '../src/index.ts';

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function assertEqual(actual, expected, message) {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${JSON.stringify(expected)}, received ${JSON.stringify(actual)}`);
  }
}

function bytesToBase64(bytes) {
  let binary = '';
  for (let index = 0; index < bytes.length; index++) {
    binary += String.fromCharCode(bytes[index]);
  }
  return btoa(binary);
}

async function generateEd25519Signer() {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const b64 = bytesToBase64(spki);
  const pem = `-----BEGIN PUBLIC KEY-----\n${b64.match(/.{1,64}/gu).join('\n')}\n-----END PUBLIC KEY-----`;
  const keyId = await computeEd25519KeyId(pair.publicKey);
  return { privateKey: pair.privateKey, publicKey: pair.publicKey, publicKeyPem: pem, keyId };
}

export default {
  async test(_controller, { APP }) {
    const webCrypto = createWebCryptoReceiptCrypto();
    const signer = await generateEd25519Signer();
    const untrustedSigner = await generateEd25519Signer();
    const authToken = 'workerd-test-token';

    const configResp = await APP.fetch('https://registry.workerd.test/__test/config', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        trustedPublicKeysJson: JSON.stringify({ [signer.keyId]: signer.publicKeyPem }),
        writeAuthToken: authToken,
      }),
    });
    assertEqual(configResp.status, 200, 'Harness config failed');

    // 1. Real Phase D.2 HttpReceiptStore exercising dual receipt routes + Ed25519 + 409 conflicts
    const store = new HttpReceiptStore({
      baseUrl: 'https://registry.workerd.test',
      crypto: webCrypto,
      trust: { publicKeys: new Map([[signer.keyId, signer.publicKey]]) },
      authorization: `Bearer ${authToken}`,
      fetch: (input, init) => {
        const { redirect, ...rest } = init ?? {};
        return APP.fetch(input, {
          ...rest,
          // workerd service bindings only accept 'manual' | 'follow'; HttpReceiptStore also fails closed on 3xx.
          redirect: redirect === 'error' ? 'manual' : redirect,
        });
      },
    });

    const identity = createVerificationIdentity({
      subject: { kind: 'unit', suite: 'steps/sample/sample.test.ts', owner: 'steps/sample/run.ts' },
      files: [
        { path: 'steps/sample/run.ts', role: 'handler', digest: `sha256:${'a'.repeat(64)}` },
        { path: 'steps/sample/sample.test.ts', role: 'unit', digest: `sha256:${'b'.repeat(64)}` },
      ],
      runtime: {
        node: 'workerd',
        platform: 'workerd',
        arch: 'wasm',
        owenboundVersion: '0.1.0-rc.5',
        runnerArgs: [],
      },
      policyDigest: `sha256:${'c'.repeat(64)}`,
      toolVersion: '0.1.0-rc.5',
    });

    const receipt = await createVerificationReceipt({
      identity,
      verdict: { status: 'passed', exitCode: 0, durationMs: 17, testsRun: 2 },
      provenance: {
        recordedAt: '2026-12-31T12:00:00Z',
        commit: 'd'.repeat(40),
        tool: 'owenbound-check',
        toolVersion: '0.1.0-rc.5',
      },
      crypto: webCrypto,
      signing: { keyId: signer.keyId, privateKey: signer.privateKey },
    });
    const receiptHex = extractSha256Hex(receipt.identityDigest);

    assertEqual(await store.has(receipt.identityDigest), false, 'Receipt should initially be absent');
    const putResult = await store.put(receipt);
    assertEqual(putResult.status, 'written', 'HttpReceiptStore.put should write');
    assertEqual(await store.has(receipt.identityDigest), true, 'Receipt should exist after put');

    const loaded = await store.get(receipt.identityDigest);
    assertEqual(canonicalJson(loaded), canonicalJson(receipt), 'HttpReceiptStore.get mismatch');

    // Alias route /v1/receipts/:hex returns identical verified receipt
    const aliasResp = await APP.fetch(`https://registry.workerd.test/v1/receipts/${receiptHex}`);
    assertEqual(aliasResp.status, 200, 'Alias receipt route GET failed');
    assertEqual(canonicalJson(await aliasResp.json()), canonicalJson(receipt), 'Alias receipt mismatch');

    // Conflicting receipt triggers 409 Conflict -> ReceiptConflictError
    const conflictingReceipt = await createVerificationReceipt({
      identity,
      verdict: { status: 'passed', exitCode: 0, durationMs: 99, testsRun: 2 },
      provenance: {
        recordedAt: '2026-12-31T12:00:00Z',
        commit: 'd'.repeat(40),
        tool: 'owenbound-check',
        toolVersion: '0.1.0-rc.5',
      },
      crypto: webCrypto,
      signing: { keyId: signer.keyId, privateKey: signer.privateKey },
    });
    let conflictCaught = false;
    try {
      await store.put(conflictingReceipt);
    } catch (error) {
      conflictCaught = error instanceof ReceiptConflictError;
    }
    assert(conflictCaught, 'Expected HttpReceiptStore.put to throw ReceiptConflictError on 409');

    // Untrusted Ed25519 key rejected with 403
    const untrustedReceipt = await createVerificationReceipt({
      identity,
      verdict: { status: 'passed', exitCode: 0, durationMs: 17, testsRun: 2 },
      provenance: {
        recordedAt: '2026-12-31T12:00:00Z',
        commit: 'd'.repeat(40),
        tool: 'owenbound-check',
        toolVersion: '0.1.0-rc.5',
      },
      crypto: webCrypto,
      signing: { keyId: untrustedSigner.keyId, privateKey: untrustedSigner.privateKey },
    });
    const untrustedResp = await APP.fetch(`https://registry.workerd.test/v1/receipts/${receiptHex}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${authToken}` },
      body: `${canonicalJson(untrustedReceipt)}\n`,
    });
    assertEqual(untrustedResp.status, 403, 'Expected 403 for untrusted Ed25519 receipt signature');

    // 2. Real workerd SQLite RegistryCatalogDO: manifests + epoch CAS + reverse-deps + negative controls
    const leaf = await createModuleManifest({
      moduleId: 'contracts/core',
      moduleRevision: '1.0.0',
      kind: 'module',
      dependencies: [],
      verificationObligations: [{ suiteId: 'contracts/core.test.ts', subject: 'contract:core' }],
      crypto: webCrypto,
      signing: { keyId: signer.keyId, privateKey: signer.privateKey },
    });
    const step = await createModuleManifest({
      moduleId: 'steps/normalize',
      moduleRevision: '1.0.0',
      kind: 'module',
      dependencies: [
        {
          moduleId: 'contracts/core',
          moduleRevision: '1.0.0',
          role: 'contract',
          targetId: 'core.v1',
          contractDigest: leaf.integrity.digest,
        },
      ],
      verificationObligations: [{ suiteId: 'steps/normalize.test.ts', subject: 'step:normalize' }],
      crypto: webCrypto,
      signing: { keyId: signer.keyId, privateKey: signer.privateKey },
    });
    const workflow = await createModuleManifest({
      moduleId: 'workflows/ingest',
      moduleRevision: '1.0.0',
      kind: 'workflow',
      workflowId: 'ingest.v1',
      dependencies: [
        { moduleId: 'steps/normalize', moduleRevision: '1.0.0', role: 'step', targetId: 'normalize' },
      ],
      verificationObligations: [{ suiteId: 'workflows/ingest.test.ts', subject: 'workflow:ingest.v1' }],
      crypto: webCrypto,
      signing: { keyId: signer.keyId, privateKey: signer.privateKey },
    });

    async function putManifest(manifest, expectedEpoch) {
      const hex = extractSha256Hex(manifest.integrity.digest);
      const headers = {
        'content-type': 'application/json',
        authorization: `Bearer ${authToken}`,
        ...(expectedEpoch !== undefined ? { 'x-catalog-expected-epoch': String(expectedEpoch) } : {}),
      };
      return APP.fetch(`https://registry.workerd.test/v1/manifests/${hex}`, {
        method: 'PUT',
        headers,
        body: `${canonicalJson(manifest)}\n`,
      });
    }

    // Stale epoch CAS rejected with 409
    const badCas = await putManifest(leaf, 5);
    assertEqual(badCas.status, 409, 'Expected 409 on stale CAS epoch');
    assertEqual((await badCas.json()).error, 'EPOCH_CONFLICT', 'Expected EPOCH_CONFLICT');

    // Commit manifests with monotonic epochs 0 -> 1 -> 2 -> 3
    for (const [index, manifest] of [leaf, step, workflow].entries()) {
      const res = await putManifest(manifest, index);
      assertEqual(res.status, 201, `Manifest publish failed for ${manifest.moduleId}`);
      const payload = await res.json();
      assertEqual(payload.catalogEpoch, index + 1, 'Unexpected monotonic catalogEpoch');
    }

    // Conflicting manifest for existing (moduleId, moduleRevision) -> 409
    const conflictStep = await createModuleManifest({
      moduleId: 'steps/normalize',
      moduleRevision: '1.0.0',
      kind: 'module',
      dependencies: [],
      verificationObligations: [],
      crypto: webCrypto,
      signing: { keyId: signer.keyId, privateKey: signer.privateKey },
    });
    const conflictManifestResp = await putManifest(conflictStep);
    assertEqual(conflictManifestResp.status, 409, 'Expected 409 on conflicting module revision');

    // Transitive reverse-deps query succeeds with verified manifests
    const revResp = await APP.fetch(
      'https://registry.workerd.test/v1/reverse-deps?moduleId=contracts/core&moduleRevision=1.0.0',
    );
    assertEqual(revResp.status, 200, 'Expected 200 on reverse-deps');
    const revBody = await revResp.json();
    assertEqual(revBody.schema, REVERSE_DEPS_SCHEMA, 'Unexpected reverse-deps schema');
    assertEqual(revBody.catalogEpoch, 3, 'Unexpected catalogEpoch');
    assertEqual(revBody.impactedWorkflows.length, 1, 'Expected 1 impacted workflow');
    assertEqual(revBody.impactedWorkflows[0].workflowId, 'ingest.v1', 'Unexpected impacted workflowId');
    assertEqual(
      JSON.stringify(revBody.impactedWorkflows[0].viaPath),
      JSON.stringify(['contracts/core@1.0.0', 'steps/normalize@1.0.0', 'workflows/ingest@1.0.0']),
      'Unexpected viaPath',
    );

    // Negative control: tamper stored R2 manifest blob -> GET /v1/reverse-deps fails closed 502
    const stepKey = manifestObjectKey(step.integrity.digest);
    const tamperRes = await APP.fetch('https://registry.workerd.test/__test/r2', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ key: stepKey, value: `${canonicalJson(step).replace('step:normalize', 'step:tampered')}\n` }),
    });
    const { previous } = await tamperRes.json();
    const tamperedRev = await APP.fetch(
      'https://registry.workerd.test/v1/reverse-deps?moduleId=contracts/core&moduleRevision=1.0.0',
    );
    assertEqual(tamperedRev.status, 502, 'Expected 502 on tampered R2 manifest blob');
    assertEqual((await tamperedRev.json()).error, 'UNVERIFIED_MANIFEST_BLOB', 'Expected UNVERIFIED_MANIFEST_BLOB');

    // Negative control: missing R2 manifest blob -> fails closed 502
    await APP.fetch('https://registry.workerd.test/__test/r2', {
      method: 'DELETE',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ key: stepKey }),
    });
    const missingRev = await APP.fetch(
      'https://registry.workerd.test/v1/reverse-deps?moduleId=contracts/core&moduleRevision=1.0.0',
    );
    assertEqual(missingRev.status, 502, 'Expected 502 on missing R2 manifest blob');
    assertEqual((await missingRev.json()).error, 'MISSING_MANIFEST_BLOB', 'Expected MISSING_MANIFEST_BLOB');

    // Restore R2 manifest blob and verify receipt tamper fail-closed as well
    await APP.fetch('https://registry.workerd.test/__test/r2', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ key: stepKey, value: previous }),
    });
    const receiptKey = receiptObjectKey(receipt.identityDigest);
    await APP.fetch('https://registry.workerd.test/__test/r2', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ key: receiptKey, value: '{"corrupt":true}' }),
    });
    const corruptReceiptResp = await APP.fetch(`https://registry.workerd.test/v1/receipts/${receiptHex}`);
    assertEqual(corruptReceiptResp.status, 502, 'Expected 502 on corrupt stored R2 receipt');

    console.log('workerd integration probe passed: HttpReceiptStore, dual receipt routes, SQLite RegistryCatalogDO CAS, transitive reverse-deps, and fail-closed negative controls.');
  },
};
