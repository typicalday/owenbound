import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import {
  ReceiptConflictError,
  ReceiptIntegrityError,
  ReceiptStorePathError,
  ReceiptTransportError,
  createCompositeReceiptStore,
  createFileReceiptStore,
  createRemoteReceiptStore,
  createVerificationIdentity,
  createVerificationReceipt,
  ed25519KeyId,
  extractSha256Hex,
  generateEd25519KeyPair,
  loadEd25519PrivateKey,
  loadEd25519PublicKey,
  nodeReceiptCrypto,
  readRemoteAuthHeaderFromEnv,
} from '../tools/receipt-store.mjs';

function sha256Digest(text) {
  return `sha256:${createHash('sha256').update(text).digest('hex')}`;
}

function makeTempDir(t, prefix = 'owenbound-receipt-store-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function sampleIdentity(label = 'v1') {
  return createVerificationIdentity({
    subject: {
      kind: 'unit',
      suite: 'steps/assess-request/run.test.ts',
      owner: 'steps/assess-request/run.ts',
    },
    files: [
      { path: '.owenbound-policy.json', role: 'policy', digest: sha256Digest('{"steps":[]}') },
      { path: 'steps/assess-request/contract.ts', role: 'contract', digest: sha256Digest('export type C = number;') },
      { path: 'steps/assess-request/run.ts', role: 'handler', digest: sha256Digest(`export const run = () => "${label}";`) },
      { path: 'steps/assess-request/run.test.ts', role: 'unit', digest: sha256Digest('test("ok", () => {});') },
    ],
    runtime: {
      node: process.version,
      platform: process.platform,
      arch: process.arch,
      owenboundVersion: '0.1.0-rc.4',
      owenboundDigest: sha256Digest('runtime-bundle'),
      runnerArgs: ['--disable-warning=ExperimentalWarning', '--experimental-strip-types', '--test'],
    },
    policyDigest: sha256Digest('{"steps":[]}'),
    toolVersion: '0.1.0-rc.4',
  });
}

test('FileReceiptStore writes receipts at v1/<aa>/<identityHex>.json with 0o700/0o600 permissions and no leftover temp files', async (t) => {
  const scratch = makeTempDir(t);
  const storeDir = join(scratch, 'receipts');
  const store = createFileReceiptStore(storeDir);

  const identity = sampleIdentity();
  const receipt = await createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 25, testsRun: 2 },
    provenance: {
      recordedAt: '2026-12-30T13:00:00.000Z',
      commit: '1'.repeat(40),
      tool: 'owenbound-check',
      toolVersion: '0.1.0-rc.4',
    },
    crypto: nodeReceiptCrypto,
  });

  assert.equal(await store.has(receipt.identityDigest), false);
  assert.equal(await store.get(receipt.identityDigest), null);

  const written = await store.put(receipt);
  assert.equal(written.status, 'written');
  assert.equal(written.identityDigest, receipt.identityDigest);
  assert.equal(written.receiptDigest, receipt.integrity.digest);

  const hex = extractSha256Hex(receipt.identityDigest);
  const expectedPath = join(storeDir, 'v1', hex.slice(0, 2), `${hex}.json`);
  assert.equal(written.path, expectedPath);

  if (process.platform !== 'win32') {
    assert.equal(lstatSync(storeDir).mode & 0o777, 0o700);
    assert.equal(lstatSync(join(storeDir, 'v1')).mode & 0o777, 0o700);
    assert.equal(lstatSync(join(storeDir, 'v1', hex.slice(0, 2))).mode & 0o777, 0o700);
    assert.equal(lstatSync(expectedPath).mode & 0o777, 0o600);
  }

  // No temp files remain in the shard directory.
  assert.deepEqual(readdirSync(dirname(expectedPath)), [`${hex}.json`]);

  assert.equal(await store.has(receipt.identityDigest), true);
  const loaded = await store.get(receipt.identityDigest);
  assert.deepEqual(loaded, receipt);

  // Idempotent re-put of exact same receipt succeeds with status 'existing'.
  const second = await store.put(receipt);
  assert.equal(second.status, 'existing');
});

test('FileReceiptStore enforces immutable EEXIST verification and rejects silent unsigned->signed overwrite', async (t) => {
  const scratch = makeTempDir(t);
  const store = createFileReceiptStore(join(scratch, 'receipts'));
  const keys = generateEd25519KeyPair();
  const identity = sampleIdentity();

  const unsignedReceipt = await createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 15 },
    provenance: {
      recordedAt: '2026-12-30T13:05:00.000Z',
      commit: '2'.repeat(40),
      tool: 'owenbound-check',
      toolVersion: '0.1.0-rc.4',
    },
    crypto: nodeReceiptCrypto,
  });
  await store.put(unsignedReceipt);
  const beforeBytes = readFileSync(store.receiptPath(unsignedReceipt.identityDigest).filePath, 'utf8');

  // Same payload digest, now signed: MUST NOT silently overwrite unsigned entry!
  const signedSamePayload = await createVerificationReceipt({
    identity,
    verdict: unsignedReceipt.verdict,
    provenance: unsignedReceipt.provenance,
    crypto: nodeReceiptCrypto,
    signing: { keyId: keys.keyId, privateKey: keys.privateKey },
  });
  assert.equal(signedSamePayload.integrity.digest, unsignedReceipt.integrity.digest);
  await assert.rejects(() => store.put(signedSamePayload), ReceiptConflictError);

  // File on disk must remain byte-for-byte unchanged.
  assert.equal(readFileSync(store.receiptPath(unsignedReceipt.identityDigest).filePath, 'utf8'), beforeBytes);

  // Different receipt digest for same identityDigest also rejects without overwriting.
  const differentProvenance = await createVerificationReceipt({
    identity,
    verdict: unsignedReceipt.verdict,
    provenance: { ...unsignedReceipt.provenance, recordedAt: '2026-12-30T13:06:00.000Z' },
    crypto: nodeReceiptCrypto,
  });
  await assert.rejects(() => store.put(differentProvenance), ReceiptConflictError);
  assert.equal(readFileSync(store.receiptPath(unsignedReceipt.identityDigest).filePath, 'utf8'), beforeBytes);
});

test('FileReceiptStore fails closed on 1-byte tamper, corrupt JSON, wrong key, and symlinks', async (t) => {
  const scratch = makeTempDir(t);
  const storeDir = join(scratch, 'receipts');
  const store = createFileReceiptStore(storeDir);

  const keyPairA = generateEd25519KeyPair();
  const keyPairB = generateEd25519KeyPair();
  const privPath = join(scratch, 'sign.pem');
  const pubPath = join(scratch, 'verify.pem');
  const pubBPath = join(scratch, 'verify-b.pem');
  writeFileSync(privPath, keyPairA.privateKeyPem, { mode: 0o600 });
  writeFileSync(pubPath, keyPairA.publicKeyPem, { mode: 0o644 });
  writeFileSync(pubBPath, keyPairB.publicKeyPem, { mode: 0o644 });

  const loadedPriv = loadEd25519PrivateKey(privPath);
  const loadedPub = loadEd25519PublicKey(pubPath);
  const loadedPubB = loadEd25519PublicKey(pubBPath);
  assert.equal(loadedPriv.keyId, loadedPub.keyId);
  assert.equal(loadedPub.keyId, ed25519KeyId(keyPairA.publicKey));

  const identity = sampleIdentity('signed');
  const signedReceipt = await createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 30 },
    provenance: {
      recordedAt: '2026-12-30T13:10:00.000Z',
      commit: '3'.repeat(40),
      tool: 'owenbound-check',
      toolVersion: '0.1.0-rc.4',
    },
    crypto: nodeReceiptCrypto,
    signing: { keyId: loadedPriv.keyId, privateKey: loadedPriv.privateKey },
  });
  const { path: filePath } = await store.put(signedReceipt);

  // Lookup succeeds with matching key.
  const hit = await store.lookup(signedReceipt.identityDigest, { publicKey: loadedPub.publicKey });
  assert.equal(hit.status, 'hit');
  assert.equal(hit.signatureVerified, true);
  assert.equal(hit.keyId, loadedPub.keyId);

  // Lookup fails closed with wrong key.
  const wrongKey = await store.lookup(signedReceipt.identityDigest, { publicKey: loadedPubB.publicKey });
  assert.equal(wrongKey.status, 'miss');
  assert.equal(wrongKey.reason, 'invalid-signature');

  // 1-byte tamper in stored payload fails closed in both get() and lookup().
  const originalContent = readFileSync(filePath, 'utf8');
  const tamperedPayload = originalContent.replace('"durationMs":30', '"durationMs":31');
  assert.notEqual(tamperedPayload, originalContent);
  writeFileSync(filePath, tamperedPayload);
  await assert.rejects(() => store.get(signedReceipt.identityDigest), ReceiptIntegrityError);
  const tamperedLookup = await store.lookup(signedReceipt.identityDigest, { publicKey: loadedPub.publicKey });
  assert.equal(tamperedLookup.status, 'miss');
  assert.equal(tamperedLookup.reason, 'receipt-digest-mismatch');

  // Attempting to put over a tampered existing receipt fails closed (EEXIST refuses overwrite).
  await assert.rejects(() => store.put(signedReceipt), ReceiptConflictError);

  // Corrupt JSON fails closed in both get() and lookup().
  writeFileSync(filePath, '{not-json');
  await assert.rejects(() => store.get(signedReceipt.identityDigest), ReceiptIntegrityError);
  const corruptLookup = await store.lookup(signedReceipt.identityDigest);
  assert.equal(corruptLookup.status, 'miss');
  assert.equal(corruptLookup.reason, 'corrupt-json');

  // Symlink at receipt file path fails closed.
  const decoy = join(scratch, 'decoy.json');
  writeFileSync(decoy, originalContent);
  rmSync(filePath);
  symlinkSync(decoy, filePath);
  await assert.rejects(() => store.get(signedReceipt.identityDigest), ReceiptStorePathError);
  const symlinkLookup = await store.lookup(signedReceipt.identityDigest);
  assert.equal(symlinkLookup.status, 'miss');
  assert.equal(symlinkLookup.reason, 'unsafe-path');

  // Symlinked key file fails closed.
  const symlinkKey = join(scratch, 'symlink-key.pem');
  symlinkSync(pubPath, symlinkKey);
  assert.throws(() => loadEd25519PublicKey(symlinkKey), ReceiptStorePathError);

  // Symlinked store root directory fails closed.
  const realDir = join(scratch, 'real-dir');
  mkdirSync(realDir, { mode: 0o700 });
  chmodSync(realDir, 0o700);
  const linkedStoreDir = join(scratch, 'linked-store');
  symlinkSync(realDir, linkedStoreDir);
  const linkedStore = createFileReceiptStore(linkedStoreDir);
  await assert.rejects(() => linkedStore.put(signedReceipt), ReceiptStorePathError);
  const linkedLookup = await linkedStore.lookup(signedReceipt.identityDigest);
  assert.equal(linkedLookup.status, 'miss');
  assert.equal(linkedLookup.reason, 'unsafe-path');
});

async function startReceiptHttpServer(t, { expectedAuth = null } = {}) {
  const objects = new Map();
  let mode = 'normal';
  const requests = [];

  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString('utf8');
    requests.push({ method: req.method, url: req.url, authorization: req.headers.authorization ?? null });

    if (expectedAuth !== null && req.headers.authorization !== expectedAuth) {
      res.writeHead(401, { 'content-type': 'text/plain' });
      res.end('Unauthorized');
      return;
    }

    if (mode === 'redirect') {
      res.writeHead(302, { location: 'http://127.0.0.1/redirected' });
      res.end();
      return;
    }
    if (mode === '503') {
      res.writeHead(503, { 'content-type': 'text/plain' });
      res.end('Service Unavailable');
      return;
    }
    if (mode === 'timeout') {
      await new Promise((resolve) => setTimeout(resolve, 250));
      if (!res.writableEnded) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{}');
      }
      return;
    }
    if (mode === 'oversize') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.write('x'.repeat(8192));
      res.end();
      return;
    }

    const key = req.url ?? '';
    if (req.method === 'HEAD') {
      res.writeHead(objects.has(key) ? 200 : 404);
      res.end();
      return;
    }
    if (req.method === 'GET') {
      if (!objects.has(key)) {
        res.writeHead(404);
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(objects.get(key));
      return;
    }
    if (req.method === 'PUT') {
      if (req.headers['if-none-match'] === '*' && objects.has(key)) {
        res.writeHead(412);
        res.end();
        return;
      }
      objects.set(key, body);
      res.writeHead(201);
      res.end();
      return;
    }
    res.writeHead(405);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}/receipts`;
  let closed = false;
  const close = () => {
    if (closed) return Promise.resolve();
    closed = true;
    return new Promise((resolve) => server.close(resolve));
  };
  t.after(close);

  return {
    baseUrl,
    objects,
    requests,
    setMode(nextMode) { mode = nextMode; },
    close,
  };
}

test('HttpReceiptStore and CompositeReceiptStore integrate with real loopback HTTP + FileReceiptStore and enforce failure controls', async (t) => {
  const scratch = makeTempDir(t);
  const authSecret = 'Bearer integration-secret-token-999';
  const server = await startReceiptHttpServer(t, { expectedAuth: authSecret });
  const keys = generateEd25519KeyPair();
  const identity = sampleIdentity('http-composite');
  const receipt = await createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 19 },
    provenance: {
      recordedAt: '2026-12-30T13:20:00.000Z',
      commit: '4'.repeat(40),
      tool: 'owenbound-check',
      toolVersion: '0.1.0-rc.5',
    },
    crypto: nodeReceiptCrypto,
    signing: { keyId: keys.keyId, privateKey: keys.privateKey },
  });

  // readRemoteAuthHeaderFromEnv validates env var name and presence without leaking secret values.
  assert.throws(() => readRemoteAuthHeaderFromEnv('Bearer not-a-var-name', {}), /valid environment variable name/u);
  assert.throws(() => readRemoteAuthHeaderFromEnv('MISSING_AUTH_VAR', {}), /unset or empty/u);
  assert.equal(readRemoteAuthHeaderFromEnv('TEST_AUTH_VAR', { TEST_AUTH_VAR: authSecret }), authSecret);

  const remote = createRemoteReceiptStore({
    baseUrl: server.baseUrl,
    trust: { publicKey: keys.publicKey },
    authEnv: 'TEST_AUTH_VAR',
    env: { TEST_AUTH_VAR: authSecret },
    timeoutMs: 100,
    maxBytes: 4096,
  });

  const localDir1 = join(scratch, 'local-write');
  const local1 = createFileReceiptStore(localDir1);
  const compositeWrite = createCompositeReceiptStore({
    local: local1,
    remote,
    trust: { publicKey: keys.publicKey },
  });

  // Remote-first write-through populates both remote server and local disk.
  const putRes = await compositeWrite.put(receipt);
  assert.equal(putRes.status, 'written');
  assert.equal(await local1.has(receipt.identityDigest), true);
  assert.equal(await remote.has(receipt.identityDigest), true);

  // Fresh local disk store reads through from remote, verifies signature, and backfills disk.
  const localDir2 = join(scratch, 'local-readthrough');
  const local2 = createFileReceiptStore(localDir2);
  const compositeRead = createCompositeReceiptStore({
    local: local2,
    remote,
    trust: { publicKey: keys.publicKey },
  });
  const remoteHit = await compositeRead.lookup(receipt.identityDigest);
  assert.equal(remoteHit.status, 'hit');
  assert.equal(remoteHit.signatureVerified, true);
  assert.equal(await local2.has(receipt.identityDigest), true);

  // Failure controls over real HTTP: redirect, 503, timeout, oversize, and remote tamper.
  const hex = extractSha256Hex(receipt.identityDigest);
  const objectKey = `/receipts/v1/${hex.slice(0, 2)}/${hex}.json`;
  const savedPayload = server.objects.get(objectKey);
  assert.ok(savedPayload);

  server.setMode('redirect');
  const redirectMiss = await remote.lookup(receipt.identityDigest);
  assert.equal(redirectMiss.status, 'miss');
  assert.equal(redirectMiss.reason, 'remote-redirect');

  server.setMode('503');
  const http503Miss = await remote.lookup(receipt.identityDigest);
  assert.equal(http503Miss.status, 'miss');
  assert.equal(http503Miss.reason, 'remote-http-error');
  assert.equal(http503Miss.message.includes(authSecret), false);

  server.setMode('timeout');
  const timeoutMiss = await remote.lookup(receipt.identityDigest);
  assert.equal(timeoutMiss.status, 'miss');
  assert.equal(timeoutMiss.reason, 'remote-timeout');

  server.setMode('oversize');
  const oversizeMiss = await remote.lookup(receipt.identityDigest);
  assert.equal(oversizeMiss.status, 'miss');
  assert.equal(oversizeMiss.reason, 'remote-oversize');

  // Tampered remote receipt MUST fail closed and NEVER backfill a fresh local store.
  server.setMode('normal');
  server.objects.set(objectKey, savedPayload.replace('"durationMs":19', '"durationMs":20'));
  const localDir3 = join(scratch, 'local-no-poison');
  const local3 = createFileReceiptStore(localDir3);
  const compositeNoPoison = createCompositeReceiptStore({
    local: local3,
    remote,
    trust: { publicKey: keys.publicKey },
  });
  const tamperMiss = await compositeNoPoison.lookup(receipt.identityDigest);
  assert.equal(tamperMiss.status, 'miss');
  assert.equal(tamperMiss.reason, 'receipt-digest-mismatch');
  assert.equal(await local3.has(receipt.identityDigest), false);

  // Restore valid payload, shut down server, and verify local2 still serves offline!
  server.objects.set(objectKey, savedPayload);
  await server.close();
  const offlineLocalHit = await compositeRead.lookup(receipt.identityDigest);
  assert.equal(offlineLocalHit.status, 'hit');
  await assert.rejects(() => remote.get(receipt.identityDigest), ReceiptTransportError);
});
