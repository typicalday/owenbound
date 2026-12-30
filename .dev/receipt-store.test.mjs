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
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import {
  ReceiptConflictError,
  ReceiptIntegrityError,
  ReceiptStorePathError,
  createFileReceiptStore,
  createVerificationIdentity,
  createVerificationReceipt,
  ed25519KeyId,
  extractSha256Hex,
  generateEd25519KeyPair,
  loadEd25519PrivateKey,
  loadEd25519PublicKey,
  nodeReceiptCrypto,
} from '../tools/receipt-store.mjs';

function sha256Digest(text) {
  return `sha256:${createHash('sha256').update(text).digest('hex')}`;
}

function makeTempDir(t, prefix = 'owenflow-receipt-store-') {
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
      { path: '.owenflow-policy.json', role: 'policy', digest: sha256Digest('{"steps":[]}') },
      { path: 'steps/assess-request/contract.ts', role: 'contract', digest: sha256Digest('export type C = number;') },
      { path: 'steps/assess-request/run.ts', role: 'handler', digest: sha256Digest(`export const run = () => "${label}";`) },
      { path: 'steps/assess-request/run.test.ts', role: 'unit', digest: sha256Digest('test("ok", () => {});') },
    ],
    runtime: {
      node: process.version,
      platform: process.platform,
      arch: process.arch,
      owenflowVersion: '0.1.0-rc.4',
      owenflowDigest: sha256Digest('runtime-bundle'),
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
      tool: 'owenflow-check',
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
      tool: 'owenflow-check',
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
      tool: 'owenflow-check',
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
