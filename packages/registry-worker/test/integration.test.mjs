import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { existsSync, globSync, readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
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
import worker, {
  MODULE_MANIFEST_SCHEMA,
  REVERSE_DEPS_SCHEMA,
  RegistryCatalogDO,
  computeEd25519KeyId,
  createModuleManifest,
  manifestObjectKey,
} from '../src/index.ts';

const pkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const webCrypto = createWebCryptoReceiptCrypto();

async function generateWebCryptoEd25519KeyPair() {
  const pair = await globalThis.crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', pair.publicKey));
  const spkiB64 = Buffer.from(spki).toString('base64');
  const pem = `-----BEGIN PUBLIC KEY-----\n${spkiB64.match(/.{1,64}/gu).join('\n')}\n-----END PUBLIC KEY-----`;
  const keyId = await computeEd25519KeyId(pair.publicKey);
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicKeyPem: pem,
    keyId,
  };
}

function createMemoryR2Bucket() {
  const objects = new Map();
  return {
    objects,
    async head(key) {
      const value = objects.get(key);
      if (value === undefined) return null;
      return { size: Buffer.byteLength(value, 'utf8'), etag: `"${Buffer.byteLength(value, 'utf8')}"` };
    },
    async get(key) {
      const value = objects.get(key);
      if (value === undefined) return null;
      const bytes = Buffer.from(value, 'utf8');
      return {
        size: bytes.byteLength,
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(bytes));
            controller.close();
          },
        }),
        async text() {
          return value;
        },
        async arrayBuffer() {
          return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
        },
      };
    },
    async put(key, value, options) {
      if (options?.onlyIf?.get('If-None-Match') === '*' && objects.has(key)) {
        return null;
      }
      objects.set(key, String(value));
      return { key };
    },
  };
}

function createSqliteCatalogHarness() {
  const db = new DatabaseSync(':memory:');
  const sql = {
    exec(query, ...bindings) {
      const trimmed = query.trim();
      const stmt = db.prepare(trimmed);
      if (/^(?:SELECT|WITH|PRAGMA)\b/iu.test(trimmed)) {
        const rows = stmt.all(...bindings).map((row) => ({ ...row }));
        return {
          toArray() {
            return rows;
          },
          one() {
            if (rows.length !== 1) throw new Error(`Expected 1 row, got ${rows.length}`);
            return rows[0];
          },
        };
      }
      const info = stmt.run(...bindings);
      return {
        toArray() {
          return [];
        },
        rowsWritten: Number(info.changes ?? 0),
      };
    },
  };

  let inTx = false;
  const state = {
    storage: {
      sql,
      transactionSync(fn) {
        if (inTx) return fn();
        inTx = true;
        db.exec('BEGIN IMMEDIATE');
        try {
          const result = fn();
          db.exec('COMMIT');
          return result;
        } catch (error) {
          db.exec('ROLLBACK');
          throw error;
        } finally {
          inTx = false;
        }
      },
    },
  };

  const catalogDo = new RegistryCatalogDO(state);
  const namespace = {
    idFromName(name) {
      return { toString: () => `do:${name}` };
    },
    get(_id) {
      return {
        fetch(input, init) {
          const req = input instanceof Request ? input : new Request(input, init);
          return catalogDo.fetch(req);
        },
      };
    },
  };

  return { db, state, catalogDo, namespace };
}

async function startWorkerHttpBridge(env) {
  const server = createServer(async (req, res) => {
    try {
      const origin = `http://127.0.0.1:${server.address().port}`;
      const url = new URL(req.url ?? '/', origin);
      const headers = new Headers();
      for (const [key, value] of Object.entries(req.headers)) {
        if (Array.isArray(value)) {
          for (const item of value) headers.append(key, item);
        } else if (value !== undefined) {
          headers.set(key, value);
        }
      }
      const chunks = [];
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        for await (const chunk of req) {
          chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
        }
      }
      const init = {
        method: req.method,
        headers,
        ...(chunks.length > 0 ? { body: Buffer.concat(chunks) } : {}),
      };
      const workerResp = await worker.fetch(new Request(url, init), env);
      res.statusCode = workerResp.status;
      workerResp.headers.forEach((value, key) => {
        res.setHeader(key, value);
      });
      if (req.method === 'HEAD') {
        res.end();
        return;
      }
      const body = Buffer.from(await workerResp.arrayBuffer());
      res.end(body);
    } catch (error) {
      res.statusCode = 500;
      res.end(error instanceof Error ? error.message : String(error));
    }
  });

  await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    async close() {
      await new Promise((resolveClose) => server.close(resolveClose));
    },
  };
}

async function makeSignedReceipt(signer, options = {}) {
  const identity = createVerificationIdentity({
    subject: { kind: 'unit', suite: 'steps/calc/calc.test.ts', owner: 'steps/calc/run.ts' },
    files: [
      { path: 'steps/calc/run.ts', role: 'handler', digest: `sha256:${'1'.repeat(64)}` },
      { path: 'steps/calc/calc.test.ts', role: 'unit', digest: `sha256:${'2'.repeat(64)}` },
    ],
    runtime: {
      node: 'v22.23.3',
      platform: 'darwin',
      arch: 'arm64',
      owenboundVersion: '0.1.0-rc.5',
      runnerArgs: ['--test'],
    },
    policyDigest: `sha256:${'3'.repeat(64)}`,
    toolVersion: '0.1.0-rc.5',
  });

  return createVerificationReceipt({
    identity,
    verdict: {
      status: 'passed',
      exitCode: 0,
      durationMs: options.durationMs ?? 42,
      testsRun: 3,
    },
    provenance: {
      recordedAt: options.recordedAt ?? '2026-12-31T12:00:00Z',
      commit: 'a'.repeat(40),
      tool: 'owenbound-check',
      toolVersion: '0.1.0-rc.5',
    },
    crypto: webCrypto,
    ...(options.unsigned ? {} : { signing: { keyId: signer.keyId, privateKey: signer.privateKey } }),
  });
}

test('wrangler.toml defines production-safe bindings and worker src/ has zero forbidden imports', () => {
  const wranglerPath = join(pkgRoot, 'wrangler.toml');
  assert.ok(existsSync(wranglerPath), 'Expected packages/registry-worker/wrangler.toml');
  const toml = readFileSync(wranglerPath, 'utf8');
  assert.match(toml, /^\s*name\s*=\s*"owenbound-registry-worker"\s*$/mu);
  assert.match(toml, /^\s*main\s*=\s*"src\/index\.ts"\s*$/mu);
  assert.match(toml, /^\s*workers_dev\s*=\s*false\s*$/mu);
  assert.match(toml, /\[\[r2_buckets\]\][\s\S]*?binding\s*=\s*"REGISTRY_BUCKET"/mu);
  assert.match(
    toml,
    /\[\[durable_objects\.bindings\]\][\s\S]*?name\s*=\s*"REGISTRY_CATALOG"[\s\S]*?class_name\s*=\s*"RegistryCatalogDO"/mu,
  );
  assert.match(toml, /\[\[migrations\]\][\s\S]*?new_sqlite_classes\s*=\s*\[\s*"RegistryCatalogDO"\s*\]/mu);

  const srcFiles = globSync('src/**/*.ts', { cwd: pkgRoot }).sort();
  assert.ok(srcFiles.length >= 4, 'Expected Worker TypeScript modules under src/');
  for (const rel of srcFiles) {
    const text = readFileSync(join(pkgRoot, rel), 'utf8');
    assert.doesNotMatch(text, /from\s+['"]node:/u, `${rel} must not import node:*`);
    assert.doesNotMatch(text, /\b(require|eval|Function)\s*\(/u, `${rel} must not use dynamic loaders`);
    for (const match of text.matchAll(/(?:import|export)\s+[^'"]*?from\s+['"]([^'"]+)['"]/gu)) {
      const specifier = match[1];
      const allowed = specifier.startsWith('./') || specifier === '@typicalday/owenbound/verification';
      assert.ok(allowed, `${rel} imports unapproved specifier ${specifier}`);
    }
  }
});

test('Phase D.2 HttpReceiptStore interoperates over HTTP with dual receipt routes, Ed25519 verify, and 409 conflicts', async (t) => {
  const trustedSigner = await generateWebCryptoEd25519KeyPair();
  const untrustedSigner = await generateWebCryptoEd25519KeyPair();
  const bucket = createMemoryR2Bucket();
  const { namespace, db } = createSqliteCatalogHarness();
  t.after(() => db.close());

  const env = {
    REGISTRY_BUCKET: bucket,
    REGISTRY_CATALOG: namespace,
    TRUSTED_PUBLIC_KEYS_JSON: JSON.stringify({ [trustedSigner.keyId]: trustedSigner.publicKeyPem }),
    WRITE_AUTH_TOKEN: 'secret-ci-writer-token',
    MAX_BODY_BYTES: '65536',
  };
  const bridge = await startWorkerHttpBridge(env);
  t.after(() => bridge.close());

  const store = new HttpReceiptStore({
    baseUrl: bridge.baseUrl,
    crypto: webCrypto,
    trust: { publicKeys: new Map([[trustedSigner.keyId, trustedSigner.publicKey]]) },
    authorization: 'Bearer secret-ci-writer-token',
  });

  const receipt = await makeSignedReceipt(trustedSigner);
  const hex = extractSha256Hex(receipt.identityDigest);

  assert.equal(await store.has(receipt.identityDigest), false);
  assert.equal(await store.get(receipt.identityDigest), null);

  // PUT via HttpReceiptStore (/v1/:aa/:hex.json)
  const written = await store.put(receipt);
  assert.equal(written.status, 'written');
  assert.equal(written.identityDigest, receipt.identityDigest);

  assert.equal(await store.has(receipt.identityDigest), true);
  const fetched = await store.get(receipt.identityDigest);
  assert.deepEqual(fetched, receipt);

  const lookup = await store.lookup(receipt.identityDigest);
  assert.equal(lookup.status, 'hit');
  assert.equal(lookup.signatureVerified, true);
  assert.equal(lookup.keyId, trustedSigner.keyId);

  // Idempotent re-PUT returns 200 OK directly and succeeds cleanly via HttpReceiptStore
  const directReput = await fetch(`${bridge.baseUrl}/v1/receipts/${hex}`, {
    method: 'PUT',
    headers: {
      'content-type': 'application/json',
      authorization: 'Bearer secret-ci-writer-token',
    },
    body: `${canonicalJson(receipt)}\n`,
  });
  assert.equal(directReput.status, 200);

  // Alias route /v1/receipts/:hex serves HEAD & GET from the exact same R2 object
  const aliasHead = await fetch(`${bridge.baseUrl}/v1/receipts/${hex}`, { method: 'HEAD' });
  assert.equal(aliasHead.status, 200);
  const aliasGet = await fetch(`${bridge.baseUrl}/v1/receipts/${hex}`);
  assert.equal(aliasGet.status, 200);
  assert.deepEqual(await aliasGet.json(), receipt);

  // Conflicting receipt for same identityDigest -> 409 Conflict and HttpReceiptStore throws ReceiptConflictError
  const conflicting = await makeSignedReceipt(trustedSigner, { durationMs: 999 });
  assert.equal(conflicting.identityDigest, receipt.identityDigest);
  const directConflict = await fetch(`${bridge.baseUrl}/v1/receipts/${hex}`, {
    method: 'PUT',
    headers: {
      'content-type': 'application/json',
      authorization: 'Bearer secret-ci-writer-token',
    },
    body: `${canonicalJson(conflicting)}\n`,
  });
  assert.equal(directConflict.status, 409);
  assert.equal((await directConflict.json()).error, 'RECEIPT_CONFLICT');
  await assert.rejects(() => store.put(conflicting), ReceiptConflictError);
  assert.deepEqual(await store.get(receipt.identityDigest), receipt);

  // Negative controls: shard mismatch, missing auth, unsigned, untrusted key, bad signature, oversize, tampered R2
  const badShard = hex.slice(0, 2) === '00' ? 'ff' : '00';
  const shardResp = await fetch(`${bridge.baseUrl}/v1/${badShard}/${hex}.json`);
  assert.equal(shardResp.status, 400);

  const unauthResp = await fetch(`${bridge.baseUrl}/v1/receipts/${hex}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: `${canonicalJson(receipt)}\n`,
  });
  assert.equal(unauthResp.status, 401);

  const unsignedReceipt = await makeSignedReceipt(trustedSigner, { unsigned: true });
  const unsignedResp = await fetch(`${bridge.baseUrl}/v1/receipts/${hex}`, {
    method: 'PUT',
    headers: {
      'content-type': 'application/json',
      authorization: 'Bearer secret-ci-writer-token',
    },
    body: `${canonicalJson(unsignedReceipt)}\n`,
  });
  assert.equal(unsignedResp.status, 403);

  const untrustedReceipt = await makeSignedReceipt(untrustedSigner);
  const untrustedResp = await fetch(`${bridge.baseUrl}/v1/receipts/${hex}`, {
    method: 'PUT',
    headers: {
      'content-type': 'application/json',
      authorization: 'Bearer secret-ci-writer-token',
    },
    body: `${canonicalJson(untrustedReceipt)}\n`,
  });
  assert.equal(untrustedResp.status, 403);

  const flippedSig = {
    ...receipt,
    signature: {
      ...receipt.signature,
      value: (receipt.signature.value[0] === 'A' ? 'B' : 'A') + receipt.signature.value.slice(1),
    },
  };
  const badSigResp = await fetch(`${bridge.baseUrl}/v1/receipts/${hex}`, {
    method: 'PUT',
    headers: {
      'content-type': 'application/json',
      authorization: 'Bearer secret-ci-writer-token',
    },
    body: `${canonicalJson(flippedSig)}\n`,
  });
  assert.equal(badSigResp.status, 403);

  const oversizeResp = await fetch(`${bridge.baseUrl}/v1/receipts/${hex}`, {
    method: 'PUT',
    headers: {
      'content-type': 'application/json',
      authorization: 'Bearer secret-ci-writer-token',
    },
    body: 'x'.repeat(70_000),
  });
  assert.equal(oversizeResp.status, 413);

  // Tamper stored R2 receipt -> GET fails closed with 502
  const r2Key = receiptObjectKey(receipt.identityDigest);
  const saved = bucket.objects.get(r2Key);
  bucket.objects.set(r2Key, saved.replace('"durationMs":42', '"durationMs":43'));
  const tamperedGet = await fetch(`${bridge.baseUrl}/v1/receipts/${hex}`);
  assert.equal(tamperedGet.status, 502);
  assert.equal((await tamperedGet.json()).error, 'RECEIPT_INTEGRITY_ERROR');
});

test('SQLite RegistryCatalogDO enforces epoch CAS, manifest immutability, transitive reverse-deps, and fail-closed controls', async (t) => {
  const signer = await generateWebCryptoEd25519KeyPair();
  const bucket = createMemoryR2Bucket();
  const { db, namespace } = createSqliteCatalogHarness();
  t.after(() => db.close());

  const env = {
    REGISTRY_BUCKET: bucket,
    REGISTRY_CATALOG: namespace,
    TRUSTED_PUBLIC_KEYS_JSON: JSON.stringify({ [signer.keyId]: signer.publicKeyPem }),
  };

  async function putManifest(manifest, expectedEpoch) {
    const hex = extractSha256Hex(manifest.integrity.digest);
    const headers = new Headers({ 'content-type': 'application/json' });
    if (expectedEpoch !== undefined) {
      headers.set('x-catalog-expected-epoch', String(expectedEpoch));
    }
    return worker.fetch(
      new Request(`https://registry.example.test/v1/manifests/${hex}`, {
        method: 'PUT',
        headers,
        body: `${canonicalJson(manifest)}\n`,
      }),
      env,
    );
  }

  // Build diamond dependency graph:
  // leaf-contract@1.0.0 <- mid-step-a@1.0.0 <- wf-orders@1.0.0
  // leaf-contract@1.0.0 <- mid-step-b@1.0.0 <- wf-orders@1.0.0
  // leaf-contract@1.0.0 <- wf-billing@2.0.0
  const leaf = await createModuleManifest({
    moduleId: 'contracts/leaf',
    moduleRevision: '1.0.0',
    kind: 'module',
    dependencies: [],
    verificationObligations: [{ suiteId: 'contracts/leaf.test.ts', subject: 'contract:leaf' }],
    crypto: webCrypto,
    signing: { keyId: signer.keyId, privateKey: signer.privateKey },
  });

  const midA = await createModuleManifest({
    moduleId: 'steps/mid-a',
    moduleRevision: '1.0.0',
    kind: 'module',
    dependencies: [
      {
        moduleId: 'contracts/leaf',
        moduleRevision: '1.0.0',
        role: 'contract',
        targetId: 'leaf.v1',
        contractDigest: leaf.integrity.digest,
      },
    ],
    verificationObligations: [{ suiteId: 'steps/mid-a.test.ts', subject: 'step:mid-a' }],
    crypto: webCrypto,
    signing: { keyId: signer.keyId, privateKey: signer.privateKey },
  });

  const midB = await createModuleManifest({
    moduleId: 'steps/mid-b',
    moduleRevision: '1.0.0',
    kind: 'module',
    dependencies: [
      {
        moduleId: 'contracts/leaf',
        moduleRevision: '1.0.0',
        role: 'contract',
        targetId: 'leaf.v1',
        contractDigest: leaf.integrity.digest,
      },
    ],
    verificationObligations: [{ suiteId: 'steps/mid-b.test.ts', subject: 'step:mid-b' }],
    crypto: webCrypto,
    signing: { keyId: signer.keyId, privateKey: signer.privateKey },
  });

  const wfOrders = await createModuleManifest({
    moduleId: 'workflows/orders',
    moduleRevision: '1.0.0',
    kind: 'workflow',
    workflowId: 'orders.v1',
    dependencies: [
      { moduleId: 'steps/mid-b', moduleRevision: '1.0.0', role: 'step', targetId: 'mid-b' },
      { moduleId: 'steps/mid-a', moduleRevision: '1.0.0', role: 'step', targetId: 'mid-a' },
    ],
    verificationObligations: [
      { suiteId: 'workflows/orders/integration.test.ts', subject: 'workflow:orders.v1' },
      { suiteId: 'workflows/orders/acceptance.test.ts', subject: 'workflow:orders.v1' },
    ],
    crypto: webCrypto,
    signing: { keyId: signer.keyId, privateKey: signer.privateKey },
  });

  const wfBilling = await createModuleManifest({
    moduleId: 'workflows/billing',
    moduleRevision: '2.0.0',
    kind: 'workflow',
    workflowId: 'billing.v2',
    dependencies: [
      {
        moduleId: 'contracts/leaf',
        moduleRevision: '1.0.0',
        role: 'contract',
        targetId: 'leaf.v1',
        contractDigest: leaf.integrity.digest,
      },
    ],
    verificationObligations: [{ suiteId: 'workflows/billing/integration.test.ts', subject: 'workflow:billing.v2' }],
    crypto: webCrypto,
    signing: { keyId: signer.keyId, privateKey: signer.privateKey },
  });

  // Initial epoch is 0
  const epoch0 = await worker.fetch(new Request('https://registry.example.test/v1/catalog/epoch'), env);
  assert.equal(epoch0.status, 200);
  assert.deepEqual(await epoch0.json(), { epoch: 0 });

  // Stale CAS expectedEpoch fails closed with 409 EPOCH_CONFLICT
  const staleCas = await putManifest(leaf, 99);
  assert.equal(staleCas.status, 409);
  assert.equal((await staleCas.json()).error, 'EPOCH_CONFLICT');

  // Publish all manifests with exact monotonic CAS epochs 0 -> 5
  const manifests = [leaf, midA, midB, wfOrders, wfBilling];
  for (let i = 0; i < manifests.length; i++) {
    const resp = await putManifest(manifests[i], i);
    assert.equal(resp.status, 201);
    const body = await resp.json();
    assert.equal(body.status, 'written');
    assert.equal(body.catalogEpoch, i + 1);
  }

  // GET manifest returns verified canonical manifest
  const getWf = await worker.fetch(
    new Request(`https://registry.example.test/v1/manifests/${extractSha256Hex(wfOrders.integrity.digest)}`),
    env,
  );
  assert.equal(getWf.status, 200);
  assert.deepEqual(await getWf.json(), wfOrders);

  // Idempotent re-PUT returns 200 without bumping epoch
  const idempotent = await putManifest(wfOrders);
  assert.equal(idempotent.status, 200);
  assert.equal((await idempotent.json()).catalogEpoch, 5);

  // Conflicting manifest for already-committed (moduleId, moduleRevision) fails with 409 MANIFEST_CONFLICT
  const conflictingWf = await createModuleManifest({
    moduleId: 'workflows/orders',
    moduleRevision: '1.0.0',
    kind: 'workflow',
    workflowId: 'orders.v1',
    dependencies: [{ moduleId: 'steps/mid-a', moduleRevision: '1.0.0', role: 'step', targetId: 'mid-a' }],
    verificationObligations: [{ suiteId: 'workflows/orders/other.test.ts', subject: 'workflow:orders.v1' }],
    crypto: webCrypto,
    signing: { keyId: signer.keyId, privateKey: signer.privateKey },
  });
  const conflictResp = await putManifest(conflictingWf);
  assert.equal(conflictResp.status, 409);
  assert.equal((await conflictResp.json()).error, 'MANIFEST_CONFLICT');

  // Query reverse-deps across diamond graph -> sorted deterministic impactedWorkflows
  const revResp = await worker.fetch(
    new Request('https://registry.example.test/v1/reverse-deps?moduleId=contracts/leaf&moduleRevision=1.0.0'),
    env,
  );
  assert.equal(revResp.status, 200);
  const revBody = await revResp.json();
  assert.equal(revBody.schema, REVERSE_DEPS_SCHEMA);
  assert.deepEqual(revBody.target, { moduleId: 'contracts/leaf', moduleRevision: '1.0.0' });
  assert.equal(revBody.catalogEpoch, 5);
  assert.equal(revBody.impactedWorkflows.length, 2);
  assert.deepEqual(revBody.impactedWorkflows[0], {
    workflowId: 'billing.v2',
    moduleId: 'workflows/billing',
    moduleRevision: '2.0.0',
    manifestDigest: wfBilling.integrity.digest,
    viaPath: ['contracts/leaf@1.0.0', 'workflows/billing@2.0.0'],
    obligations: [{ suiteId: 'workflows/billing/integration.test.ts', subject: 'workflow:billing.v2' }],
  });
  assert.deepEqual(revBody.impactedWorkflows[1], {
    workflowId: 'orders.v1',
    moduleId: 'workflows/orders',
    moduleRevision: '1.0.0',
    manifestDigest: wfOrders.integrity.digest,
    // Deterministic lexicographic tie-breaker across diamond paths: mid-a < mid-b
    viaPath: ['contracts/leaf@1.0.0', 'steps/mid-a@1.0.0', 'workflows/orders@1.0.0'],
    obligations: [
      { suiteId: 'workflows/orders/acceptance.test.ts', subject: 'workflow:orders.v1' },
      { suiteId: 'workflows/orders/integration.test.ts', subject: 'workflow:orders.v1' },
    ],
  });

  // Negative control 1: Tamper 1 byte in R2 manifest blob -> GET /v1/reverse-deps fails closed 502
  const midAKey = manifestObjectKey(midA.integrity.digest);
  const origMidABlob = bucket.objects.get(midAKey);
  bucket.objects.set(midAKey, origMidABlob.replace('step:mid-a', 'step:mid-X'));
  const tamperedRev = await worker.fetch(
    new Request('https://registry.example.test/v1/reverse-deps?moduleId=contracts/leaf&moduleRevision=1.0.0'),
    env,
  );
  assert.equal(tamperedRev.status, 502);
  assert.equal((await tamperedRev.json()).error, 'UNVERIFIED_MANIFEST_BLOB');
  bucket.objects.set(midAKey, origMidABlob);

  // Negative control 2: Delete referenced R2 manifest blob -> fails closed 502 MISSING_MANIFEST_BLOB
  bucket.objects.delete(midAKey);
  const missingRev = await worker.fetch(
    new Request('https://registry.example.test/v1/reverse-deps?moduleId=contracts/leaf&moduleRevision=1.0.0'),
    env,
  );
  assert.equal(missingRev.status, 502);
  assert.equal((await missingRev.json()).error, 'MISSING_MANIFEST_BLOB');
  bucket.objects.set(midAKey, origMidABlob);

  // Negative control 3: Strip signature from stored R2 manifest -> fails closed 502 UNVERIFIED_MANIFEST_BLOB
  const parsedMidA = JSON.parse(origMidABlob);
  delete parsedMidA.signature;
  bucket.objects.set(midAKey, `${canonicalJson(parsedMidA)}\n`);
  const unsignedBlobRev = await worker.fetch(
    new Request('https://registry.example.test/v1/reverse-deps?moduleId=contracts/leaf&moduleRevision=1.0.0'),
    env,
  );
  assert.equal(unsignedBlobRev.status, 502);
  assert.equal((await unsignedBlobRev.json()).error, 'UNVERIFIED_MANIFEST_BLOB');
  bucket.objects.set(midAKey, origMidABlob);

  // Negative control 4: Forged/stale reverse_edges row in SQLite not present in verified R2 manifest -> 502 STALE_REVERSE_EDGE
  db.prepare(
    `INSERT INTO reverse_edges (
      dep_module_id, dep_module_revision, dep_role, dep_target_id, contract_digest,
      consumer_module_id, consumer_module_revision, consumer_manifest_digest
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    'contracts/forged',
    '1.0.0',
    'contract',
    'forged.v1',
    null,
    wfBilling.moduleId,
    wfBilling.moduleRevision,
    wfBilling.integrity.digest,
  );
  const staleEdgeRev = await worker.fetch(
    new Request('https://registry.example.test/v1/reverse-deps?moduleId=contracts/forged&moduleRevision=1.0.0'),
    env,
  );
  assert.equal(staleEdgeRev.status, 502);
  assert.equal((await staleEdgeRev.json()).error, 'STALE_REVERSE_EDGE');

  // Negative control 5: Directed cycle in module dependencies -> fails closed 409 DEPENDENCY_CYCLE
  const cycA = await createModuleManifest({
    moduleId: 'steps/cyc-a',
    moduleRevision: '1.0.0',
    kind: 'module',
    dependencies: [{ moduleId: 'steps/cyc-b', moduleRevision: '1.0.0', role: 'step', targetId: 'cyc-b' }],
    verificationObligations: [],
    crypto: webCrypto,
    signing: { keyId: signer.keyId, privateKey: signer.privateKey },
  });
  const cycB = await createModuleManifest({
    moduleId: 'steps/cyc-b',
    moduleRevision: '1.0.0',
    kind: 'module',
    dependencies: [{ moduleId: 'steps/cyc-a', moduleRevision: '1.0.0', role: 'step', targetId: 'cyc-a' }],
    verificationObligations: [],
    crypto: webCrypto,
    signing: { keyId: signer.keyId, privateKey: signer.privateKey },
  });
  assert.equal(cycA.schema, MODULE_MANIFEST_SCHEMA);
  assert.equal((await putManifest(cycA)).status, 201);
  assert.equal((await putManifest(cycB)).status, 201);

  const cycleRev = await worker.fetch(
    new Request('https://registry.example.test/v1/reverse-deps?moduleId=steps/cyc-a&moduleRevision=1.0.0'),
    env,
  );
  assert.equal(cycleRev.status, 409);
  const cycleBody = await cycleRev.json();
  assert.equal(cycleBody.error, 'DEPENDENCY_CYCLE');
  assert.ok(Array.isArray(cycleBody.cycle) && cycleBody.cycle.length >= 3);
});
