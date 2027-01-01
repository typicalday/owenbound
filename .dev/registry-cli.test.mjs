import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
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
import { fileURLToPath } from 'node:url';
import {
  createVerificationIdentity,
  createVerificationReceipt,
  generateEd25519KeyPair,
  nodeReceiptCrypto,
  receiptObjectKey,
  verifyVerificationReceipt,
} from '../tools/receipt-store.mjs';
import {
  IMPACT_PLAN_SCHEMA,
  MODULE_MANIFEST_SCHEMA,
  REGISTRY_REUSE_SCHEMA,
  REVERSE_DEP_RESULT_SCHEMA,
  RegistryConflictError,
  RegistryIntegrityError,
  canonicalJson,
  createFileRegistryStore,
  createModuleManifest,
  createReleaseCatalogEntryFromManifest,
  decodeModuleManifest,
  extractSha256Hex,
  manifestsEquivalentForPut,
  resolveReverseDependencies,
  runRegistryCli,
} from '../tools/registry.mjs';

const repoRoot = fileURLToPath(new URL('../', import.meta.url));
const cliPath = join(repoRoot, 'tools/registry.mjs');

function sha256Digest(text) {
  return `sha256:${createHash('sha256').update(text).digest('hex')}`;
}

function makeTempDir(t, prefix = 'owenbound-registry-cli-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function createSampleSignedReceipt(keyPair, label = 'base') {
  const identity = createVerificationIdentity({
    subject: {
      kind: 'unit',
      suite: `steps/${label}/run.test.ts`,
      owner: `steps/${label}/run.ts`,
    },
    files: [
      { path: '.owenbound-policy.json', role: 'policy', digest: sha256Digest('{"steps":[]}') },
      { path: `steps/${label}/run.ts`, role: 'handler', digest: sha256Digest(`export const ${label} = () => 1;`) },
    ],
    runtime: {
      node: process.version,
      platform: process.platform,
      arch: process.arch,
      owenboundVersion: '0.1.0-rc.5',
      runnerArgs: ['--test'],
    },
    policyDigest: sha256Digest('{"steps":[]}'),
    toolVersion: '0.1.0-rc.5',
  });
  return createVerificationReceipt({
    identity,
    verdict: { status: 'passed', exitCode: 0, durationMs: 12, testsRun: 1 },
    provenance: {
      recordedAt: '2026-12-31T00:00:00.000Z',
      commit: 'c'.repeat(40),
      tool: 'owenbound-check',
      toolVersion: '0.1.0-rc.5',
    },
    crypto: nodeReceiptCrypto,
    ...(keyPair ? { signing: { keyId: keyPair.keyId, privateKey: keyPair.privateKey } } : {}),
  });
}

async function invokeCli(argv, options = {}) {
  let stdout = '';
  let stderr = '';
  const { exitCode, result } = await runRegistryCli(argv, {
    ...options,
    writeStdout: (chunk) => { stdout += chunk; },
    writeStderr: (chunk) => { stderr += chunk; },
  });
  return { exitCode, result, stdout, stderr };
}

test('owenbound-registry local publish, verify, query --reverse-deps, and reuse end-to-end with 0o700/0o600 permissions', async (t) => {
  const scratch = makeTempDir(t);
  const registryDir = join(scratch, 'registry');
  const keyPair = generateEd25519KeyPair();
  const privKeyPath = join(scratch, 'sign.pem');
  const pubKeyPath = join(scratch, 'verify.pem');
  writeFileSync(privKeyPath, keyPair.privateKeyPem, { mode: 0o600 });
  writeFileSync(pubKeyPath, keyPair.publicKeyPem, { mode: 0o600 });

  const receipt = await createSampleSignedReceipt(keyPair, 'base');
  const receiptFile = join(scratch, 'receipt.json');
  writeFileSync(receiptFile, `${canonicalJson(receipt)}\n`);

  // 1. Publish base module with signed manifest + attached signed receipt.
  const baseOut = join(scratch, 'base-manifest.json');
  const pubBase = await invokeCli([
    'publish',
    '--registry-dir', registryDir,
    '--module-id', 'domain.base',
    '--revision', '1.0.0',
    '--kind', 'step',
    '--content-digest', sha256Digest('base-src'),
    '--published-at', '2026-12-31T00:00:00.000Z',
    '--commit', 'a'.repeat(40),
    '--sign-key', privKeyPath,
    '--receipt', receiptFile,
    '--expected-epoch', '0',
    '--out', baseOut,
    '--json',
  ], { cwd: scratch });

  assert.equal(pubBase.exitCode, 0, pubBase.stderr);
  const basePayload = JSON.parse(pubBase.stdout);
  assert.equal(basePayload.ok, true);
  assert.equal(basePayload.status, 'published');
  assert.equal(basePayload.epoch, 1);
  assert.equal(basePayload.signed, true);
  assert.equal(basePayload.keyId, keyPair.keyId);
  assert.equal(basePayload.manifest.schema, MODULE_MANIFEST_SCHEMA);
  assert.deepEqual(basePayload.manifest.receiptDigests, [receipt.identityDigest]);
  assert.equal(basePayload.receipts[0].status, 'written');

  // Verify private permissions and no leftover temp files.
  const manifestHex = extractSha256Hex(basePayload.manifestDigest);
  const manifestFilePath = join(registryDir, 'manifests', 'v1', manifestHex.slice(0, 2), `${manifestHex}.json`);
  if (process.platform !== 'win32') {
    assert.equal(lstatSync(registryDir).mode & 0o777, 0o700);
    assert.equal(lstatSync(manifestFilePath).mode & 0o777, 0o600);
  }
  assert.deepEqual(readdirSync(dirname(manifestFilePath)), [`${manifestHex}.json`]);

  // 2. Publish consumer module depending on domain.base@1.0.0.
  const pubConsumer = await invokeCli([
    'publish',
    '--registry-dir', registryDir,
    '--module-id', 'workflow.checkout',
    '--revision', '1.0.0',
    '--kind', 'workflow',
    '--content-digest', sha256Digest('checkout-src'),
    '--dep', `domain.base@1.0.0=${basePayload.manifestDigest}`,
    '--published-at', '2026-12-31T00:01:00.000Z',
    '--sign-key', privKeyPath,
    '--expected-epoch', '1',
    '--json',
  ], { cwd: scratch });
  assert.equal(pubConsumer.exitCode, 0, pubConsumer.stderr);
  assert.equal(JSON.parse(pubConsumer.stdout).epoch, 2);

  // 3. CAS epoch conflict and immutable release conflict must fail closed.
  await assert.rejects(
    () => invokeCli([
      'publish',
      '--registry-dir', registryDir,
      '--module-id', 'domain.other',
      '--revision', '1.0.0',
      '--content-digest', sha256Digest('other'),
      '--published-at', '2026-12-31T00:02:00.000Z',
      '--expected-epoch', '0',
    ], { cwd: scratch }),
    (err) => err instanceof RegistryConflictError && /CAS epoch conflict/u.test(err.message),
  );

  await assert.rejects(
    () => invokeCli([
      'publish',
      '--registry-dir', registryDir,
      '--module-id', 'domain.base',
      '--revision', '1.0.0',
      '--content-digest', sha256Digest('mutated-base-src'),
      '--published-at', '2026-12-31T00:02:00.000Z',
      '--sign-key', privKeyPath,
    ], { cwd: scratch }),
    (err) => err instanceof RegistryConflictError && /already exists with a different manifestDigest/u.test(err.message),
  );

  // 4. Verify manifest + referenced receipts.
  const verifyOk = await invokeCli([
    'verify',
    '--registry-dir', registryDir,
    '--module-id', 'domain.base',
    '--revision', '1.0.0',
    '--verify-key', pubKeyPath,
    '--verify-receipts',
    '--json',
  ], { cwd: scratch });
  assert.equal(verifyOk.exitCode, 0, verifyOk.stderr);
  const verifyData = JSON.parse(verifyOk.stdout);
  assert.equal(verifyData.ok, true);
  assert.equal(verifyData.signatureVerified, true);
  assert.equal(verifyData.receipts.verified.length, 1);

  // Verify with wrong key fails closed (exit 1).
  const otherKey = generateEd25519KeyPair();
  const wrongPubPath = join(scratch, 'wrong.pem');
  writeFileSync(wrongPubPath, otherKey.publicKeyPem);
  const verifyWrongKey = await invokeCli([
    'verify',
    '--manifest', baseOut,
    '--verify-key', wrongPubPath,
    '--json',
  ], { cwd: scratch });
  assert.equal(verifyWrongKey.exitCode, 1);
  assert.equal(JSON.parse(verifyWrongKey.stdout).code, 'invalid-signature');

  // 5. Query reverse dependencies.
  const queryRev = await invokeCli([
    'query',
    '--registry-dir', registryDir,
    '--reverse-deps',
    '--module-id', 'domain.base',
    '--revision', '1.0.0',
    '--json',
  ], { cwd: scratch });
  assert.equal(queryRev.exitCode, 0, queryRev.stderr);
  const revData = JSON.parse(queryRev.stdout);
  assert.equal(revData.schema, REVERSE_DEP_RESULT_SCHEMA);
  assert.equal(revData.ok, true);
  assert.equal(revData.catalogEpoch, 2);
  assert.deepEqual(revData.directDependents.map((d) => d.moduleId), ['workflow.checkout']);

  // Query with unknown target fails closed (exit 1).
  const queryMissing = await invokeCli([
    'query',
    '--registry-dir', registryDir,
    '--reverse-deps',
    '--module-id', 'does.not.exist',
    '--revision', '1.0.0',
    '--json',
  ], { cwd: scratch });
  assert.equal(queryMissing.exitCode, 1);
  assert.equal(JSON.parse(queryMissing.stdout).failureCode, 'target-not-found');

  // 6. Reuse verification receipts.
  const reuseOk = await invokeCli([
    'reuse',
    '--registry-dir', registryDir,
    '--module-id', 'domain.base',
    '--revision', '1.0.0',
    '--verify-key', pubKeyPath,
    '--json',
  ], { cwd: scratch });
  assert.equal(reuseOk.exitCode, 0, reuseOk.stderr);
  const reuseData = JSON.parse(reuseOk.stdout);
  assert.equal(reuseData.schema, REGISTRY_REUSE_SCHEMA);
  assert.equal(reuseData.eligible, true);
  assert.equal(reuseData.summary.reused, 1);

  // Reuse for manifest with no receipts fails closed unless --allow-empty.
  const reuseEmpty = await invokeCli([
    'reuse',
    '--registry-dir', registryDir,
    '--module-id', 'workflow.checkout',
    '--revision', '1.0.0',
    '--verify-key', pubKeyPath,
    '--json',
  ], { cwd: scratch });
  assert.equal(reuseEmpty.exitCode, 1);
  assert.equal(JSON.parse(reuseEmpty.stdout).eligible, false);
});

test('owenbound-registry remote HTTP mode exercises manifests, CAS 409 conflicts, reverse-deps, Phase D.2 receipts, and auth secret hygiene', async (t) => {
  const scratch = makeTempDir(t);
  const keyPair = generateEd25519KeyPair();
  const privKeyPath = join(scratch, 'sign.pem');
  const pubKeyPath = join(scratch, 'verify.pem');
  writeFileSync(privKeyPath, keyPair.privateKeyPem, { mode: 0o600 });
  writeFileSync(pubKeyPath, keyPair.publicKeyPem, { mode: 0o600 });

  const secretToken = 'Bearer super-secret-registry-token-do-not-leak';
  const manifests = new Map();
  const receipts = new Map();
  const catalogEntries = [];
  let epoch = 0;
  let observedAuthHeaders = 0;

  const server = createServer(async (req, res) => {
    const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.headers.authorization !== secretToken) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'unauthorized' }));
      return;
    }
    observedAuthHeaders += 1;

    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const bodyText = Buffer.concat(chunks).toString('utf8');

    // Phase D.2 receipt route: /v1/:aa/:hex.json
    const receiptMatch = /^\/v1\/([0-9a-f]{2})\/([0-9a-f]{64})\.json$/u.exec(reqUrl.pathname);
    if (receiptMatch) {
      const [, aa, hex] = receiptMatch;
      if (!hex.startsWith(aa)) {
        res.writeHead(400).end();
        return;
      }
      const key = `sha256:${hex}`;
      if (req.method === 'PUT') {
        const parsed = JSON.parse(bodyText);
        const verified = await verifyVerificationReceipt(parsed, {
          crypto: nodeReceiptCrypto,
          publicKey: keyPair.publicKey,
          expectedIdentityDigest: key,
        });
        if (!verified.ok) {
          res.writeHead(400, { 'content-type': 'application/json' }).end(JSON.stringify({ error: verified.code }));
          return;
        }
        if (receipts.has(key)) {
          res.writeHead(409, { 'content-type': 'application/json' }).end(JSON.stringify({ error: 'conflict' }));
          return;
        }
        receipts.set(key, `${canonicalJson(verified.receipt)}\n`);
        res.writeHead(201).end();
        return;
      }
      if (req.method === 'GET') {
        const stored = receipts.get(key);
        if (!stored) {
          res.writeHead(404).end();
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' }).end(stored);
        return;
      }
    }

    // Manifest route: /v1/manifests/:hex
    const manifestMatch = /^\/v1\/manifests\/([0-9a-f]{64})$/u.exec(reqUrl.pathname);
    if (manifestMatch) {
      const hex = manifestMatch[1];
      const key = `sha256:${hex}`;
      if (req.method === 'PUT') {
        const parsed = decodeModuleManifest(JSON.parse(bodyText));
        if (parsed.integrity.digest !== key) {
          res.writeHead(400).end();
          return;
        }
        const existingRaw = manifests.get(key);
        if (existingRaw !== undefined) {
          const existing = decodeModuleManifest(JSON.parse(existingRaw));
          if (!manifestsEquivalentForPut(existing, parsed)) {
            res.writeHead(409, { 'content-type': 'application/json' }).end(JSON.stringify({ error: 'manifest-conflict' }));
            return;
          }
          res.writeHead(200).end();
          return;
        }
        manifests.set(key, `${canonicalJson(parsed)}\n`);
        res.writeHead(201).end();
        return;
      }
      if (req.method === 'GET') {
        const stored = manifests.get(key);
        if (!stored) {
          res.writeHead(404).end();
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' }).end(stored);
        return;
      }
    }

    // Catalog releases route: /v1/catalog/releases
    if (reqUrl.pathname === '/v1/catalog/releases') {
      if (req.method === 'POST') {
        const payload = JSON.parse(bodyText);
        if (payload.expectedEpoch !== undefined && payload.expectedEpoch !== epoch) {
          res.writeHead(409, { 'content-type': 'application/json' }).end(JSON.stringify({ error: 'epoch-mismatch', actualEpoch: epoch }));
          return;
        }
        const manifest = decodeModuleManifest(payload.manifest);
        const existing = catalogEntries.find((e) => e.moduleId === manifest.moduleId && e.revision === manifest.revision);
        if (existing) {
          if (existing.manifestDigest !== manifest.integrity.digest) {
            res.writeHead(409, { 'content-type': 'application/json' }).end(JSON.stringify({ error: 'release-conflict' }));
            return;
          }
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ epoch, entry: existing }));
          return;
        }
        epoch += 1;
        const entry = await createReleaseCatalogEntryFromManifest({
          manifest,
          epoch,
          crypto: nodeReceiptCrypto,
          signing: { keyId: keyPair.keyId, privateKey: keyPair.privateKey },
        });
        catalogEntries.push(entry);
        res.writeHead(201, { 'content-type': 'application/json' }).end(JSON.stringify({ epoch, entry }));
        return;
      }
      if (req.method === 'GET') {
        const moduleId = reqUrl.searchParams.get('moduleId');
        const revision = reqUrl.searchParams.get('revision');
        if (moduleId && revision) {
          const entry = catalogEntries.find((e) => e.moduleId === moduleId && e.revision === revision) ?? null;
          if (!entry) {
            res.writeHead(404).end();
            return;
          }
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ epoch, entry }));
          return;
        }
        const filtered = moduleId ? catalogEntries.filter((e) => e.moduleId === moduleId) : catalogEntries;
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ epoch, entries: filtered }));
        return;
      }
    }

    // Reverse deps route: /v1/catalog/reverse-deps
    if (reqUrl.pathname === '/v1/catalog/reverse-deps' && req.method === 'GET') {
      const moduleId = reqUrl.searchParams.get('moduleId');
      const revision = reqUrl.searchParams.get('revision') ?? undefined;
      const failOnCycle = reqUrl.searchParams.get('failOnCycle') === 'true';
      const maxDepthParam = reqUrl.searchParams.get('maxDepth');
      const result = resolveReverseDependencies({
        entries: catalogEntries,
        targets: [{ moduleId, ...(revision ? { revision } : {}) }],
        catalogEpoch: epoch,
        failOnCycle,
        ...(maxDepthParam ? { maxDepth: Number.parseInt(maxDepthParam, 10) } : {}),
      });
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(result));
      return;
    }

    res.writeHead(404).end();
  });

  await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
  t.after(() => server.close());
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;
  const env = { ...process.env, OWENBOUND_TEST_REG_AUTH: secretToken };

  const receipt = await createSampleSignedReceipt(keyPair, 'remote');
  const receiptFile = join(scratch, 'remote-receipt.json');
  writeFileSync(receiptFile, `${canonicalJson(receipt)}\n`);

  // Publish base + receipt remotely.
  const pubBase = await invokeCli([
    'publish',
    '--registry-url', baseUrl,
    '--auth-env', 'OWENBOUND_TEST_REG_AUTH',
    '--module-id', 'pkg.core',
    '--revision', '1.0.0',
    '--content-digest', sha256Digest('core-remote'),
    '--published-at', '2026-12-31T00:00:00.000Z',
    '--sign-key', privKeyPath,
    '--receipt', receiptFile,
    '--expected-epoch', '0',
    '--json',
  ], { cwd: scratch, env });
  assert.equal(pubBase.exitCode, 0, pubBase.stderr);
  assert.ok(!pubBase.stdout.includes(secretToken));
  assert.ok(!pubBase.stderr.includes(secretToken));
  assert.ok(receipts.has(receipt.identityDigest));
  assert.ok(receiptObjectKey(receipt.identityDigest).startsWith('v1/'));

  const baseDigest = JSON.parse(pubBase.stdout).manifestDigest;

  // Publish dependent remotely.
  const pubDep = await invokeCli([
    'publish',
    '--registry-url', baseUrl,
    '--auth-env', 'OWENBOUND_TEST_REG_AUTH',
    '--module-id', 'pkg.app',
    '--revision', '1.0.0',
    '--kind', 'workflow',
    '--content-digest', sha256Digest('app-remote'),
    '--dep', `pkg.core@1.0.0=${baseDigest}`,
    '--published-at', '2026-12-31T00:01:00.000Z',
    '--sign-key', privKeyPath,
    '--expected-epoch', '1',
    '--json',
  ], { cwd: scratch, env });
  assert.equal(pubDep.exitCode, 0, pubDep.stderr);

  // Remote 409 CAS conflict must reject cleanly without leaking auth secret.
  await assert.rejects(
    () => invokeCli([
      'publish',
      '--registry-url', baseUrl,
      '--auth-env', 'OWENBOUND_TEST_REG_AUTH',
      '--module-id', 'pkg.other',
      '--revision', '1.0.0',
      '--content-digest', sha256Digest('other'),
      '--published-at', '2026-12-31T00:02:00.000Z',
      '--sign-key', privKeyPath,
      '--expected-epoch', '0',
    ], { cwd: scratch, env }),
    (err) => err instanceof RegistryConflictError && !err.message.includes(secretToken),
  );

  // Remote verify + verify-receipts.
  const ver = await invokeCli([
    'verify',
    '--registry-url', baseUrl,
    '--auth-env', 'OWENBOUND_TEST_REG_AUTH',
    '--module-id', 'pkg.core',
    '--revision', '1.0.0',
    '--verify-key', pubKeyPath,
    '--verify-receipts',
    '--json',
  ], { cwd: scratch, env });
  assert.equal(ver.exitCode, 0, ver.stderr);
  assert.equal(JSON.parse(ver.stdout).receipts.verified.length, 1);

  // Remote query reverse-deps.
  const rev = await invokeCli([
    'query',
    '--registry-url', baseUrl,
    '--auth-env', 'OWENBOUND_TEST_REG_AUTH',
    '--reverse-deps',
    '--module-id', 'pkg.core',
    '--revision', '1.0.0',
    '--json',
  ], { cwd: scratch, env });
  assert.equal(rev.exitCode, 0, rev.stderr);
  assert.deepEqual(JSON.parse(rev.stdout).directDependents.map((d) => d.moduleId), ['pkg.app']);

  // Remote reuse via composite store (local backfill + remote HTTP store).
  const localReceiptCache = join(scratch, 'local-cache');
  const reuse = await invokeCli([
    'reuse',
    '--registry-url', baseUrl,
    '--auth-env', 'OWENBOUND_TEST_REG_AUTH',
    '--receipt-store', localReceiptCache,
    '--module-id', 'pkg.core',
    '--revision', '1.0.0',
    '--verify-key', pubKeyPath,
    '--json',
  ], { cwd: scratch, env });
  assert.equal(reuse.exitCode, 0, reuse.stderr);
  const reuseJson = JSON.parse(reuse.stdout);
  assert.equal(reuseJson.eligible, true);
  assert.equal(reuseJson.storeKind, 'composite');
  assert.ok(!reuse.stdout.includes(secretToken));
  assert.ok(observedAuthHeaders >= 6);

  // Remote impact combines reverse-deps with remote signed receipt reuse without leaking auth secret.
  const remoteImpact = await invokeCli([
    'impact',
    '--registry-url', baseUrl,
    '--auth-env', 'OWENBOUND_TEST_REG_AUTH',
    '--module-id', 'pkg.core',
    '--revision', '1.0.0',
    '--verify-key', pubKeyPath,
    '--json',
  ], { cwd: scratch, env });
  assert.equal(remoteImpact.exitCode, 0, remoteImpact.stderr);
  assert.ok(!remoteImpact.stdout.includes(secretToken));
  assert.ok(!remoteImpact.stderr.includes(secretToken));
  const remoteImpactJson = JSON.parse(remoteImpact.stdout);
  assert.equal(remoteImpactJson.schema, IMPACT_PLAN_SCHEMA);
  assert.equal(remoteImpactJson.ok, true);
  assert.deepEqual(remoteImpactJson.reused.map((c) => c.moduleId), ['pkg.core']);
  assert.deepEqual(remoteImpactJson.toVerify.map((c) => c.moduleId), ['pkg.app']);
});

test('owenbound-registry rejects symlinks, non-HTTPS remote URLs, and runs cleanly as a subprocess', async (t) => {
  const scratch = makeTempDir(t);
  const realKey = join(scratch, 'real.pem');
  const linkKey = join(scratch, 'link.pem');
  const keyPair = generateEd25519KeyPair();
  writeFileSync(realKey, keyPair.privateKeyPem, { mode: 0o600 });
  symlinkSync(realKey, linkKey);

  // Symlink key rejected.
  await assert.rejects(
    () => invokeCli([
      'publish',
      '--module-id', 'sym.test',
      '--revision', '1.0.0',
      '--content-digest', sha256Digest('sym'),
      '--published-at', '2026-12-31T00:00:00.000Z',
      '--sign-key', linkKey,
    ], { cwd: scratch }),
    /regular file|symlink/iu,
  );

  // Non-HTTPS non-loopback remote URL rejected.
  await assert.rejects(
    () => invokeCli([
      'query',
      '--registry-url', 'http://registry.example.test',
      '--json',
    ], { cwd: scratch }),
    /non-HTTPS/u,
  );

  // Symlink inside FileRegistryStore rejected.
  const storeDir = join(scratch, 'store-link');
  const targetDir = join(scratch, 'target');
  const realStore = createFileRegistryStore(targetDir);
  assert.equal(realStore.rootDir, targetDir);
  symlinkSync(targetDir, storeDir);
  const symlinkStore = createFileRegistryStore(storeDir);
  await assert.rejects(() => symlinkStore.getCatalog(), /symbolic link/u);

  // Direct Node subprocess execution (--help and invalid command exit 1).
  const helpOut = execFileSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
  assert.match(helpOut, /Usage: owenbound-registry/u);

  const badCmd = spawnSync(process.execPath, [cliPath, 'unknown-subcommand'], { encoding: 'utf8' });
  assert.equal(badCmd.status, 1);
  assert.match(badCmd.stderr, /Unknown owenbound-registry command/u);
});

test('owenbound-registry publish enforces --verify-key, --expected-key-id, and --require-signature before writing any artifact', async (t) => {
  const scratch = makeTempDir(t);
  const keyPair = generateEd25519KeyPair();
  const pubKeyPath = join(scratch, 'verify.pem');
  writeFileSync(pubKeyPath, keyPair.publicKeyPem, { mode: 0o600 });

  const signedManifest = await createModuleManifest({
    moduleId: 'domain.signed',
    revision: '1.0.0',
    kind: 'step',
    contentDigest: sha256Digest('signed-module'),
    publishedAt: '2026-12-31T00:00:00.000Z',
    provenance: { commit: 'a'.repeat(40), tool: 'owenbound-registry', toolVersion: '0.1.0-rc.5' },
    crypto: nodeReceiptCrypto,
    signing: { keyId: keyPair.keyId, privateKey: keyPair.privateKey },
  });

  // Alter one base64url character of the Ed25519 signature while keeping integrity.digest intact.
  const originalSig = signedManifest.signature.value;
  const replacementChar = originalSig[0] === 'A' ? 'B' : 'A';
  const tamperedManifest = {
    ...signedManifest,
    signature: {
      ...signedManifest.signature,
      value: `${replacementChar}${originalSig.slice(1)}`,
    },
  };
  const tamperedPath = join(scratch, 'tampered-manifest.json');
  writeFileSync(tamperedPath, `${canonicalJson(tamperedManifest)}\n`);

  const validPath = join(scratch, 'valid-manifest.json');
  writeFileSync(validPath, `${canonicalJson(signedManifest)}\n`);

  const registryDir = join(scratch, 'registry-clean');
  const outPath = join(scratch, 'out-manifest.json');

  // 1. Subprocess CLI must exit 1 on tampered signature and write zero manifest/catalog/out artifacts.
  const tamperedRun = spawnSync(
    process.execPath,
    [
      cliPath,
      'publish',
      '--manifest', tamperedPath,
      '--registry-dir', registryDir,
      '--verify-key', pubKeyPath,
      '--require-signature',
      '--out', outPath,
      '--json',
    ],
    { cwd: scratch, encoding: 'utf8' },
  );
  assert.equal(tamperedRun.status, 1);
  assert.match(tamperedRun.stderr, /invalid|signature/iu);
  assert.equal(existsSync(registryDir), false, 'Registry directory must not be created on rejected publish');
  assert.equal(existsSync(outPath), false, 'Output manifest must not be written on rejected publish');

  // 2. Wrong --expected-key-id must reject cleanly both with and without --verify-key before writing anything.
  await assert.rejects(
    () => invokeCli([
      'publish',
      '--manifest', validPath,
      '--registry-dir', registryDir,
      '--verify-key', pubKeyPath,
      '--expected-key-id', 'ed25519:different-key-id',
      '--require-signature',
      '--json',
    ], { cwd: scratch }),
    (err) => err instanceof RegistryIntegrityError && err.code === 'unknown-key',
  );
  assert.equal(existsSync(registryDir), false);

  const mismatchKeyIdNoVerifyKey = spawnSync(
    process.execPath,
    [
      cliPath,
      'publish',
      '--manifest', validPath,
      '--registry-dir', registryDir,
      '--expected-key-id', 'ed25519:different-key-id',
      '--out', outPath,
      '--json',
    ],
    { cwd: scratch, encoding: 'utf8' },
  );
  assert.equal(mismatchKeyIdNoVerifyKey.status, 1);
  assert.match(mismatchKeyIdNoVerifyKey.stderr, /does not match expected keyId/u);
  assert.equal(existsSync(registryDir), false);
  assert.equal(existsSync(outPath), false);

  // 3. Unsigned manifest must fail closed when --require-signature is set.
  const unsignedManifest = await createModuleManifest({
    moduleId: 'domain.unsigned',
    revision: '1.0.0',
    kind: 'step',
    contentDigest: sha256Digest('unsigned-module'),
    publishedAt: '2026-12-31T00:00:00.000Z',
    provenance: { commit: null, tool: 'owenbound-registry', toolVersion: '0.1.0-rc.5' },
    crypto: nodeReceiptCrypto,
  });
  const unsignedPath = join(scratch, 'unsigned-manifest.json');
  writeFileSync(unsignedPath, `${canonicalJson(unsignedManifest)}\n`);
  await assert.rejects(
    () => invokeCli([
      'publish',
      '--manifest', unsignedPath,
      '--registry-dir', registryDir,
      '--verify-key', pubKeyPath,
      '--require-signature',
      '--json',
    ], { cwd: scratch }),
    (err) => err instanceof RegistryIntegrityError && err.code === 'missing-signature',
  );
  assert.equal(existsSync(registryDir), false);

  // 4. Valid signed manifest with matching --verify-key and --expected-key-id publishes cleanly.
  const okRun = await invokeCli([
    'publish',
    '--manifest', validPath,
    '--registry-dir', registryDir,
    '--verify-key', pubKeyPath,
    '--expected-key-id', keyPair.keyId,
    '--require-signature',
    '--json',
  ], { cwd: scratch });
  assert.equal(okRun.exitCode, 0, okRun.stderr);
  const okData = JSON.parse(okRun.stdout);
  assert.equal(okData.ok, true);
  assert.equal(okData.status, 'published');
  assert.equal(okData.keyId, keyPair.keyId);
});

test('owenbound-registry publish --content-file hashes raw binary bytes including invalid UTF-8 and refuses symlinks', async (t) => {
  const scratch = makeTempDir(t);
  const rawBytes = Buffer.from([0xff, 0x00, 0x61]);
  const expectedDigest = `sha256:${createHash('sha256').update(rawBytes).digest('hex')}`;
  const corruptedUtf8Digest = `sha256:${createHash('sha256').update(rawBytes.toString('utf8'), 'utf8').digest('hex')}`;
  assert.notEqual(expectedDigest, corruptedUtf8Digest);

  const binPath = join(scratch, 'artifact.bin');
  writeFileSync(binPath, rawBytes);

  const pub = await invokeCli([
    'publish',
    '--module-id', 'pkg.binary',
    '--revision', '1.0.0',
    '--kind', 'package',
    '--content-file', binPath,
    '--published-at', '2026-12-31T00:00:00.000Z',
    '--json',
  ], { cwd: scratch });
  assert.equal(pub.exitCode, 0, pub.stderr);
  const payload = JSON.parse(pub.stdout);
  assert.equal(payload.ok, true);
  assert.equal(payload.manifest.contentDigest, expectedDigest);
  assert.notEqual(payload.manifest.contentDigest, corruptedUtf8Digest);

  // Symlink passed to --content-file must still fail closed.
  const linkPath = join(scratch, 'artifact-link.bin');
  symlinkSync(binPath, linkPath);
  await assert.rejects(
    () => invokeCli([
      'publish',
      '--module-id', 'pkg.binary',
      '--revision', '1.0.1',
      '--content-file', linkPath,
      '--published-at', '2026-12-31T00:00:00.000Z',
    ], { cwd: scratch }),
    /symbolic link/iu,
  );
});

test('owenbound-registry impact combines reverse-dep obligations with signed receipt reuse and fail-closed fallback (local + remote)', async (t) => {
  const scratch = makeTempDir(t);
  const registryDir = join(scratch, 'impact-registry');
  const keyPair = generateEd25519KeyPair();
  const privKeyPath = join(scratch, 'sign.pem');
  const pubKeyPath = join(scratch, 'verify.pem');
  writeFileSync(privKeyPath, keyPair.privateKeyPem, { mode: 0o600 });
  writeFileSync(pubKeyPath, keyPair.publicKeyPem, { mode: 0o600 });

  const baseReceipt = await createSampleSignedReceipt(keyPair, 'impact-base');
  const baseReceiptPath = join(scratch, 'base-receipt.json');
  writeFileSync(baseReceiptPath, `${canonicalJson(baseReceipt)}\n`);

  const midReceipt = await createSampleSignedReceipt(keyPair, 'impact-mid');
  const midReceiptPath = join(scratch, 'mid-receipt.json');
  writeFileSync(midReceiptPath, `${canonicalJson(midReceipt)}\n`);

  // Publish base (with signed receipt), mid (with signed receipt), and leaf (no receipt).
  const pubBase = await invokeCli([
    'publish',
    '--registry-dir', registryDir,
    '--module-id', 'impact.base',
    '--revision', '1.0.0',
    '--content-digest', sha256Digest('impact-base'),
    '--published-at', '2026-12-31T00:00:00.000Z',
    '--sign-key', privKeyPath,
    '--receipt', baseReceiptPath,
    '--json',
  ], { cwd: scratch });
  assert.equal(pubBase.exitCode, 0, pubBase.stderr);
  const baseDigest = JSON.parse(pubBase.stdout).manifestDigest;

  const pubMid = await invokeCli([
    'publish',
    '--registry-dir', registryDir,
    '--module-id', 'impact.mid',
    '--revision', '1.0.0',
    '--content-digest', sha256Digest('impact-mid'),
    '--dep', `impact.base@1.0.0=${baseDigest}`,
    '--published-at', '2026-12-31T00:01:00.000Z',
    '--sign-key', privKeyPath,
    '--receipt', midReceiptPath,
    '--json',
  ], { cwd: scratch });
  assert.equal(pubMid.exitCode, 0, pubMid.stderr);
  const midDigest = JSON.parse(pubMid.stdout).manifestDigest;

  const pubLeaf = await invokeCli([
    'publish',
    '--registry-dir', registryDir,
    '--module-id', 'impact.leaf',
    '--revision', '1.0.0',
    '--kind', 'workflow',
    '--content-digest', sha256Digest('impact-leaf'),
    '--dep', `impact.mid@1.0.0=${midDigest}`,
    '--published-at', '2026-12-31T00:02:00.000Z',
    '--sign-key', privKeyPath,
    '--json',
  ], { cwd: scratch });
  assert.equal(pubLeaf.exitCode, 0, pubLeaf.stderr);

  // 1. Local impact with --verify-key reuses base & mid, verifies leaf.
  const impactOk = await invokeCli([
    'impact',
    '--registry-dir', registryDir,
    '--module-id', 'impact.base',
    '--revision', '1.0.0',
    '--verify-key', pubKeyPath,
    '--json',
  ], { cwd: scratch });
  assert.equal(impactOk.exitCode, 0, impactOk.stderr);
  const plan = JSON.parse(impactOk.stdout);
  assert.equal(plan.schema, IMPACT_PLAN_SCHEMA);
  assert.equal(plan.mode, 'selective');
  assert.equal(plan.ok, true);
  assert.equal(plan.fallbackToFull, false);
  assert.deepEqual(plan.reused.map((c) => c.moduleId), ['impact.base', 'impact.mid']);
  assert.deepEqual(plan.toVerify.map((c) => c.moduleId), ['impact.leaf']);

  // 2. Without --verify-key, signed receipts are NOT trusted -> all 3 must be verified (fail closed).
  const impactNoKey = await invokeCli([
    'impact',
    '--registry-dir', registryDir,
    '--target', 'impact.base@1.0.0',
    '--json',
  ], { cwd: scratch });
  assert.equal(impactNoKey.exitCode, 0, impactNoKey.stderr);
  const noKeyPlan = JSON.parse(impactNoKey.stdout);
  assert.equal(noKeyPlan.reused.length, 0);
  assert.equal(noKeyPlan.toVerify.length, 3);

  // 3. Unknown target triggers fail-closed fallback (exit 1, mode='full', fallbackToFull=true).
  const impactMissing = await invokeCli([
    'impact',
    '--registry-dir', registryDir,
    '--module-id', 'impact.does-not-exist',
    '--revision', '1.0.0',
    '--verify-key', pubKeyPath,
    '--json',
  ], { cwd: scratch });
  assert.equal(impactMissing.exitCode, 1);
  const missingPlan = JSON.parse(impactMissing.stdout);
  assert.equal(missingPlan.schema, IMPACT_PLAN_SCHEMA);
  assert.equal(missingPlan.mode, 'full');
  assert.equal(missingPlan.fallbackToFull, true);
  assert.equal(missingPlan.failureCode, 'target-not-found');
});

test('owenbound-registry publish --bundle-file, search, and fetch verify signatures, receipts, bundle SHA-256, and revocation fail-closed', async (t) => {
  const scratch = makeTempDir(t);
  const keyPair = generateEd25519KeyPair();
  const privKeyPath = join(scratch, 'sign.pem');
  const pubKeyPath = join(scratch, 'verify.pem');
  writeFileSync(privKeyPath, keyPair.privateKeyPem, { mode: 0o600 });
  writeFileSync(pubKeyPath, keyPair.publicKeyPem, { mode: 0o600 });

  const sampleBundleBytes = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x6f, 0x77, 0x65, 0x6e, 0x62, 0x6f, 0x75, 0x6e, 0x64]);
  const expectedBundleDigest = `sha256:${createHash('sha256').update(sampleBundleBytes).digest('hex')}`;
  const bundleFile = join(scratch, 'mod-bundle.tgz');
  writeFileSync(bundleFile, sampleBundleBytes);

  const sampleReceipt = await createSampleSignedReceipt(keyPair, 'bundle-mod');
  const receiptFile = join(scratch, 'bundle-receipt.json');
  writeFileSync(receiptFile, `${canonicalJson(sampleReceipt)}\n`);

  // 1. Local publish --bundle-file + fetch --verify-receipts round-trip
  const localRegDir = join(scratch, 'local-reg');
  const localPub = await invokeCli([
    'publish',
    '--registry-dir', localRegDir,
    '--module-id', 'acme.pricing',
    '--revision', '1.2.0',
    '--kind', 'workflow',
    '--bundle-file', bundleFile,
    '--receipt', receiptFile,
    '--sign-key', privKeyPath,
    '--published-at', '2027-01-01T00:00:00.000Z',
    '--json',
  ], { cwd: scratch });
  assert.equal(localPub.exitCode, 0, localPub.stderr);
  const localPubJson = JSON.parse(localPub.stdout);
  assert.equal(localPubJson.bundle.bundleDigest, expectedBundleDigest);
  assert.equal(localPubJson.manifest.contentDigest, expectedBundleDigest);

  const localOutBundle = join(scratch, 'fetched-local.tgz');
  const localFetch = await invokeCli([
    'fetch',
    '--registry-dir', localRegDir,
    '--module-id', 'acme.pricing',
    '--revision', '1.2.0',
    '--verify-key', pubKeyPath,
    '--require-signature',
    '--verify-receipts',
    '--out-bundle', localOutBundle,
    '--json',
  ], { cwd: scratch });
  assert.equal(localFetch.exitCode, 0, localFetch.stderr);
  const localFetchJson = JSON.parse(localFetch.stdout);
  assert.equal(localFetchJson.ok, true);
  assert.equal(localFetchJson.bundleDigest, expectedBundleDigest);
  assert.equal(localFetchJson.receipts.verified.length, 1);
  assert.deepEqual(readFileSync(localOutBundle), sampleBundleBytes);

  // Negative control: mismatched --content-digest + --bundle-file fails before any upload
  await assert.rejects(
    () => invokeCli([
      'publish',
      '--registry-dir', localRegDir,
      '--module-id', 'acme.pricing',
      '--revision', '1.2.1',
      '--bundle-file', bundleFile,
      '--content-digest', sha256Digest('wrong'),
      '--published-at', '2027-01-01T00:00:00.000Z',
    ], { cwd: scratch }),
    (err) => err instanceof RegistryIntegrityError && err.code === 'bundle-digest-mismatch',
  );

  // 2. Remote multi-tenant control plane simulation (atomic PUT /v1/manifests/:hex, 404 on /v1/catalog/releases)
  const storedBundles = new Map();
  const storedManifests = new Map();
  const manifestMeta = new Map();
  let tamperNextBundleGet = false;
  const mockFetch = async (url, init = {}) => {
    const u = new URL(String(url));
    const method = (init.method || 'GET').toUpperCase();
    const headers = new Headers(init.headers);
    if (headers.get('authorization') !== 'Bearer test-secret') {
      return new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 });
    }
    const modMatch = /\/v1\/modules\/([0-9a-f]{64})$/u.exec(u.pathname);
    if (modMatch) {
      const hex = modMatch[1];
      if (method === 'PUT') {
        const bytes = new Uint8Array(init.body instanceof Uint8Array ? init.body : Buffer.from(init.body));
        storedBundles.set(hex, bytes);
        return new Response(JSON.stringify({ ok: true, status: 'created' }), { status: 201 });
      }
      if (method === 'GET') {
        const bytes = storedBundles.get(hex);
        if (!bytes) return new Response('not found', { status: 404 });
        const out = tamperNextBundleGet ? new Uint8Array([0x00, 0x01, 0x02]) : bytes;
        tamperNextBundleGet = false;
        return new Response(out, { status: 200, headers: { 'content-type': 'application/gzip' } });
      }
    }
    const manMatch = /\/v1\/manifests\/([0-9a-f]{64})$/u.exec(u.pathname);
    if (manMatch) {
      const hex = manMatch[1];
      if (method === 'PUT') {
        storedManifests.set(hex, String(init.body));
        manifestMeta.set(hex, {
          description: headers.get('x-owenbound-description') || '',
          bundleDigest: headers.get('x-owenbound-bundle-digest') || null,
          status: 'active',
        });
        return new Response(JSON.stringify({ ok: true, status: 'created' }), { status: 201 });
      }
      if (method === 'GET') {
        const raw = storedManifests.get(hex);
        if (!raw) return new Response('not found', { status: 404 });
        const meta = manifestMeta.get(hex);
        return new Response(raw, {
          status: 200,
          headers: { 'content-type': 'application/json', 'x-owenbound-status': meta.status },
        });
      }
    }
    if (u.pathname.endsWith('/v1/catalog/releases')) {
      return new Response(JSON.stringify({ error: 'Not found' }), { status: 404 });
    }
    if (u.pathname === '/v1/catalog' && method === 'GET') {
      const items = [];
      for (const [hex, raw] of storedManifests.entries()) {
        const parsed = JSON.parse(raw);
        const meta = manifestMeta.get(hex);
        if (meta.status === 'revoked' && u.searchParams.get('includeRevoked') !== 'true') continue;
        items.push({
          org: 'acme',
          project: 'billing',
          visibility: 'private',
          moduleId: parsed.moduleId,
          revision: parsed.revision,
          kind: parsed.kind,
          status: meta.status,
          description: meta.description,
          manifestDigest: parsed.integrity.digest,
          contentDigest: parsed.contentDigest,
          bundleDigest: meta.bundleDigest,
        });
      }
      return new Response(JSON.stringify({ schema: 'owenbound.catalog.v1', count: items.length, items }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response('not found', { status: 404 });
  };

  const remoteEnv = { TEST_REG_AUTH: 'Bearer test-secret' };
  const remoteBase = 'http://127.0.0.1:8787/orgs/acme/projects/billing';

  const remotePub = await invokeCli([
    'publish',
    '--registry-url', remoteBase,
    '--auth-env', 'TEST_REG_AUTH',
    '--module-id', 'acme.invoice',
    '--revision', '2.0.0',
    '--kind', 'workflow',
    '--bundle-file', bundleFile,
    '--description', 'Invoice calculation workflow',
    '--sign-key', privKeyPath,
    '--published-at', '2027-01-01T00:00:00.000Z',
    '--json',
  ], { cwd: scratch, env: remoteEnv, fetch: mockFetch });
  assert.equal(remotePub.exitCode, 0, remotePub.stderr);
  const remotePubJson = JSON.parse(remotePub.stdout);
  assert.equal(remotePubJson.status, 'published');
  assert.equal(remotePubJson.bundle.bundleDigest, expectedBundleDigest);
  const manifestHex = remotePubJson.manifestDigest.slice('sha256:'.length);
  assert.equal(manifestMeta.get(manifestHex).description, 'Invoice calculation workflow');
  assert.equal(manifestMeta.get(manifestHex).bundleDigest, expectedBundleDigest);

  // Authenticated search
  const searchRun = await invokeCli([
    'search',
    '--registry-url', remoteBase,
    '--auth-env', 'TEST_REG_AUTH',
    '--query', 'invoice',
    '--json',
  ], { cwd: scratch, env: remoteEnv, fetch: mockFetch });
  assert.equal(searchRun.exitCode, 0, searchRun.stderr);
  const searchJson = JSON.parse(searchRun.stdout);
  assert.equal(searchJson.count, 1);
  assert.equal(searchJson.items[0].moduleId, 'acme.invoice');

  // Verified remote fetch into --out-dir
  const outDir = join(scratch, 'remote-fetched');
  const remoteFetch = await invokeCli([
    'fetch',
    '--registry-url', remoteBase,
    '--auth-env', 'TEST_REG_AUTH',
    '--module-id', 'acme.invoice',
    '--revision', '2.0.0',
    '--verify-key', pubKeyPath,
    '--require-signature',
    '--out-dir', outDir,
    '--json',
  ], { cwd: scratch, env: remoteEnv, fetch: mockFetch });
  assert.equal(remoteFetch.exitCode, 0, remoteFetch.stderr);
  const remoteFetchJson = JSON.parse(remoteFetch.stdout);
  assert.equal(remoteFetchJson.ok, true);
  assert.deepEqual(readFileSync(remoteFetchJson.outBundle), sampleBundleBytes);

  // Negative control: tampered bundle bytes from remote fail closed
  tamperNextBundleGet = true;
  const tamperedOut = join(scratch, 'tampered.tgz');
  await assert.rejects(
    () => invokeCli([
      'fetch',
      '--registry-url', remoteBase,
      '--auth-env', 'TEST_REG_AUTH',
      '--digest', remotePubJson.manifestDigest,
      '--verify-key', pubKeyPath,
      '--require-signature',
      '--out-bundle', tamperedOut,
    ], { cwd: scratch, env: remoteEnv, fetch: mockFetch }),
    (err) => err instanceof RegistryIntegrityError && err.code === 'bundle-digest-mismatch',
  );
  assert.equal(existsSync(tamperedOut), false);

  // Negative control: revoked manifest rejected unless --allow-revoked
  manifestMeta.get(manifestHex).status = 'revoked';
  const revokedFetch = await invokeCli([
    'fetch',
    '--registry-url', remoteBase,
    '--auth-env', 'TEST_REG_AUTH',
    '--digest', remotePubJson.manifestDigest,
    '--verify-key', pubKeyPath,
    '--require-signature',
    '--json',
  ], { cwd: scratch, env: remoteEnv, fetch: mockFetch });
  assert.equal(revokedFetch.exitCode, 1);
  assert.equal(JSON.parse(revokedFetch.stdout).code, 'manifest-revoked');

  const allowedRevoked = await invokeCli([
    'fetch',
    '--registry-url', remoteBase,
    '--auth-env', 'TEST_REG_AUTH',
    '--digest', remotePubJson.manifestDigest,
    '--verify-key', pubKeyPath,
    '--require-signature',
    '--allow-revoked',
    '--json',
  ], { cwd: scratch, env: remoteEnv, fetch: mockFetch });
  assert.equal(allowedRevoked.exitCode, 0, allowedRevoked.stderr);
  assert.equal(JSON.parse(allowedRevoked.stdout).lifecycleStatus, 'revoked');
});

test('owenbound-registry publish --dir, grab, sync, lockfile pinning, POST immutability, and tar traversal defense', async (t) => {
  const scratch = makeTempDir(t);
  const keyPair = generateEd25519KeyPair();
  const privKeyPath = join(scratch, 'sign.pem');
  const pubKeyPath = join(scratch, 'verify.pem');
  writeFileSync(privKeyPath, keyPair.privateKeyPem, { mode: 0o600 });
  writeFileSync(pubKeyPath, keyPair.publicKeyPem, { mode: 0o600 });

  // Build a real Owenbound step source directory
  const stepDir = join(scratch, 'step-src');
  mkdirSync(join(stepDir, 'sub'), { recursive: true });
  writeFileSync(join(stepDir, 'contract.ts'), 'export const contract = { id: "step.quote" };\n');
  writeFileSync(join(stepDir, 'run.ts'), 'export function run(x: number) { return x * 2; }\n');
  writeFileSync(join(stepDir, 'sub', 'helper.ts'), 'export const factor = 2;\n');

  const receipt = await createSampleSignedReceipt(keyPair, 'step.quote');
  const receiptPath = join(scratch, 'quote-receipt.json');
  writeFileSync(receiptPath, `${canonicalJson(receipt)}\n`);

  // Local registry: publish --dir -> grab -> wipe -> sync reproduces files byte-for-byte
  const regDir = join(scratch, 'reg');
  const pub1 = await invokeCli([
    'publish',
    '--registry-dir', regDir,
    '--module-id', 'pricing.quote',
    '--revision', '1.0.0',
    '--kind', 'step',
    '--dir', stepDir,
    '--receipt', receiptPath,
    '--sign-key', privKeyPath,
    '--published-at', '2027-01-01T00:00:00.000Z',
    '--json',
  ], { cwd: scratch });
  assert.equal(pub1.exitCode, 0, pub1.stderr);
  const pub1Json = JSON.parse(pub1.stdout);
  assert.equal(pub1Json.ok, true);
  assert.deepEqual(pub1Json.bundle.files, ['contract.ts', 'run.ts', 'sub/helper.ts']);

  // Deterministic packing: second publish of identical dir produces identical bundle SHA-256
  const pub2 = await invokeCli([
    'publish',
    '--registry-dir', regDir,
    '--module-id', 'pricing.quote',
    '--revision', '1.0.0',
    '--kind', 'step',
    '--dir', stepDir,
    '--receipt', receiptPath,
    '--sign-key', privKeyPath,
    '--published-at', '2027-01-01T00:00:00.000Z',
    '--json',
  ], { cwd: scratch });
  assert.equal(pub2.exitCode, 0, pub2.stderr);
  assert.equal(JSON.parse(pub2.stdout).bundle.bundleDigest, pub1Json.bundle.bundleDigest);

  // Grab into a consumer project directory
  const consumerDir = join(scratch, 'consumer');
  mkdirSync(consumerDir, { recursive: true });
  const grabRun = await invokeCli([
    'grab',
    '--registry-dir', regDir,
    '--module-id', 'pricing.quote',
    '--revision', '1.0.0',
    '--verify-key', pubKeyPath,
    '--require-signature',
    '--verify-receipts',
    '--json',
  ], { cwd: consumerDir });
  assert.equal(grabRun.exitCode, 0, grabRun.stderr);
  const grabJson = JSON.parse(grabRun.stdout);
  assert.equal(grabJson.ok, true);
  assert.equal(grabJson.installPath, '.owenbound/items/pricing.quote/1.0.0');
  assert.equal(readFileSync(join(consumerDir, grabJson.installPath, 'run.ts'), 'utf8'), 'export function run(x: number) { return x * 2; }\n');
  assert.equal(readFileSync(join(consumerDir, grabJson.installPath, 'sub', 'helper.ts'), 'utf8'), 'export const factor = 2;\n');
  assert.equal(existsSync(join(consumerDir, 'owenbound.lock.json')), true);

  // Wipe extracted items and reproduce via sync
  rmSync(join(consumerDir, '.owenbound'), { recursive: true, force: true });
  assert.equal(existsSync(join(consumerDir, grabJson.installPath, 'run.ts')), false);
  const syncRun = await invokeCli([
    'sync',
    '--verify-key', pubKeyPath,
    '--require-signature',
    '--verify-receipts',
    '--json',
  ], { cwd: consumerDir });
  assert.equal(syncRun.exitCode, 0, syncRun.stderr);
  const syncJson = JSON.parse(syncRun.stdout);
  assert.equal(syncJson.ok, true);
  assert.equal(syncJson.count, 1);
  assert.equal(readFileSync(join(consumerDir, grabJson.installPath, 'run.ts'), 'utf8'), 'export function run(x: number) { return x * 2; }\n');

  // Negative control: tampered bundleDigest in owenbound.lock.json fails sync closed
  const lockPath = join(consumerDir, 'owenbound.lock.json');
  const lockData = JSON.parse(readFileSync(lockPath, 'utf8'));
  lockData.items['pricing.quote@1.0.0'].bundleDigest = sha256Digest('tampered-bundle');
  writeFileSync(lockPath, `${JSON.stringify(lockData, null, 2)}\n`);
  await assert.rejects(
    () => invokeCli(['sync', '--verify-key', pubKeyPath, '--require-signature'], { cwd: consumerDir }),
    (err) => err instanceof RegistryIntegrityError && err.code === 'bundle-digest-mismatch',
  );

  // Negative control: remote create-only POST /v1/modules & POST /v1/manifests + 409 revision-immutable
  const methodsSeen = [];
  const postMockFetch = async (url, init = {}) => {
    const u = new URL(String(url));
    const method = (init.method || 'GET').toUpperCase();
    methodsSeen.push(`${method} ${u.pathname}`);
    if (method === 'POST' && u.pathname.endsWith('/v1/modules')) {
      return new Response(JSON.stringify({ ok: true, status: 'created' }), { status: 201 });
    }
    if (method === 'POST' && u.pathname.endsWith('/v1/manifests')) {
      return new Response(
        JSON.stringify({ error: 'Module revision is immutable', code: 'revision-immutable' }),
        { status: 409 },
      );
    }
    if (method === 'GET' && u.pathname.includes('/v1/manifests/')) {
      return new Response('not found', { status: 404 });
    }
    return new Response('not found', { status: 404 });
  };
  await assert.rejects(
    () => invokeCli([
      'publish',
      '--registry-url', 'http://127.0.0.1:8787/orgs/acme/projects/billing',
      '--auth-env', 'TEST_AUTH',
      '--module-id', 'pricing.quote',
      '--revision', '1.0.0',
      '--kind', 'step',
      '--dir', stepDir,
      '--sign-key', privKeyPath,
      '--published-at', '2027-01-01T00:00:00.000Z',
    ], { cwd: scratch, env: { TEST_AUTH: 'Bearer tok' }, fetch: postMockFetch }),
    (err) => err.code === 'REGISTRY_CONFLICT',
  );
  assert.ok(methodsSeen.includes('POST /orgs/acme/projects/billing/v1/modules'));
  assert.ok(methodsSeen.includes('POST /orgs/acme/projects/billing/v1/manifests'));
});
