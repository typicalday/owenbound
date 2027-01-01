import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { computeSubjectClosures } from '../tools/receipt-closure.mjs';
import { createFileReceiptStore, generateEd25519KeyPair } from '../tools/receipt-store.mjs';

const repoRoot = fileURLToPath(new URL('../', import.meta.url));
const checkCli = fileURLToPath(new URL('../tools/check.mjs', import.meta.url));
const starterExample = join(repoRoot, 'examples/starter');

function stageInstalledOwenbound(targetDir) {
  const pkgDir = join(targetDir, 'node_modules/@typicalday/owenbound');
  mkdirSync(pkgDir, { recursive: true });
  const distSrc = join(repoRoot, 'dist/src');
  if (existsSync(distSrc)) {
    cpSync(join(repoRoot, 'package.json'), join(pkgDir, 'package.json'));
    cpSync(distSrc, join(pkgDir, 'dist/src'), { recursive: true });
  } else {
    const pkg = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8'));
    const rewrittenExports = {};
    for (const [key, value] of Object.entries(pkg.exports ?? {})) {
      if (typeof value === 'string') {
        rewrittenExports[key] = value.replace(/^\.\/dist\/src\//u, './src/');
      } else {
        rewrittenExports[key] = {
          ...value,
          default: value.default.replace(/^\.\/dist\/src\//u, './src/').replace(/\.js$/u, '.ts'),
        };
      }
    }
    writeFileSync(join(pkgDir, 'package.json'), JSON.stringify({ ...pkg, exports: rewrittenExports }, null, 2));
    cpSync(join(repoRoot, 'src'), join(pkgDir, 'src'), { recursive: true });
  }
  const cfSrc = join(repoRoot, 'node_modules/@cfworker/json-schema');
  const cfDst = join(targetDir, 'node_modules/@cfworker/json-schema');
  mkdirSync(dirname(cfDst), { recursive: true });
  cpSync(cfSrc, cfDst, { recursive: true });
}

function starterFixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'owenbound-check-receipts-'));
  const storeDir = mkdtempSync(join(tmpdir(), 'owenbound-check-receipt-store-'));
  const keyDir = mkdtempSync(join(tmpdir(), 'owenbound-check-receipt-keys-'));
  t.after(() => {
    rmSync(root, { recursive: true, force: true });
    rmSync(storeDir, { recursive: true, force: true });
    rmSync(keyDir, { recursive: true, force: true });
  });

  cpSync(starterExample, root, {
    recursive: true,
    filter: (path) => !path.endsWith('/node_modules') && !path.endsWith('/dist') && !path.endsWith('/.git'),
  });
  writeFileSync(join(root, 'package.json'), JSON.stringify({
    name: 'starter-receipt-fixture',
    private: true,
    type: 'module',
    dependencies: { '@typicalday/owenbound': '0.1.0-rc.4' },
  }, null, 2));
  writeFileSync(join(root, 'tsconfig.json'), JSON.stringify({
    compilerOptions: { target: 'ES2023', module: 'NodeNext', strict: true },
  }, null, 2));
  stageInstalledOwenbound(root);

  const git = (...args) => execFileSync('git', [
    '-c', 'user.name=Fixture Owner',
    '-c', 'user.email=owner@example.test',
    '-c', 'commit.gpgSign=false',
    ...args,
  ], { cwd: root, encoding: 'utf8' }).trim();

  git('init', '--quiet', '--initial-branch=main');
  git('add', '.');
  git('commit', '--quiet', '-m', 'Initial starter baseline');
  const base = git('rev-parse', 'HEAD');

  const runCli = (...args) => spawnSync(process.execPath, [checkCli, ...args], {
    cwd: root,
    encoding: 'utf8',
  });
  const runPlanJson = (...args) => {
    const result = runCli('--plan', '--json', ...args);
    assert.equal(result.stderr, '', `unexpected stderr: ${result.stderr}`);
    return { status: result.status, document: JSON.parse(result.stdout) };
  };
  const write = (relPath, contents) => {
    const full = join(root, relPath);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, contents);
  };
  const read = (relPath) => readFileSync(join(root, relPath), 'utf8');
  const commit = (message) => {
    git('add', '.');
    git('commit', '--quiet', '-m', message);
    return git('rev-parse', 'HEAD');
  };

  return { root, storeDir, keyDir, base, git, runCli, runPlanJson, write, read, commit };
}

test('computeSubjectClosures hashes handlers, contracts, declarations, tests, fixtures, policy, configs, and runtime', async (t) => {
  const fx = starterFixture(t);
  const suites = [
    'steps/assess-request/run.test.ts',
    'steps/decide-request/run.test.ts',
    'workflow.test.ts',
    'integration.test.ts',
  ];

  const batch1 = await computeSubjectClosures(fx.root, suites);
  for (const suite of suites) {
    const closure = batch1.closures.get(suite);
    assert.ok(closure && closure.eligible, `expected eligible closure for ${suite}`);
    assert.equal(closure.dirty, false);
    assert.match(closure.identityDigest, /^sha256:[0-9a-f]{64}$/u);
    const paths = closure.identity.files.map((file) => file.path);
    assert.ok(paths.includes('.owenbound-policy.json'));
    assert.ok(paths.includes('package.json'));
    assert.ok(paths.includes('tsconfig.json'));
    assert.ok(paths.includes(suite));
  }

  // Unit suite for assess-request includes its handler, contract, and declarations, NOT decide-request's handler.
  const assessPaths = batch1.closures.get('steps/assess-request/run.test.ts').identity.files.map((f) => f.path);
  assert.ok(assessPaths.includes('steps/assess-request/run.ts'));
  assert.ok(assessPaths.includes('steps/assess-request/contract.ts'));
  assert.ok(assessPaths.includes('interfaces.ts'));
  assert.ok(!assessPaths.includes('steps/decide-request/run.ts'));

  // Integration suite includes URL-referenced cli.ts and fixtures/*.json!
  const integrationPaths = batch1.closures.get('integration.test.ts').identity.files.map((f) => f.path);
  assert.ok(integrationPaths.includes('cli.ts'));
  assert.ok(integrationPaths.includes('fixtures/approve.json'));
  assert.ok(integrationPaths.includes('fixtures/cases.ts'));
  assert.ok(integrationPaths.includes('steps/assess-request/run.ts'));
  assert.ok(integrationPaths.includes('steps/decide-request/run.ts'));

  // 1-byte edit to a fixture JSON changes integration.test.ts identity digest, NOT assess-request unit digest.
  const originalFixture = fx.read('fixtures/approve.json');
  fx.write('fixtures/approve.json', `${originalFixture}\n`);
  fx.commit('Touch approve fixture');
  const batch2 = await computeSubjectClosures(fx.root, suites);
  assert.notEqual(
    batch2.closures.get('integration.test.ts').identityDigest,
    batch1.closures.get('integration.test.ts').identityDigest,
  );
  assert.equal(
    batch2.closures.get('steps/assess-request/run.test.ts').identityDigest,
    batch1.closures.get('steps/assess-request/run.test.ts').identityDigest,
  );

  // 1-byte edit to tsconfig.json changes ALL subject identity digests.
  fx.write('tsconfig.json', `${fx.read('tsconfig.json')}\n`);
  fx.commit('Touch tsconfig');
  const batch3 = await computeSubjectClosures(fx.root, suites);
  for (const suite of suites) {
    assert.notEqual(
      batch3.closures.get(suite).identityDigest,
      batch2.closures.get(suite).identityDigest,
      `expected tsconfig edit to invalidate ${suite}`,
    );
  }
});

test('owenbound-check writes signed receipts, reuses across commits, and emits additive plan.receipts', (t) => {
  const fx = starterFixture(t);
  const keyPairA = generateEd25519KeyPair();
  const keyPairB = generateEd25519KeyPair();
  const signKeyPath = join(fx.keyDir, 'sign-a.pem');
  const verifyKeyPath = join(fx.keyDir, 'verify-a.pem');
  const wrongKeyPath = join(fx.keyDir, 'verify-b.pem');
  writeFileSync(signKeyPath, keyPairA.privateKeyPem, { mode: 0o600 });
  writeFileSync(verifyKeyPath, keyPairA.publicKeyPem, { mode: 0o644 });
  writeFileSync(wrongKeyPath, keyPairB.publicKeyPem, { mode: 0o644 });

  // Without receipt flags, plan JSON stays strictly v1 with no receipts key.
  const baselinePlan = fx.runPlanJson('--base', fx.base, '--full');
  assert.equal(baselinePlan.status, 0);
  assert.equal(baselinePlan.document.schema, 'owenbound.verification-plan.v1');
  assert.equal('receipts' in baselinePlan.document, false);

  // Cold full run writes signed receipts for all 4 suites.
  const coldWrite = fx.runCli(
    '--full', '--base', fx.base,
    '--receipt-store', fx.storeDir,
    '--write-receipts',
    '--sign-key', signKeyPath,
  );
  assert.equal(coldWrite.status, 0, coldWrite.stderr);

  // Commit 2: docs-only commit; all 4 suites should hit verified signed receipts under --full --plan --json!
  fx.write('README.md', `${fx.read('README.md')}\n<!-- docs update -->\n`);
  const docsCommit = fx.commit('Update README');
  const warmPlan = fx.runPlanJson(
    '--full', '--base', fx.base,
    '--receipt-store', fx.storeDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  assert.equal(warmPlan.status, 0);
  assert.equal(warmPlan.document.schema, 'owenbound.verification-plan.v1');
  assert.ok(warmPlan.document.receipts);
  assert.equal(warmPlan.document.receipts.enabled, true);
  assert.equal(warmPlan.document.receipts.requireSignature, true);
  assert.equal(warmPlan.document.receipts.verifyKeyId, keyPairA.keyId);
  assert.deepEqual(warmPlan.document.receipts.summary, { checked: 4, reused: 4, toRun: 0, ineligible: 0 });
  assert.equal(warmPlan.document.receipts.reused.length, 4);
  for (const item of warmPlan.document.receipts.reused) {
    assert.equal(item.signed, true);
    assert.equal(item.signatureVerified, true);
    assert.equal(item.keyId, keyPairA.keyId);
  }

  // Executing --full --use-receipts --verify-key reuses all 4 suites without running tests.
  const warmRun = fx.runCli(
    '--full', '--base', fx.base,
    '--receipt-store', fx.storeDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  assert.equal(warmRun.status, 0, warmRun.stderr);
  assert.equal([...warmRun.stdout.matchAll(/^Reuse /gmu)].length, 4);
  assert.equal([...warmRun.stdout.matchAll(/^Run /gmu)].length, 0);

  // Wrong verify key fails closed on all 4 suites.
  const wrongKeyPlan = fx.runPlanJson(
    '--full', '--base', fx.base,
    '--receipt-store', fx.storeDir,
    '--use-receipts',
    '--verify-key', wrongKeyPath,
  );
  assert.equal(wrongKeyPlan.status, 0);
  assert.deepEqual(wrongKeyPlan.document.receipts.summary, { checked: 4, reused: 0, toRun: 4, ineligible: 0 });
  for (const miss of wrongKeyPlan.document.receipts.misses) {
    assert.equal(miss.reason, 'invalid-signature');
  }

  // Commit 3: modify steps/assess-request/run.ts -> decide-request/run.test.ts STILL reuses receipt; 3 others miss!
  const assessPath = 'steps/assess-request/run.ts';
  fx.write(assessPath, `// Cross-commit step update\n${fx.read(assessPath)}`);
  fx.commit('Update assess-request implementation');
  const partialPlan = fx.runPlanJson(
    '--full', '--base', docsCommit,
    '--receipt-store', fx.storeDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  assert.equal(partialPlan.status, 0);
  assert.deepEqual(partialPlan.document.receipts.summary, { checked: 4, reused: 1, toRun: 3, ineligible: 0 });
  assert.deepEqual(
    partialPlan.document.receipts.reused.map((entry) => entry.file),
    ['steps/decide-request/run.test.ts'],
  );
  assert.deepEqual(
    partialPlan.document.receipts.misses.map((entry) => entry.file).sort(),
    ['integration.test.ts', 'steps/assess-request/run.test.ts', 'workflow.test.ts'],
  );
});

test('negative controls: dirty edits, untracked files, lint failure, 1-byte store tamper, unsigned with verify-key, and invalid CLI flags fail closed', async (t) => {
  const fx = starterFixture(t);
  const keyPair = generateEd25519KeyPair();
  const signKeyPath = join(fx.keyDir, 'sign.pem');
  const verifyKeyPath = join(fx.keyDir, 'verify.pem');
  writeFileSync(signKeyPath, keyPair.privateKeyPem, { mode: 0o600 });
  writeFileSync(verifyKeyPath, keyPair.publicKeyPem, { mode: 0o644 });

  // Invalid CLI flag combinations fail closed with non-zero exit.
  for (const [args, pattern] of [
    [['--use-receipts'], /--use-receipts requires --receipt-store/u],
    [['--write-receipts'], /--write-receipts requires --receipt-store/u],
    [['--receipt-store', fx.storeDir, '--verify-key', verifyKeyPath], /--verify-key requires --use-receipts/u],
    [['--receipt-store', fx.storeDir, '--sign-key', signKeyPath], /--sign-key requires --write-receipts/u],
  ]) {
    const res = fx.runCli(...args);
    assert.equal(res.status, 1);
    assert.match(res.stderr, pattern);
  }

  // Write unsigned receipts first.
  const writeUnsigned = fx.runCli('--full', '--base', fx.base, '--receipt-store', fx.storeDir, '--write-receipts');
  assert.equal(writeUnsigned.status, 0, writeUnsigned.stderr);

  // Negative control: unsigned receipt rejected when --verify-key is supplied.
  const rejectUnsigned = fx.runPlanJson(
    '--full', '--base', fx.base,
    '--receipt-store', fx.storeDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  assert.equal(rejectUnsigned.document.receipts.summary.reused, 0);
  for (const miss of rejectUnsigned.document.receipts.misses) {
    assert.equal(miss.reason, 'missing-signature');
  }

  // Negative control: attempting to overwrite existing unsigned receipts with signed receipts via --write-receipts --sign-key fails closed!
  const overwriteUnsigned = fx.runCli(
    '--full', '--base', fx.base,
    '--receipt-store', fx.storeDir,
    '--write-receipts',
    '--sign-key', signKeyPath,
  );
  assert.equal(overwriteUnsigned.status, 1);
  assert.match(overwriteUnsigned.stderr, /different digest or signature state/u);

  // Negative control: dirty modification to assess-request forces receipt miss EVEN WHEN reverted bytes match an earlier committed receipt!
  const assessPath = 'steps/assess-request/run.ts';
  const v1Assess = fx.read(assessPath);
  fx.write(assessPath, `// v2 commit\n${v1Assess}`);
  const v2Commit = fx.commit('v2 assess');
  // Now dirty the working tree back to v1Assess bytes (whose receipt IS in fx.storeDir!).
  fx.write(assessPath, v1Assess);
  const dirtyRevert = fx.runPlanJson(
    '--full', '--base', v2Commit,
    '--receipt-store', fx.storeDir,
    '--use-receipts',
  );
  assert.equal(dirtyRevert.status, 0);
  // decide-request is clean and hits; assess-request, workflow.test.ts, integration.test.ts are dirty and MUST miss!
  assert.deepEqual(
    dirtyRevert.document.receipts.reused.map((entry) => entry.file),
    ['steps/decide-request/run.test.ts'],
  );
  for (const dirtySuite of ['steps/assess-request/run.test.ts', 'workflow.test.ts', 'integration.test.ts']) {
    const miss = dirtyRevert.document.receipts.misses.find((entry) => entry.file === dirtySuite);
    assert.equal(miss?.reason, 'dirty-subject', `expected dirty-subject miss for ${dirtySuite}`);
  }
  fx.git('restore', '.');

  // Negative control: untracked file inside steps/decide-request forces miss on decide-request, workflow, and integration.
  fx.write('steps/decide-request/scratch.txt', 'untracked\n');
  const untrackedPlan = fx.runPlanJson(
    '--full', '--base', v2Commit,
    '--receipt-store', fx.storeDir,
    '--use-receipts',
  );
  const decideMiss = untrackedPlan.document.receipts.misses.find((e) => e.file === 'steps/decide-request/run.test.ts');
  assert.equal(decideMiss?.reason, 'dirty-subject');
  rmSync(join(fx.root, 'steps/decide-request/scratch.txt'));

  // Negative control: 1-byte tamper in stored receipt on disk forces receipt-digest-mismatch miss.
  const store = createFileReceiptStore(fx.storeDir);
  const decideClosure = (await computeSubjectClosures(fx.root, ['steps/decide-request/run.test.ts'])).closures.get('steps/decide-request/run.test.ts');
  const receiptFile = store.receiptPath(decideClosure.identityDigest).filePath;
  const originalReceiptText = readFileSync(receiptFile, 'utf8');
  writeFileSync(receiptFile, originalReceiptText.replace('"tool":"owenbound-check"', '"tool":"owenbound-checl"'));
  const tamperedPlan = fx.runPlanJson(
    '--full', '--base', v2Commit,
    '--receipt-store', fx.storeDir,
    '--use-receipts',
  );
  const tamperedMiss = tamperedPlan.document.receipts.misses.find((e) => e.file === 'steps/decide-request/run.test.ts');
  assert.equal(tamperedMiss?.reason, 'receipt-digest-mismatch');
  writeFileSync(receiptFile, originalReceiptText);

  // Negative control: lint failure blocks receipt reuse (exit 1, valid JSON, zero reused).
  const decideHandler = 'steps/decide-request/run.ts';
  const originalDecide = fx.read(decideHandler);
  fx.write(decideHandler, originalDecide.replace('return {', 'void fetch("https://example.test/");\n  return {'));
  const lintFail = fx.runPlanJson(
    '--full', '--base', v2Commit,
    '--receipt-store', fx.storeDir,
    '--use-receipts',
  );
  assert.equal(lintFail.status, 1);
  assert.equal(lintFail.document.lint.status, 'failed');
  assert.equal(lintFail.document.receipts.summary.reused, 0);
  for (const miss of lintFail.document.receipts.misses) {
    assert.equal(miss.reason, 'lint-failed');
  }
  fx.git('restore', '.');

  // Negative control: symlinked file in closure fails closed.
  const symlinked = join(fx.root, 'steps/decide-request/run.ts');
  rmSync(symlinked);
  symlinkSync('contract.ts', symlinked);
  const symlinkClosure = (await computeSubjectClosures(fx.root, ['steps/decide-request/run.test.ts'])).closures.get('steps/decide-request/run.test.ts');
  assert.equal(symlinkClosure.eligible, false);
  assert.equal(symlinkClosure.reason, 'closure-error');
});

async function startCliRemoteReceiptServer(t, { expectedAuth = null } = {}) {
  const objects = new Map();
  let mode = 'normal';

  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString('utf8');

    if (expectedAuth !== null && req.headers.authorization !== expectedAuth) {
      res.writeHead(401, { 'content-type': 'text/plain' });
      res.end('Unauthorized');
      return;
    }
    if (mode === '503') {
      res.writeHead(503, { 'content-type': 'text/plain' });
      res.end('Service Unavailable');
      return;
    }
    if (mode === 'redirect') {
      res.writeHead(302, { location: 'http://127.0.0.1/redirect' });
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
  const baseUrl = `http://127.0.0.1:${address.port}/cache`;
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
    setMode(next) { mode = next; },
    close,
  };
}

function monorepoStarterFixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'owenbound-monorepo-receipts-'));
  const storeDir = mkdtempSync(join(tmpdir(), 'owenbound-monorepo-store-'));
  const keyDir = mkdtempSync(join(tmpdir(), 'owenbound-monorepo-keys-'));
  t.after(() => {
    rmSync(root, { recursive: true, force: true });
    rmSync(storeDir, { recursive: true, force: true });
    rmSync(keyDir, { recursive: true, force: true });
  });

  const appRel = 'apps/starter';
  const appDir = join(root, appRel);
  cpSync(starterExample, appDir, {
    recursive: true,
    filter: (path) => !path.endsWith('/node_modules') && !path.endsWith('/dist') && !path.endsWith('/.git'),
  });
  writeFileSync(join(root, 'package.json'), JSON.stringify({
    name: 'monorepo-root',
    private: true,
    type: 'module',
  }, null, 2));
  writeFileSync(join(root, 'tsconfig.json'), JSON.stringify({
    compilerOptions: { target: 'ES2023', module: 'NodeNext', strict: true },
  }, null, 2));
  writeFileSync(join(appDir, 'package.json'), JSON.stringify({
    name: 'nested-starter-app',
    private: true,
    type: 'module',
    dependencies: { '@typicalday/owenbound': '0.1.0-rc.5' },
  }, null, 2));
  mkdirSync(join(root, 'apps/other'), { recursive: true });
  writeFileSync(join(root, 'apps/other/note.txt'), 'sibling app\n');
  stageInstalledOwenbound(root);

  const git = (...args) => execFileSync('git', [
    '-c', 'user.name=Monorepo Owner',
    '-c', 'user.email=owner@example.test',
    '-c', 'commit.gpgSign=false',
    ...args,
  ], { cwd: root, encoding: 'utf8' }).trim();

  git('init', '--quiet', '--initial-branch=main');
  git('add', '.');
  git('commit', '--quiet', '-m', 'Initial nested starter baseline');
  const base = git('rev-parse', 'HEAD');

  const runCli = (args, { env = process.env, cwd = root } = {}) => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [checkCli, ...args], { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
  const runPlanJson = async (args, opts = {}) => {
    const result = await runCli(['--plan', '--json', ...args], opts);
    assert.equal(result.stderr, '', `unexpected stderr: ${result.stderr}`);
    return { status: result.status, document: JSON.parse(result.stdout) };
  };
  const write = (relPath, contents) => {
    const full = join(root, relPath);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, contents);
  };
  const read = (relPath) => readFileSync(join(root, relPath), 'utf8');
  const commit = (message) => {
    git('add', '.');
    git('commit', '--quiet', '-m', message);
    return git('rev-parse', 'HEAD');
  };

  return { root, appRel, storeDir, keyDir, base, git, runCli, runPlanJson, write, read, commit };
}

test('nested --app monorepo supports signed remote and composite receipt reuse, sanitized plan.receipts, and secret hygiene', async (t) => {
  const fx = monorepoStarterFixture(t);
  const authSecret = 'Bearer monorepo-super-secret-value-42';
  const envWithAuth = { ...process.env, OWENBOUND_TEST_RECEIPT_AUTH: authSecret };
  const server = await startCliRemoteReceiptServer(t, { expectedAuth: authSecret });

  const keyPair = generateEd25519KeyPair();
  const signKeyPath = join(fx.keyDir, 'sign.pem');
  const verifyKeyPath = join(fx.keyDir, 'verify.pem');
  writeFileSync(signKeyPath, keyPair.privateKeyPem, { mode: 0o600 });
  writeFileSync(verifyKeyPath, keyPair.publicKeyPem, { mode: 0o644 });

  // 1. Remote-only signed write in nested --app mode.
  const remoteWrite = await fx.runCli([
    '--app', fx.appRel,
    '--full', '--base', fx.base,
    '--remote-receipt-store', server.baseUrl,
    '--remote-receipt-auth-env', 'OWENBOUND_TEST_RECEIPT_AUTH',
    '--write-receipts',
    '--sign-key', signKeyPath,
  ], { env: envWithAuth });
  assert.equal(remoteWrite.status, 0, remoteWrite.stderr);
  assert.equal(remoteWrite.stdout.includes(authSecret), false);
  assert.equal(remoteWrite.stderr.includes(authSecret), false);
  assert.equal(server.objects.size, 4);

  // 2. Sibling commit in apps/other triggers full mode for --app, yet all 4 nested app receipts STILL hit remote!
  fx.write('apps/other/note.txt', 'sibling app changed\n');
  fx.commit('Update sibling app');
  const remotePlan = await fx.runPlanJson([
    '--app', fx.appRel,
    '--base', fx.base,
    '--remote-receipt-store', server.baseUrl,
    '--remote-receipt-auth-env', 'OWENBOUND_TEST_RECEIPT_AUTH',
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  ], { env: envWithAuth });
  assert.equal(remotePlan.status, 0);
  assert.equal(remotePlan.document.mode, 'full');
  assert.equal(remotePlan.document.receipts.storeKind, 'remote');
  assert.equal(remotePlan.document.receipts.store, null);
  assert.equal(remotePlan.document.receipts.remote, server.baseUrl);
  assert.equal(remotePlan.document.receipts.allowUnsignedRemote, false);
  assert.equal(remotePlan.document.receipts.requireSignature, true);
  assert.equal(remotePlan.document.receipts.verifyKeyId, keyPair.keyId);
  assert.deepEqual(remotePlan.document.receipts.summary, { checked: 4, reused: 4, toRun: 0, ineligible: 0 });
  assert.equal(JSON.stringify(remotePlan.document).includes(authSecret), false);

  // 3. Composite mode (--receipt-store + --remote-receipt-store): trust-checked read-through backfills local cache!
  const compositePlan = await fx.runPlanJson([
    '--app', fx.appRel,
    '--full', '--base', fx.base,
    '--receipt-store', fx.storeDir,
    '--remote-receipt-store', server.baseUrl,
    '--remote-receipt-auth-env', 'OWENBOUND_TEST_RECEIPT_AUTH',
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  ], { env: envWithAuth });
  assert.equal(compositePlan.status, 0);
  assert.equal(compositePlan.document.receipts.storeKind, 'composite');
  assert.equal(compositePlan.document.receipts.store, fx.storeDir);
  assert.equal(compositePlan.document.receipts.remote, server.baseUrl);
  assert.equal(compositePlan.document.receipts.allowUnsignedRemote, false);
  assert.deepEqual(compositePlan.document.receipts.summary, { checked: 4, reused: 4, toRun: 0, ineligible: 0 });

  // Shut down remote server: composite mode STILL hits all 4 receipts from backfilled local store!
  await server.close();
  const offlineCompositeRun = await fx.runCli([
    '--app', fx.appRel,
    '--full', '--base', fx.base,
    '--receipt-store', fx.storeDir,
    '--remote-receipt-store', server.baseUrl,
    '--remote-receipt-auth-env', 'OWENBOUND_TEST_RECEIPT_AUTH',
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  ], { env: envWithAuth });
  assert.equal(offlineCompositeRun.status, 0, offlineCompositeRun.stderr);
  assert.equal([...offlineCompositeRun.stdout.matchAll(/^Reuse /gmu)].length, 4);
  assert.equal([...offlineCompositeRun.stdout.matchAll(/^Run /gmu)].length, 0);

  // 4. Editing root tsconfig.json invalidates ALL 4 nested --app receipts!
  fx.write('tsconfig.json', `${fx.read('tsconfig.json')}\n`);
  fx.commit('Touch root tsconfig');
  const invalidated = await fx.runPlanJson([
    '--app', fx.appRel,
    '--full', '--base', fx.base,
    '--receipt-store', fx.storeDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  ]);
  assert.equal(invalidated.status, 0);
  assert.equal(invalidated.document.receipts.storeKind, 'local');
  assert.equal(invalidated.document.receipts.remote, null);
  assert.equal(invalidated.document.receipts.allowUnsignedRemote, false);
  assert.deepEqual(invalidated.document.receipts.summary, { checked: 4, reused: 0, toRun: 4, ineligible: 0 });
});

test('remote receipt CLI negative controls: mandatory trust policy, auth hygiene, unsigned opt-in, remote 5xx/redirect/tamper', async (t) => {
  const fx = monorepoStarterFixture(t);
  const server = await startCliRemoteReceiptServer(t);
  const keyPair = generateEd25519KeyPair();
  const verifyKeyPath = join(fx.keyDir, 'verify.pem');
  const signKeyPath = join(fx.keyDir, 'sign.pem');
  writeFileSync(verifyKeyPath, keyPair.publicKeyPem, { mode: 0o644 });
  writeFileSync(signKeyPath, keyPair.privateKeyPem, { mode: 0o600 });

  // Invalid remote CLI flag combinations fail closed.
  for (const [args, pattern] of [
    [['--app', fx.appRel, '--remote-receipt-store', server.baseUrl, '--use-receipts'], /requires --verify-key .* or explicit --allow-unsigned-remote/u],
    [['--app', fx.appRel, '--remote-receipt-store', server.baseUrl, '--write-receipts'], /requires --sign-key .* or explicit --allow-unsigned-remote/u],
    [['--app', fx.appRel, '--remote-receipt-store', server.baseUrl, '--use-receipts', '--verify-key', verifyKeyPath, '--allow-unsigned-remote'], /cannot be combined with --verify-key/u],
    [['--app', fx.appRel, '--allow-unsigned-remote'], /--allow-unsigned-remote requires --remote-receipt-store/u],
    [['--app', fx.appRel, '--remote-receipt-auth-env', 'MY_AUTH'], /--remote-receipt-auth-env requires --remote-receipt-store/u],
    [['--app', fx.appRel, '--remote-receipt-store', server.baseUrl, '--allow-unsigned-remote', '--remote-receipt-auth-env', 'Bearer leaked-secret'], /must be a valid environment variable name/u],
    [['--app', fx.appRel, '--remote-receipt-store', 'http://example.com/cache', '--allow-unsigned-remote'], /refuses non-HTTPS remote URL/u],
    [['--app', fx.appRel, '--remote-receipt-store', 'https://user:pass@example.com/cache', '--allow-unsigned-remote'], /embedded credentials/u],
  ]) {
    const res = await fx.runCli(args);
    assert.equal(res.status, 1, `expected failure for ${JSON.stringify(args)}`);
    assert.match(res.stderr, pattern);
    assert.equal(res.stderr.includes('leaked-secret'), false);
  }

  // Missing auth env var fails closed.
  const missingEnv = await fx.runCli([
    '--app', fx.appRel, '--plan', '--json', '--full', '--base', fx.base,
    '--remote-receipt-store', server.baseUrl,
    '--remote-receipt-auth-env', 'UNSET_RECEIPT_AUTH_ENV',
    '--use-receipts', '--allow-unsigned-remote',
  ]);
  assert.equal(missingEnv.status, 1);
  assert.match(missingEnv.stderr, /UNSET_RECEIPT_AUTH_ENV.*unset or empty/u);

  // Explicit --allow-unsigned-remote enables unsigned remote write + reuse and reports allowUnsignedRemote: true.
  const unsignedWrite = await fx.runCli([
    '--app', fx.appRel, '--full', '--base', fx.base,
    '--remote-receipt-store', server.baseUrl,
    '--write-receipts', '--allow-unsigned-remote',
  ]);
  assert.equal(unsignedWrite.status, 0, unsignedWrite.stderr);
  assert.equal(server.objects.size, 4);

  const unsignedReuse = await fx.runPlanJson([
    '--app', fx.appRel, '--full', '--base', fx.base,
    '--remote-receipt-store', server.baseUrl,
    '--use-receipts', '--allow-unsigned-remote',
  ]);
  assert.equal(unsignedReuse.status, 0);
  assert.equal(unsignedReuse.document.receipts.allowUnsignedRemote, true);
  assert.equal(unsignedReuse.document.receipts.requireSignature, false);
  assert.deepEqual(unsignedReuse.document.receipts.summary, { checked: 4, reused: 4, toRun: 0, ineligible: 0 });

  // Remote 503 and redirect degrade to fail-closed misses in --plan --json.
  server.setMode('503');
  const plan503 = await fx.runPlanJson([
    '--app', fx.appRel, '--full', '--base', fx.base,
    '--remote-receipt-store', server.baseUrl,
    '--use-receipts', '--allow-unsigned-remote',
  ]);
  assert.equal(plan503.status, 0);
  assert.equal(plan503.document.receipts.summary.reused, 0);
  for (const miss of plan503.document.receipts.misses) {
    assert.equal(miss.reason, 'remote-http-error');
  }

  server.setMode('redirect');
  const planRedirect = await fx.runPlanJson([
    '--app', fx.appRel, '--full', '--base', fx.base,
    '--remote-receipt-store', server.baseUrl,
    '--use-receipts', '--allow-unsigned-remote',
  ]);
  assert.equal(planRedirect.status, 0);
  assert.equal(planRedirect.document.receipts.summary.reused, 0);
  for (const miss of planRedirect.document.receipts.misses) {
    assert.equal(miss.reason, 'remote-redirect');
  }

  // Tampered remote receipt fails closed and MUST NOT backfill local store in composite mode.
  server.setMode('normal');
  for (const [key, value] of server.objects.entries()) {
    server.objects.set(key, value.replace('"tool":"owenbound-check"', '"tool":"owenbound-checl"'));
  }
  const freshLocal = mkdtempSync(join(tmpdir(), 'owenbound-no-poison-cli-'));
  t.after(() => rmSync(freshLocal, { recursive: true, force: true }));
  const tamperPlan = await fx.runPlanJson([
    '--app', fx.appRel, '--full', '--base', fx.base,
    '--receipt-store', freshLocal,
    '--remote-receipt-store', server.baseUrl,
    '--use-receipts', '--allow-unsigned-remote',
  ]);
  assert.equal(tamperPlan.status, 0);
  assert.equal(tamperPlan.document.receipts.summary.reused, 0);
  for (const miss of tamperPlan.document.receipts.misses) {
    assert.equal(miss.reason, 'receipt-digest-mismatch');
  }
  assert.equal(existsSync(join(freshLocal, 'v1')), false, 'Tampered remote receipt must not backfill local store');
});

test('owenbound-check prints diagnostic stderr and exits 1 (not HTTP status mod 256) when remote receipt write returns HTTP 404', async (t) => {
  const fx = starterFixture(t);
  const server = createServer((req, res) => {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(resolve);
  }));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const result = await new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [
        checkCli,
        '--full',
        '--base', fx.base,
        '--remote-receipt-store', baseUrl,
        '--use-receipts',
        '--write-receipts',
        '--allow-unsigned-remote',
      ],
      { cwd: fx.root, stdio: ['ignore', 'pipe', 'pipe'] },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk.toString('utf8'); });
    child.stderr.on('data', (chunk) => { stderr += chunk.toString('utf8'); });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
  assert.equal(result.status, 1, `expected exit code 1 (not 404 % 256 = 148), got ${result.status}`);
  assert.match(result.stderr, /HTTP 404/u, `expected HTTP 404 diagnostic on stderr, got: ${result.stderr}`);
});
