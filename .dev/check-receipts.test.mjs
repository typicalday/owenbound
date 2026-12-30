import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { computeSubjectClosures } from '../tools/receipt-closure.mjs';
import { createFileReceiptStore, generateEd25519KeyPair } from '../tools/receipt-store.mjs';

const repoRoot = fileURLToPath(new URL('../', import.meta.url));
const checkCli = fileURLToPath(new URL('../tools/check.mjs', import.meta.url));
const starterExample = join(repoRoot, 'examples/starter');

function stageInstalledOwenflow(targetDir) {
  const pkgDir = join(targetDir, 'node_modules/@typicalday/owenflow');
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
  const root = mkdtempSync(join(tmpdir(), 'owenflow-check-receipts-'));
  const storeDir = mkdtempSync(join(tmpdir(), 'owenflow-check-receipt-store-'));
  const keyDir = mkdtempSync(join(tmpdir(), 'owenflow-check-receipt-keys-'));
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
    dependencies: { '@typicalday/owenflow': '0.1.0-rc.4' },
  }, null, 2));
  writeFileSync(join(root, 'tsconfig.json'), JSON.stringify({
    compilerOptions: { target: 'ES2023', module: 'NodeNext', strict: true },
  }, null, 2));
  stageInstalledOwenflow(root);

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
    assert.ok(paths.includes('.owenflow-policy.json'));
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

test('owenflow-check writes signed receipts, reuses across commits, and emits additive plan.receipts', (t) => {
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
  assert.equal(baselinePlan.document.schema, 'owenflow.verification-plan.v1');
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
  assert.equal(warmPlan.document.schema, 'owenflow.verification-plan.v1');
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
  writeFileSync(receiptFile, originalReceiptText.replace('"tool":"owenflow-check"', '"tool":"owenflow-checl"'));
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
