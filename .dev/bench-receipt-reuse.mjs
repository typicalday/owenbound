import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { cpus, release, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeSubjectClosures } from '../tools/receipt-closure.mjs';
import {
  ReceiptConflictError,
  createFileReceiptStore,
  createVerificationReceipt,
  generateEd25519KeyPair,
  nodeReceiptCrypto,
} from '../tools/receipt-store.mjs';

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

const scratch = mkdtempSync(join(tmpdir(), 'owenbound-bench-receipts-'));

try {
  const appDir = join(scratch, 'app');
  const signedStoreDir = join(scratch, 'store-signed');
  const unsignedStoreDir = join(scratch, 'store-unsigned');
  const keyDir = join(scratch, 'keys');
  mkdirSync(keyDir, { recursive: true });

  cpSync(starterExample, appDir, {
    recursive: true,
    filter: (path) => !path.endsWith('/node_modules') && !path.endsWith('/dist') && !path.endsWith('/.git'),
  });
  writeFileSync(join(appDir, 'package.json'), JSON.stringify({
    name: 'starter-receipt-bench',
    private: true,
    type: 'module',
    dependencies: { '@typicalday/owenbound': '0.1.0-rc.4' },
  }, null, 2));
  writeFileSync(join(appDir, 'tsconfig.json'), JSON.stringify({
    compilerOptions: { target: 'ES2023', module: 'NodeNext', strict: true },
  }, null, 2));
  stageInstalledOwenbound(appDir);

  const keyPairA = generateEd25519KeyPair();
  const keyPairB = generateEd25519KeyPair();
  const signKeyPath = join(keyDir, 'sign-a.pem');
  const verifyKeyPath = join(keyDir, 'verify-a.pem');
  const wrongKeyPath = join(keyDir, 'verify-b.pem');
  writeFileSync(signKeyPath, keyPairA.privateKeyPem, { mode: 0o600 });
  writeFileSync(verifyKeyPath, keyPairA.publicKeyPem, { mode: 0o644 });
  writeFileSync(wrongKeyPath, keyPairB.publicKeyPem, { mode: 0o644 });

  const git = (...args) => execFileSync('git', [
    '-c', 'user.name=Bench Owner',
    '-c', 'user.email=bench@example.test',
    '-c', 'commit.gpgSign=false',
    ...args,
  ], { cwd: appDir, encoding: 'utf8' }).trim();
  const commit = (message) => {
    git('add', '.');
    git('commit', '--quiet', '-m', message);
    return git('rev-parse', 'HEAD');
  };
  const runCli = (...args) => {
    const start = performance.now();
    const result = spawnSync(process.execPath, [checkCli, ...args], { cwd: appDir, encoding: 'utf8' });
    const elapsedMs = Number((performance.now() - start).toFixed(1));
    return { ...result, elapsedMs };
  };
  const runPlanJson = (...args) => {
    const res = runCli('--plan', '--json', ...args);
    assert.equal(res.stderr, '', `unexpected stderr: ${res.stderr}`);
    return { status: res.status, elapsedMs: res.elapsedMs, document: JSON.parse(res.stdout) };
  };

  git('init', '--quiet', '--initial-branch=main');
  const commit1 = commit('Commit 1: initial starter workflow');

  // 1. Cold full run (no receipts) + write signed receipts on Commit 1.
  const coldNoReceipts = runCli('--full', '--base', commit1);
  assert.equal(coldNoReceipts.status, 0, coldNoReceipts.stderr);

  const coldWrite = runCli(
    '--full', '--base', commit1,
    '--receipt-store', signedStoreDir,
    '--write-receipts',
    '--sign-key', signKeyPath,
  );
  assert.equal(coldWrite.status, 0, coldWrite.stderr);

  // 2. Commit 2 (cross-commit docs change): warm full run with signed receipt verification reuses all 4 suites.
  const readmePath = join(appDir, 'README.md');
  writeFileSync(readmePath, `${readFileSync(readmePath, 'utf8')}\n<!-- bench commit 2 -->\n`);
  const commit2 = commit('Commit 2: documentation update');

  const warmFullPlan = runPlanJson(
    '--full', '--base', commit1,
    '--receipt-store', signedStoreDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  assert.equal(warmFullPlan.status, 0);
  assert.deepEqual(warmFullPlan.document.receipts.summary, { checked: 4, reused: 4, toRun: 0, ineligible: 0 });

  const warmFullRun = runCli(
    '--full', '--base', commit1,
    '--receipt-store', signedStoreDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  assert.equal(warmFullRun.status, 0, warmFullRun.stderr);
  assert.equal([...warmFullRun.stdout.matchAll(/^Reuse /gmu)].length, 4);
  assert.equal([...warmFullRun.stdout.matchAll(/^Run /gmu)].length, 0);
  assert.ok(
    warmFullRun.elapsedMs < coldNoReceipts.elapsedMs,
    `Expected warm receipt reuse (${warmFullRun.elapsedMs}ms) to beat cold run (${coldNoReceipts.elapsedMs}ms)`,
  );

  // 3. Commit 3 (cross-commit step edit): unaffected decide-request unit suite hits receipt; 3 affected suites re-run.
  const assessPath = join(appDir, 'steps/assess-request/run.ts');
  const assessV1 = readFileSync(assessPath, 'utf8');
  writeFileSync(assessPath, `// Bench commit 3 update\n${assessV1}`);
  const commit3 = commit('Commit 3: modify assess-request step');

  const partialPlan = runPlanJson(
    '--full', '--base', commit2,
    '--receipt-store', signedStoreDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  assert.equal(partialPlan.status, 0);
  assert.deepEqual(partialPlan.document.receipts.summary, { checked: 4, reused: 1, toRun: 3, ineligible: 0 });
  assert.deepEqual(
    partialPlan.document.receipts.reused.map((entry) => entry.file),
    ['steps/decide-request/run.test.ts'],
  );

  const partialRun = runCli(
    '--full', '--base', commit2,
    '--receipt-store', signedStoreDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  assert.equal(partialRun.status, 0, partialRun.stderr);
  assert.equal([...partialRun.stdout.matchAll(/^Reuse /gmu)].length, 1);
  assert.equal([...partialRun.stdout.matchAll(/^Run /gmu)].length, 3);

  // 4. Negative controls (1-byte tamper, signatures, immutability, dirty/untracked guards).
  const controls = {};
  const signedStore = createFileReceiptStore(signedStoreDir);
  const decideClosure = (await computeSubjectClosures(appDir, ['steps/decide-request/run.test.ts']))
    .closures.get('steps/decide-request/run.test.ts');
  const decideReceiptPath = signedStore.receiptPath(decideClosure.identityDigest).filePath;
  const originalReceiptText = readFileSync(decideReceiptPath, 'utf8');

  // 4a. 1-byte tamper in stored receipt payload -> receipt-digest-mismatch.
  const tamperedPayload = originalReceiptText.replace('"exitCode":0', '"exitCode":0').replace('"tool":"owenbound-check"', '"tool":"owenbound-checl"');
  assert.notEqual(tamperedPayload, originalReceiptText);
  writeFileSync(decideReceiptPath, tamperedPayload);
  const payloadTamperPlan = runPlanJson(
    '--full', '--base', commit2,
    '--receipt-store', signedStoreDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  const payloadMiss = payloadTamperPlan.document.receipts.misses.find((m) => m.file === 'steps/decide-request/run.test.ts');
  assert.equal(payloadMiss?.reason, 'receipt-digest-mismatch');
  writeFileSync(decideReceiptPath, originalReceiptText);
  controls.oneBytePayloadTamper = { passed: true, reason: payloadMiss.reason };

  // 4b. 1-byte tamper in stored Ed25519 signature -> invalid-signature.
  const parsedReceipt = JSON.parse(originalReceiptText);
  const origSig = parsedReceipt.signature.value;
  const flippedChar = origSig[0] === 'A' ? 'B' : 'A';
  const tamperedSigText = originalReceiptText.replace(origSig, `${flippedChar}${origSig.slice(1)}`);
  assert.notEqual(tamperedSigText, originalReceiptText);
  writeFileSync(decideReceiptPath, tamperedSigText);
  const sigTamperPlan = runPlanJson(
    '--full', '--base', commit2,
    '--receipt-store', signedStoreDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  const sigMiss = sigTamperPlan.document.receipts.misses.find((m) => m.file === 'steps/decide-request/run.test.ts');
  assert.equal(sigMiss?.reason, 'invalid-signature');
  writeFileSync(decideReceiptPath, originalReceiptText);
  controls.oneByteSignatureTamper = { passed: true, reason: sigMiss.reason };

  // 4c. Wrong Ed25519 verification key -> invalid-signature.
  const wrongKeyPlan = runPlanJson(
    '--full', '--base', commit2,
    '--receipt-store', signedStoreDir,
    '--use-receipts',
    '--verify-key', wrongKeyPath,
  );
  const wrongKeyMiss = wrongKeyPlan.document.receipts.misses.find((m) => m.file === 'steps/decide-request/run.test.ts');
  assert.equal(wrongKeyMiss?.reason, 'invalid-signature');
  controls.wrongVerifyKey = { passed: true, reason: wrongKeyMiss.reason };

  // 4d. Unsigned receipt when --verify-key is provided -> missing-signature; EEXIST unsigned->signed overwrite refused.
  const unsignedWrite = runCli(
    '--full', '--base', commit2,
    '--receipt-store', unsignedStoreDir,
    '--write-receipts',
  );
  assert.equal(unsignedWrite.status, 0, unsignedWrite.stderr);
  const unsignedWithKeyPlan = runPlanJson(
    '--full', '--base', commit2,
    '--receipt-store', unsignedStoreDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  const unsignedMiss = unsignedWithKeyPlan.document.receipts.misses.find((m) => m.file === 'steps/decide-request/run.test.ts');
  assert.equal(unsignedMiss?.reason, 'missing-signature');
  controls.unsignedWithVerifyKey = { passed: true, reason: unsignedMiss.reason };

  const unsignedStore = createFileReceiptStore(unsignedStoreDir);
  const existingUnsigned = await unsignedStore.get(decideClosure.identityDigest);
  const signedSame = await createVerificationReceipt({
    identity: existingUnsigned.identity,
    verdict: existingUnsigned.verdict,
    provenance: existingUnsigned.provenance,
    crypto: nodeReceiptCrypto,
    signing: { keyId: keyPairA.keyId, privateKey: keyPairA.privateKey },
  });
  await assert.rejects(() => unsignedStore.put(signedSame), ReceiptConflictError);
  controls.immutableUnsignedToSignedOverwrite = { passed: true, error: 'ReceiptConflictError' };

  // 4e. 1-byte source tamper (fixture JSON) -> identity digest changes -> not-found miss.
  const fixturePath = join(appDir, 'fixtures/approve.json');
  const originalFixture = readFileSync(fixturePath, 'utf8');
  writeFileSync(fixturePath, `${originalFixture}\n`);
  const commit4 = commit('Commit 4: 1-byte fixture edit');
  const fixturePlan = runPlanJson(
    '--full', '--base', commit3,
    '--receipt-store', signedStoreDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  const integrationMiss = fixturePlan.document.receipts.misses.find((m) => m.file === 'integration.test.ts');
  assert.equal(integrationMiss?.reason, 'not-found');
  controls.oneByteSourceTamper = { passed: true, reason: integrationMiss.reason };

  // 4f. Dirty edit reverting assess-request back to Commit 1 cached bytes -> dirty-subject miss (fail closed).
  writeFileSync(assessPath, assessV1);
  const dirtyRevertPlan = runPlanJson(
    '--full', '--base', commit4,
    '--receipt-store', signedStoreDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  const dirtyRevertMiss = dirtyRevertPlan.document.receipts.misses.find((m) => m.file === 'steps/assess-request/run.test.ts');
  assert.equal(dirtyRevertMiss?.reason, 'dirty-subject');
  git('restore', '.');
  controls.dirtyModifiedRevert = { passed: true, reason: dirtyRevertMiss.reason };

  // 4g. Untracked file in decide-request directory -> dirty-subject miss (fail closed).
  const untrackedFile = join(appDir, 'steps/decide-request/scratch.txt');
  writeFileSync(untrackedFile, 'untracked scratch data\n');
  const dirtyUntrackedPlan = runPlanJson(
    '--full', '--base', commit4,
    '--receipt-store', signedStoreDir,
    '--use-receipts',
    '--verify-key', verifyKeyPath,
  );
  const untrackedMiss = dirtyUntrackedPlan.document.receipts.misses.find((m) => m.file === 'steps/decide-request/run.test.ts');
  assert.equal(untrackedMiss?.reason, 'dirty-subject');
  rmSync(untrackedFile);
  controls.dirtyUntrackedFile = { passed: true, reason: untrackedMiss.reason };

  const speedup = Number((coldNoReceipts.elapsedMs / Math.max(warmFullRun.elapsedMs, 0.1)).toFixed(2));
  console.log(JSON.stringify({
    environment: {
      node: process.version,
      platform: `${process.platform} ${release()} ${process.arch}`,
      cpu: cpus()[0]?.model ?? 'unknown',
    },
    timingsMs: {
      coldFullRun: coldNoReceipts.elapsedMs,
      coldFullWriteSigned: coldWrite.elapsedMs,
      warmCrossCommitFullReuse: warmFullRun.elapsedMs,
      warmCrossCommitPartialReuse: partialRun.elapsedMs,
    },
    speedupFactor: speedup,
    reuse: {
      fullReuse: warmFullPlan.document.receipts.summary,
      partialReuse: partialPlan.document.receipts.summary,
    },
    negativeControls: controls,
    allPassed: true,
  }, null, 2));
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
