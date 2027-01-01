import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  assertBundledFromTarball,
  expectedTarballFilename,
  extractVerifiedTarball,
  parseSha256Sums,
  resolvePackageDirOption,
  resolveTarballExport,
  verifyRetainedTarball,
} from './package-tarball.mjs';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function createFixtureTarball(t, { name = '@typicalday/owenbound', version = '0.1.0-rc.3' } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'owenbound-tarball-fixture-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const stage = join(root, 'stage');
  const pkgRoot = join(stage, 'package');
  const files = {
    'package.json': JSON.stringify({
      name,
      version,
      type: 'module',
      exports: {
        '.': { types: './dist/src/core/index.d.ts', default: './dist/src/core/index.js' },
        './artifact': { types: './dist/src/core/artifact.d.ts', default: './dist/src/core/artifact.js' },
        './recording': { types: './dist/src/recording/recorder.d.ts', default: './dist/src/recording/recorder.js' },
        './adapters/r2': { types: './dist/src/adapters/r2/index.d.ts', default: './dist/src/adapters/r2/index.js' },
      },
    }),
    'dist/src/core/index.js': 'export const ok = true;\n',
    'dist/src/core/artifact.js': 'export class ArtifactDefinition {}\n',
    'dist/src/recording/recorder.js': 'export function createInvocationRecorder() {}\n',
    'dist/src/adapters/r2/index.js': 'export function r2RecordingSink() {}\n',
  };
  for (const [rel, contents] of Object.entries(files)) {
    const target = join(pkgRoot, rel);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, contents);
  }

  const packageDir = join(root, 'retained');
  mkdirSync(packageDir);
  const filename = expectedTarballFilename(name, version);
  const tarballPath = join(packageDir, filename);
  execFileSync('tar', ['-czf', tarballPath, '-C', stage, 'package']);
  const digest = sha256(readFileSync(tarballPath));
  writeFileSync(join(packageDir, 'SHA256SUMS'), `${digest}  ${filename}\n`);
  return { root, packageDir, filename, tarballPath, digest };
}

test('verifyRetainedTarball and extractVerifiedTarball resolve exports strictly from the verified tarball', (t) => {
  const fixture = createFixtureTarball(t);
  const verified = verifyRetainedTarball(fixture.packageDir, {
    expectedName: '@typicalday/owenbound',
    expectedVersion: '0.1.0-rc.3',
  });
  assert.equal(verified.filename, fixture.filename);
  assert.equal(verified.digest, fixture.digest);

  const extracted = extractVerifiedTarball(verified.tarballPath, join(fixture.root, 'unpacked'), {
    expectedName: '@typicalday/owenbound',
    expectedVersion: '0.1.0-rc.3',
  });
  const coreEntry = resolveTarballExport('@typicalday/owenbound', extracted.exportsMap);
  const recordingEntry = resolveTarballExport('@typicalday/owenbound/recording', extracted.exportsMap);
  const r2Entry = resolveTarballExport('@typicalday/owenbound/adapters/r2', extracted.exportsMap);
  assert.ok(coreEntry.startsWith(extracted.packageRoot));
  assert.ok(recordingEntry.startsWith(extracted.packageRoot));
  assert.ok(r2Entry.startsWith(extracted.packageRoot));

  assertBundledFromTarball([coreEntry, recordingEntry, r2Entry], {
    cwd: fixture.root,
    repoRoot,
    packageRoot: extracted.packageRoot,
  });

  assert.throws(
    () => resolveTarballExport('@typicalday/owenbound/adapters/filesystem', extracted.exportsMap),
    /is not declared in the verified package tarball/u,
  );
});

test('negative controls reject tampered tarballs, invalid SHA256SUMS, missing options, and non-tarball bundle inputs', (t) => {
  assert.throws(
    () => resolvePackageDirOption({ argv: [], env: {} }),
    /Pass --package-dir <dir> or set OWENBOUND_PACKAGE_DIR/u,
  );
  assert.equal(
    resolvePackageDirOption({ argv: ['--package-dir', '/tmp/pkg-a'], env: { OWENBOUND_PACKAGE_DIR: '/tmp/pkg-b' } }),
    '/tmp/pkg-a',
  );
  assert.equal(
    resolvePackageDirOption({ argv: [], env: { OWENBOUND_PACKAGE_DIR: '/tmp/pkg-b' } }),
    '/tmp/pkg-b',
  );

  const validHash = 'a'.repeat(64);
  for (const [badSums, pattern] of [
    ['', /exactly one checksum entry/u],
    [`${validHash}  a.tgz\n${validHash}  b.tgz\n`, /exactly one checksum entry/u],
    ['not-a-hash  typicalday-owenbound-0.1.0-rc.3.tgz\n', /Malformed SHA256SUMS/u],
    [`${validHash}  ../escape.tgz\n`, /Malformed SHA256SUMS/u],
    [`${validHash}  typicalday-owenbound-9.9.9.tgz\n`, /Expected SHA256SUMS to reference/u],
  ]) {
    assert.throws(() => parseSha256Sums(badSums, 'typicalday-owenbound-0.1.0-rc.3.tgz'), pattern);
  }

  const tampered = createFixtureTarball(t);
  writeFileSync(tampered.tarballPath, Buffer.concat([readFileSync(tampered.tarballPath), Buffer.from('x')]));
  assert.throws(
    () => verifyRetainedTarball(tampered.packageDir, {
      expectedName: '@typicalday/owenbound',
      expectedVersion: '0.1.0-rc.3',
    }),
    /SHA-256 mismatch/u,
  );

  const missingSums = createFixtureTarball(t);
  rmSync(join(missingSums.packageDir, 'SHA256SUMS'));
  assert.throws(
    () => verifyRetainedTarball(missingSums.packageDir, {
      expectedName: '@typicalday/owenbound',
      expectedVersion: '0.1.0-rc.3',
    }),
    /Missing SHA256SUMS/u,
  );

  const wrongVersion = createFixtureTarball(t, { version: '0.1.0-rc.4' });
  assert.throws(
    () => extractVerifiedTarball(wrongVersion.tarballPath, join(wrongVersion.root, 'unpacked'), {
      expectedName: '@typicalday/owenbound',
      expectedVersion: '0.1.0-rc.3',
    }),
    /Unexpected packed package version/u,
  );

  const valid = createFixtureTarball(t);
  const extracted = extractVerifiedTarball(valid.tarballPath, join(valid.root, 'unpacked'), {
    expectedName: '@typicalday/owenbound',
    expectedVersion: '0.1.0-rc.3',
  });
  const baseInputs = [
    resolveTarballExport('@typicalday/owenbound', extracted.exportsMap),
    resolveTarballExport('@typicalday/owenbound/recording', extracted.exportsMap),
    resolveTarballExport('@typicalday/owenbound/adapters/r2', extracted.exportsMap),
  ];

  assert.throws(
    () => assertBundledFromTarball([...baseInputs, join(repoRoot, 'dist/src/core/index.js')], {
      cwd: repoRoot, repoRoot, packageRoot: extracted.packageRoot,
    }),
    /Bundled a local dist\/ file/u,
  );
  assert.throws(
    () => assertBundledFromTarball([...baseInputs, join(repoRoot, 'src/core/index.ts')], {
      cwd: repoRoot, repoRoot, packageRoot: extracted.packageRoot,
    }),
    /Bundled repository src\/ file/u,
  );
  assert.throws(
    () => assertBundledFromTarball([...baseInputs, join(repoRoot, 'packages/inspect/cli.mjs')], {
      cwd: repoRoot, repoRoot, packageRoot: extracted.packageRoot,
    }),
    /Bundled optional inspector module/u,
  );
  assert.throws(
    () => assertBundledFromTarball(baseInputs.slice(1), {
      cwd: repoRoot, repoRoot, packageRoot: extracted.packageRoot,
    }),
    /Expected core entry point to be bundled/u,
  );
});

test('run-checks builds once, skips prepack in check:package, and passes the retained tarball to workerd', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'owenbound-single-build-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const write = (rel, contents) => {
    const target = join(root, rel);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, contents);
  };
  for (const file of ['.dev/run-checks.mjs', 'tools/check-selection.mjs']) {
    write(file, readFileSync(join(repoRoot, file), 'utf8'));
  }
  write('.dev/workerd/node_modules/.bin/workerd', '');
  const logFile = join(root, 'npm-calls.jsonl');
  write('npm-stub.mjs', `
    import { appendFileSync } from 'node:fs';
    appendFileSync(${JSON.stringify(logFile)}, JSON.stringify({
      args: process.argv.slice(2),
      skipPrepack: process.env.OWENBOUND_SKIP_PREPACK ?? null,
      packageDir: process.env.OWENBOUND_PACKAGE_DIR ?? null,
    }) + '\\n');
  `);

  execFileSync(process.execPath, ['.dev/run-checks.mjs', 'check', '--full'], {
    cwd: root,
    env: { ...process.env, npm_execpath: join(root, 'npm-stub.mjs') },
    stdio: 'pipe',
  });

  const calls = readFileSync(logFile, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
  const builds = calls.filter(({ args }) => args[0] === 'run' && args[1] === 'build');
  assert.equal(builds.length, 1, 'Expected exactly one npm run build invocation during check --full.');

  const checkPackage = calls.find(({ args }) => args[0] === 'run' && args[1] === 'check:package');
  assert.ok(checkPackage, 'Expected check:package invocation.');
  assert.equal(checkPackage.skipPrepack, '1', 'Expected run-checks to skip prepack rebuild in check:package.');
  const retainIndex = checkPackage.args.indexOf('--retain');
  assert.ok(retainIndex > -1 && checkPackage.args[retainIndex + 1], 'Expected local full check to retain tarball for workerd.');
  const retainedDir = checkPackage.args[retainIndex + 1];

  const workerdCall = calls.find(({ args }) => args[0] === '--prefix' && args[1] === '.dev/workerd' && args[2] === 'test');
  assert.ok(workerdCall, 'Expected workerd test invocation.');
  assert.equal(workerdCall.packageDir, retainedDir);
  assert.deepEqual(workerdCall.args, ['--prefix', '.dev/workerd', 'test', '--', '--package-dir', retainedDir]);
});

test('GitHub Checks workflow reuses the retained tarball in workerd-smoke without rebuilding', () => {
  const workflow = readFileSync(join(repoRoot, '.github/workflows/checks.yml'), 'utf8');
  const [checksSection, workerdSection] = workflow.split(/^\s*workerd-smoke:/mu);
  assert.ok(checksSection && workerdSection, 'Expected both checks and workerd-smoke jobs in checks.yml.');
  assert.match(checksSection, /mode:\s*\$\{\{\s*steps\.verify\.outputs\.mode\s*\}\}/u);
  assert.match(checksSection, /workerd:\s*\$\{\{\s*steps\.verify\.outputs\.workerd\s*\}\}/u);
  assert.match(workerdSection, /actions\/download-artifact@[0-9a-f]{40}/u);
  assert.match(workerdSection, /owenbound-tested-package-\$\{\{\s*github\.event_name\s*\}\}-\$\{\{\s*github\.sha\s*\}\}-\$\{\{\s*github\.run_attempt\s*\}\}-\$\{\{\s*needs\.checks\.outputs\.mode\s*\}\}/u);
  assert.match(workerdSection, /sha256sum --check --strict SHA256SUMS/u);
  assert.match(workerdSection, /npm ci --ignore-scripts/u);
  assert.match(workerdSection, /npm --prefix \.dev\/workerd ci --ignore-scripts/u);
  assert.match(workerdSection, /npm --prefix \.dev\/workerd test -- --package-dir/u);
  assert.doesNotMatch(workerdSection, /npm run build/u);
});
