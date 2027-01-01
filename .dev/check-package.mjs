import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { fullSuites, runTests } from '../tools/check-selection.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const npm = process.env.npm_execpath;
assert.ok(npm, 'Run this check through npm run check:package');
const { values } = parseArgs({
  options: {
    retain: { type: 'string' },
    suite: { type: 'string', multiple: true },
    'smoke-only': { type: 'boolean' },
    'skip-build': { type: 'boolean' },
  },
});
assert.ok(!(values['smoke-only'] && values.suite), 'Use --smoke-only on its own.');
const skipBuild = Boolean(values['skip-build']) || process.env.OWENBOUND_SKIP_PREPACK === '1';
const fullExamples = !values['smoke-only'] && !values.suite;
const recordingSuite = 'tests/recording.test.mjs';
const checksInspector = fullExamples || values.suite?.includes(recordingSuite);
const examplesMode = fullExamples ? 'full' : 'selective';
const retained = values.retain === undefined ? undefined : resolve(values.retain);
if (retained !== undefined) {
  assert.ok(!lstatSync(retained, { throwIfNoEntry: false }), 'The retained package directory must not exist.');
}
const scratch = mkdtempSync(join(tmpdir(), 'owenbound-package-'));

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function run(script, args, cwd, stdio = ['ignore', 'pipe', 'inherit']) {
  return execFileSync(process.execPath, [script, ...args], { cwd, stdio, encoding: 'utf8' });
}

function isInside(parent, candidate) {
  const rel = relative(parent, candidate);
  return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel);
}

function listFilesRecursive(directory, base = directory) {
  if (!existsSync(directory)) return [];
  const results = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const fullPath = join(directory, entry.name);
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(fullPath, base));
    } else if (entry.isFile()) {
      results.push(relative(base, fullPath).replaceAll('\\', '/'));
    }
  }
  return results.sort();
}

function assertFreshPackedDist(unpackedPackageDir, freshDistDir, repoRoot) {
  const packedDistRoot = join(unpackedPackageDir, 'dist/src');
  const freshDistRoot = join(freshDistDir, 'src');
  const packedFiles = listFilesRecursive(packedDistRoot, unpackedPackageDir);
  const expectedFiles = listFilesRecursive(freshDistRoot, freshDistDir).map((rel) => `dist/${rel}`);
  const expectedSet = new Set(expectedFiles);
  const packedSet = new Set(packedFiles);

  for (const file of packedFiles) {
    if (file !== 'dist/src/recording/invocation-record.schema.json') {
      const source = file.slice('dist/'.length).replace(/\.(?:js|d\.ts)$/u, '.ts');
      assert.ok(existsSync(join(repoRoot, source)), `Stale or orphan packed dist output has no current source: ${file}`);
    }
    assert.ok(expectedSet.has(file), `Stale or orphan packed dist output not produced by current build: ${file}`);
  }
  for (const file of expectedFiles) {
    assert.ok(packedSet.has(file), `Missing packed dist output for current source: ${file}`);
    const packedBytes = readFileSync(join(unpackedPackageDir, file));
    const freshBytes = readFileSync(join(freshDistDir, file.slice('dist/'.length)));
    assert.equal(
      sha256(packedBytes),
      sha256(freshBytes),
      `Stale packed dist output does not match current src/ build: ${file}`,
    );
  }
}

function assertNoInspectorInRuntime({ manifest, packedFiles, consumerDir, bundleInputs } = {}) {
  if (manifest) {
    assert.equal(manifest.bin?.['owenbound-inspect'], undefined, 'Core manifest must not expose owenbound-inspect bin.');
    assert.equal(manifest.exports?.['./adapters/filesystem'], undefined, 'Core manifest must not export ./adapters/filesystem.');
    for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
      assert.equal(
        manifest[field]?.['@typicalday/owenbound-inspect'],
        undefined,
        `Inspector package must not appear in runtime ${field}.`,
      );
    }
  }
  if (packedFiles) {
    for (const file of packedFiles) {
      assert.doesNotMatch(
        file,
        /(?:^|\/)(?:inspect|owenbound-inspect|adapters\/filesystem)(?:\/|\.|$)/u,
        `Inspector artifact must not be packed into core tarball: ${file}`,
      );
    }
  }
  if (consumerDir) {
    assert.ok(
      !existsSync(join(consumerDir, 'node_modules/.bin/owenbound-inspect')),
      'The core installation exposed the optional inspector command',
    );
    assert.ok(
      !existsSync(join(consumerDir, 'node_modules/@typicalday/owenbound-inspect')),
      'The core installation included @typicalday/owenbound-inspect',
    );
  }
  if (bundleInputs) {
    for (const file of bundleInputs) {
      const normalized = file.replaceAll('\\', '/');
      assert.doesNotMatch(
        normalized,
        /(?:^|\/)(?:packages\/inspect|node_modules\/(?:@typicalday\/owenbound-inspect|\.pnpm\/@typicalday\+owenbound-inspect[^/]*))\//u,
        `Inspector module entered runtime bundle: ${normalized}`,
      );
      assert.doesNotMatch(
        normalized,
        /(?:^|\/)adapters\/filesystem(?:\.[cm]?[jt]s|\/|$)/u,
        `Filesystem adapter module entered runtime bundle: ${normalized}`,
      );
    }
  }
}

function assertNoRegistryWorkerInRuntime({ manifest, packedFiles, consumerDir, bundleInputs } = {}) {
  if (manifest) {
    assert.equal(manifest.bin?.['owenbound-registry-worker'], undefined, 'Core manifest must not expose registry-worker bin.');
    assert.equal(manifest.exports?.['./registry-worker'], undefined, 'Core manifest must not export ./registry-worker.');
    for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
      assert.equal(
        manifest[field]?.['@typicalday/owenbound-registry-worker'],
        undefined,
        `Registry worker package must not appear in runtime ${field}.`,
      );
    }
  }
  if (packedFiles) {
    for (const file of packedFiles) {
      assert.doesNotMatch(
        file,
        /(?:^|\/)(?:packages\/registry-worker|registry-worker|wrangler\.toml|wrangler\.jsonc?)(?:\/|$)/u,
        `Registry worker artifact must not be packed into core tarball: ${file}`,
      );
    }
  }
  if (consumerDir) {
    assert.ok(
      !existsSync(join(consumerDir, 'node_modules/@typicalday/owenbound-registry-worker')),
      'The core installation included @typicalday/owenbound-registry-worker',
    );
    assert.ok(
      !existsSync(join(consumerDir, 'node_modules/@typicalday/owenbound/packages/registry-worker')),
      'The core installation included packages/registry-worker',
    );
  }
  if (bundleInputs) {
    for (const file of bundleInputs) {
      const normalized = file.replaceAll('\\', '/');
      assert.doesNotMatch(
        normalized,
        /(?:^|\/)(?:packages\/registry-worker|node_modules\/(?:@typicalday\/owenbound-registry-worker|\.pnpm\/@typicalday\+owenbound-registry-worker[^/]*))\//u,
        `Registry worker module entered core runtime bundle: ${normalized}`,
      );
    }
  }
}

function resolvePnpm() {
  const direct = spawnSync('pnpm', ['--version'], { encoding: 'utf8' });
  if (direct.status === 0 && direct.stdout.trim()) {
    const version = direct.stdout.trim();
    return {
      command: 'pnpm',
      prefixArgs: [],
      version,
      major: Number.parseInt(version.split('.')[0] ?? '0', 10),
      env: process.env,
    };
  }
  for (const offline of [true, false]) {
    const env = {
      ...process.env,
      COREPACK_ENABLE_DOWNLOAD_PROMPT: '0',
      ...(offline ? { COREPACK_ENABLE_NETWORK: '0' } : {}),
    };
    const corepack = spawnSync('corepack', ['pnpm', '--version'], { encoding: 'utf8', env });
    if (corepack.status === 0 && corepack.stdout.trim()) {
      const version = corepack.stdout.trim();
      return {
        command: 'corepack',
        prefixArgs: ['pnpm'],
        version,
        major: Number.parseInt(version.split('.')[0] ?? '0', 10),
        env,
      };
    }
  }
  throw new Error('pnpm (or corepack pnpm) is required to qualify the packed package across pnpm consumers.');
}

function runPnpm(pnpmTool, args, cwd, stdio = ['ignore', 'pipe', 'inherit']) {
  return execFileSync(pnpmTool.command, [...pnpmTool.prefixArgs, ...args], {
    cwd,
    env: pnpmTool.env,
    stdio,
    encoding: 'utf8',
  });
}

function stageLocalDependencyTarball(pkgName, expectedVersion, destinationDir) {
  const sourceDir = join(root, 'node_modules', ...pkgName.split('/'));
  assert.ok(existsSync(sourceDir), `Missing installed runtime dependency ${pkgName} under node_modules.`);
  const installedPkg = JSON.parse(readFileSync(join(sourceDir, 'package.json'), 'utf8'));
  assert.equal(installedPkg.version, expectedVersion, `Expected ${pkgName}@${expectedVersion}, found ${installedPkg.version}.`);
  const stageRoot = join(destinationDir, 'dep-stage');
  rmSync(stageRoot, { recursive: true, force: true });
  cpSync(sourceDir, join(stageRoot, 'package'), { recursive: true });
  const stem = pkgName.replace(/^@/u, '').replaceAll('/', '-');
  const tgzPath = join(destinationDir, `${stem}-${expectedVersion}.tgz`);
  execFileSync('tar', ['-czf', tgzPath, '-C', stageRoot, 'package']);
  rmSync(stageRoot, { recursive: true, force: true });
  return tgzPath;
}

function installCoreInConsumer({ manager, directory, tarball, pkg, pnpmTool, pnpmStoreDir, cfSchemaTarball }) {
  const baseManifest = {
    name: `owenbound-${manager}-consumer`,
    private: true,
    type: 'module',
  };
  if (manager === 'npm') {
    writeFileSync(join(directory, 'package.json'), JSON.stringify(baseManifest));
    run(npm, [
      'install', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund', '--no-package-lock', '--prefer-offline',
      tarball,
    ], directory);
    const installed = JSON.parse(run(npm, ['ls', '--omit=dev', '--all', '--json'], directory));
    assert.deepEqual(Object.keys(installed.dependencies), [pkg.name]);
    assert.deepEqual(Object.keys(installed.dependencies[pkg.name].dependencies), ['@cfworker/json-schema']);
  } else {
    const cfVersion = pkg.dependencies['@cfworker/json-schema'];
    const overrideKey = `@cfworker/json-schema@${cfVersion}`;
    const overrideValue = `file:${cfSchemaTarball}`;
    const manifest = {
      ...baseManifest,
      dependencies: {
        [pkg.name]: `file:${tarball}`,
      },
      ...(pnpmTool.major < 10 ? { pnpm: { overrides: { [overrideKey]: overrideValue } } } : {}),
    };
    writeFileSync(join(directory, 'package.json'), JSON.stringify(manifest));
    if (pnpmTool.major >= 10) {
      writeFileSync(
        join(directory, 'pnpm-workspace.yaml'),
        `overrides:\n  ${JSON.stringify(overrideKey)}: ${JSON.stringify(overrideValue)}\n`,
      );
    }
    runPnpm(pnpmTool, ['install', '--offline', '--ignore-scripts', '--store-dir', pnpmStoreDir], directory);
    const [installed] = JSON.parse(runPnpm(pnpmTool, ['ls', '--prod', '--depth', 'Infinity', '--json'], directory));
    assert.deepEqual(Object.keys(installed.dependencies), [pkg.name]);
    assert.deepEqual(Object.keys(installed.dependencies[pkg.name].dependencies), ['@cfworker/json-schema']);
    assert.ok(existsSync(join(directory, 'node_modules/.pnpm')), 'Expected pnpm virtual store at node_modules/.pnpm.');
    assert.ok(
      !existsSync(join(directory, 'node_modules/@cfworker/json-schema')),
      'Expected pnpm consumer to keep @cfworker/json-schema non-hoisted.',
    );
  }
  for (const dependency of ['hono', 'typescript']) {
    assert.ok(!existsSync(join(directory, 'node_modules', dependency)));
  }
  assertNoInspectorInRuntime({ consumerDir: directory });
  assertNoRegistryWorkerInRuntime({ consumerDir: directory });
}

function commitFixture(directory, files) {
  const git = (...args) => execFileSync('git', args, { cwd: directory, encoding: 'utf8' });
  git('init', '--quiet', '--object-format=sha1');
  git('add', '--', ...files);
  git('-c', 'user.name=Fixture Owner', '-c', 'user.email=fixture@example.test', '-c', 'commit.gpgSign=false',
    'commit', '--quiet', '-m', 'Approve the independent consumer step');
  return git('rev-parse', 'HEAD').trim();
}

function listCommitableFiles(directory) {
  const excluded = new Set(['node_modules', 'dist', '.git']);
  const results = [];
  function walk(current) {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      if (excluded.has(entry.name)) continue;
      const fullPath = join(current, entry.name);
      if (entry.isDirectory()) walk(fullPath);
      else if (entry.isFile()) results.push(relative(directory, fullPath).replaceAll('\\', '/'));
    }
  }
  walk(directory);
  return results.sort();
}

function loadWorkerdToolchain() {
  const workerdDir = join(root, '.dev/workerd');
  if (!existsSync(join(workerdDir, 'node_modules/.bin/workerd')) || !existsSync(join(workerdDir, 'node_modules/esbuild'))) {
    run(npm, ['--prefix', '.dev/workerd', 'ci', '--prefer-offline', '--ignore-scripts'], root, 'inherit');
  }
  const workerdRequire = createRequire(join(workerdDir, 'package.json'));
  const { default: workerdBinary, version: workerdVersion } = workerdRequire('workerd');
  const { build: esbuild } = workerdRequire('esbuild');
  return { workerdBinary, workerdVersion, esbuild };
}

async function qualifyStarterOnWorkerd({ manager, starterDir, workerdDir, workerdBinary, esbuild, repoRoot }) {
  const realRepo = realpathSync(repoRoot);
  const realStarter = realpathSync(starterDir);
  const realInstalledPkg = realpathSync(join(starterDir, 'node_modules/@typicalday/owenbound'));
  mkdirSync(workerdDir, { recursive: true });

  const workerEntry = join(workerdDir, 'starter-entry.ts');
  writeFileSync(workerEntry, `
import { compileWorkflow, defineArtifact, defineStep, runWorkflow } from '@typicalday/owenbound';
import { createInvocationRecorder } from '@typicalday/owenbound/recording';
import { decodeInvocationRecord } from '@typicalday/owenbound/recording/format';
import { r2RecordingSink } from '@typicalday/owenbound/adapters/r2';
import {
  createDynamicStepWorkerHandler,
  createDynamicWorkerExecutor,
} from '@typicalday/owenbound/adapters/dynamic-worker';
import {
  CompositeReceiptStore,
  HttpReceiptStore,
  MemoryReceiptStore,
  R2ReceiptStore,
  VERIFICATION_RECEIPT_SCHEMA,
  canonicalDigest,
  createVerificationIdentity,
  createVerificationReceipt,
  createWebCryptoReceiptCrypto,
  verifyVerificationReceipt,
} from '@typicalday/owenbound/verification';
import {
  IMPACT_PLAN_SCHEMA,
  MODULE_MANIFEST_SCHEMA,
  RELEASE_CATALOG_ENTRY_SCHEMA,
  REVERSE_DEP_RESULT_SCHEMA,
  createModuleManifest,
  createReleaseCatalogEntryFromManifest,
  planRegistryImpact,
  resolveReverseDependencies,
  verifyModuleManifest,
  verifyReleaseCatalogEntry,
} from '@typicalday/owenbound/registry';
import {
  ROLLOUT_TELEMETRY_SCHEMA,
  createRolloutController,
  wrapStepWithRollout,
} from '@typicalday/owenbound/rollout';
import {
  DYNAMIC_BUNDLE_SCHEMA,
  DynamicModuleError,
  computeDynamicBundleContentDigest,
  createVerifiedDynamicRunner,
  defineVerifiedDynamicStep,
  verifyDynamicModule,
} from '@typicalday/owenbound/dynamic';
import starterWorker from ${JSON.stringify(join(starterDir, 'worker.ts'))};

const probeArtifact = defineArtifact<{ note: string }>('probe.note', {
  type: 'object',
  properties: { note: { type: 'string', minLength: 1 } },
  required: ['note'],
  additionalProperties: false,
});
const probeOutArtifact = defineArtifact<{ note: string }>('probe.note.out', {
  type: 'object',
  properties: { note: { type: 'string', minLength: 1 } },
  required: ['note'],
  additionalProperties: false,
});
const echoWorkflow = compileWorkflow({
  inputs: { note: probeArtifact },
  outputs: { note: probeArtifact },
  steps: [],
});

export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === 'GET' && url.pathname === '/recording-check') {
      const stored = new Map<string, string>();
      const fakeBucket = {
        async put(key: string, value: string, options: { onlyIf: Headers }) {
          if (options.onlyIf.get('If-None-Match') !== '*') throw new Error('Expected conditional put');
          if (stored.has(key)) return null;
          stored.set(key, value);
          return {};
        },
      };
      const recorder = createInvocationRecorder({
        workflow: echoWorkflow,
        entrypoint: 'http',
        workflowName: 'starter-probe',
        workflowRevision: '1',
      });
      await runWorkflow(echoWorkflow, {
        recording: recorder,
        inputs: { note: { note: 'secret-probe-payload' } },
      });
      const record = recorder.finish({
        status: 'succeeded',
        outputs: [{ port: 'note', transport: 'body' }],
        transport: { kind: 'http', method: 'GET', route: '/recording-check', status: 200 },
      });
      const sink = r2RecordingSink(fakeBucket);
      await sink.write(record);
      const saved = stored.get(\`runs/\${record.invocationId}.json\`);
      if (!saved || saved.includes('secret-probe-payload')) {
        return Response.json({ ok: false }, { status: 500 });
      }
      const decoded = decodeInvocationRecord(JSON.parse(saved));
      return Response.json({ ok: decoded.invocationId === record.invocationId, status: decoded.outcome.status });
    }
    if (request.method === 'GET' && url.pathname === '/receipt-check') {
      const crypto = createWebCryptoReceiptCrypto();
      const keyPair = await globalThis.crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
      const zeroDigest = \`sha256:\${'0'.repeat(64)}\` as const;
      const identity = createVerificationIdentity({
        subject: { kind: 'unit', suite: 'steps/assess-request/run.test.ts', owner: 'steps/assess-request/run.ts' },
        files: [{ path: 'steps/assess-request/run.ts', role: 'handler', digest: zeroDigest }],
        runtime: {
          node: 'workerd',
          platform: 'workerd',
          arch: 'wasm',
          owenboundVersion: '0.1.0-rc.5',
          runnerArgs: [],
        },
        policyDigest: zeroDigest,
        toolVersion: '0.1.0-rc.5',
      });
      const receipt = await createVerificationReceipt({
        identity,
        verdict: { status: 'passed', exitCode: 0, durationMs: 5 },
        provenance: {
          recordedAt: '2026-12-30T00:00:00.000Z',
          commit: 'a'.repeat(40),
          tool: 'owenbound-check',
          toolVersion: '0.1.0-rc.5',
        },
        crypto,
        signing: { keyId: 'workerd-key', privateKey: keyPair.privateKey },
      });

      // 1. HttpReceiptStore over injected fetch.
      const httpObjects = new Map<string, string>();
      const httpStore = new HttpReceiptStore({
        baseUrl: 'https://receipts.workerd.test/cache',
        crypto,
        trust: { publicKey: keyPair.publicKey },
        fetch: async (input, init) => {
          const target = typeof input === 'string' ? input : input.href;
          const method = init?.method ?? 'GET';
          if (method === 'PUT') {
            if (httpObjects.has(target)) return new Response(null, { status: 412 });
            httpObjects.set(target, String(init?.body ?? ''));
            return new Response(null, { status: 201 });
          }
          if (method === 'GET') {
            const body = httpObjects.get(target);
            return body === undefined ? new Response(null, { status: 404 }) : new Response(body, { status: 200 });
          }
          return new Response(null, { status: httpObjects.has(target) ? 200 : 404 });
        },
      });
      const httpPut = await httpStore.put(receipt);
      const httpHit = await httpStore.lookup(receipt.identityDigest);

      // 2. Structural R2ReceiptStore (zero SDK).
      const r2Objects = new Map<string, string>();
      const r2Store = new R2ReceiptStore({
        bucket: {
          async head(key) {
            const value = r2Objects.get(key);
            return value === undefined ? null : { size: value.length };
          },
          async get(key) {
            const value = r2Objects.get(key);
            return value === undefined ? null : { size: value.length, async text() { return value; } };
          },
          async put(key, value, options) {
            if (options?.onlyIf?.get('If-None-Match') !== '*') throw new Error('Expected conditional R2 put');
            if (r2Objects.has(key)) return null;
            r2Objects.set(key, value);
            return { key };
          },
        },
        crypto,
        trust: { publicKey: keyPair.publicKey },
        prefix: 'workerd',
      });
      const r2Put = await r2Store.put(receipt);
      const r2Hit = await r2Store.lookup(receipt.identityDigest);

      // 3. CompositeReceiptStore: local-first trust-checked read-through from R2 + backfill into MemoryReceiptStore.
      const localMem = new MemoryReceiptStore({ crypto });
      const compositeStore = new CompositeReceiptStore({
        local: localMem,
        remote: r2Store,
        crypto,
        trust: { publicKey: keyPair.publicKey },
      });
      const compositeHit = await compositeStore.lookup(receipt.identityDigest);
      const backfilled = await localMem.has(receipt.identityDigest);

      const loaded = await localMem.get(receipt.identityDigest);
      const verified = await verifyVerificationReceipt(loaded, {
        crypto,
        publicKey: keyPair.publicKey,
        expectedIdentityDigest: receipt.identityDigest,
      });
      const tampered = await verifyVerificationReceipt(
        { ...receipt, verdict: { ...receipt.verdict, durationMs: 6 } },
        { crypto, publicKey: keyPair.publicKey },
      );
      return Response.json({
        ok:
          httpPut.status === 'written' &&
          httpHit.status === 'hit' &&
          httpHit.signatureVerified &&
          r2Put.status === 'written' &&
          r2Hit.status === 'hit' &&
          r2Hit.signatureVerified &&
          compositeHit.status === 'hit' &&
          compositeHit.signatureVerified &&
          backfilled &&
          verified.ok &&
          verified.signatureVerified &&
          !tampered.ok &&
          tampered.code === 'receipt-digest-mismatch',
        schema: receipt.schema,
        expectedSchema: VERIFICATION_RECEIPT_SCHEMA,
      });
    }
    if (request.method === 'GET' && url.pathname === '/registry-check') {
      const crypto = createWebCryptoReceiptCrypto();
      const keyPair = await globalThis.crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
      const zeroDigest = \`sha256:\${'0'.repeat(64)}\` as const;
      const baseManifest = await createModuleManifest({
        moduleId: 'domain.base',
        revision: '1.0.0',
        kind: 'step',
        contentDigest: zeroDigest,
        dependencies: [],
        receiptDigests: [zeroDigest],
        publishedAt: '2026-12-30T00:00:00.000Z',
        provenance: { commit: 'a'.repeat(40), tool: 'owenbound-registry', toolVersion: '0.1.0-rc.5' },
        crypto,
        signing: { keyId: 'workerd-reg-key', privateKey: keyPair.privateKey },
      });
      const consumerManifest = await createModuleManifest({
        moduleId: 'workflow.consumer',
        revision: '1.0.0',
        kind: 'workflow',
        contentDigest: zeroDigest,
        dependencies: [{ moduleId: 'domain.base', revision: '1.0.0', manifestDigest: baseManifest.integrity.digest }],
        receiptDigests: [],
        publishedAt: '2026-12-30T00:00:00.000Z',
        provenance: { commit: 'a'.repeat(40), tool: 'owenbound-registry', toolVersion: '0.1.0-rc.5' },
        crypto,
        signing: { keyId: 'workerd-reg-key', privateKey: keyPair.privateKey },
      });
      const verifiedManifest = await verifyModuleManifest(baseManifest, { crypto, publicKey: keyPair.publicKey });
      const tamperedManifest = await verifyModuleManifest(
        { ...baseManifest, revision: '1.0.1' },
        { crypto, publicKey: keyPair.publicKey },
      );
      const baseEntry = await createReleaseCatalogEntryFromManifest({
        manifest: baseManifest,
        epoch: 1,
        crypto,
        signing: { keyId: 'workerd-reg-key', privateKey: keyPair.privateKey },
      });
      const consumerEntry = await createReleaseCatalogEntryFromManifest({
        manifest: consumerManifest,
        epoch: 2,
        crypto,
        signing: { keyId: 'workerd-reg-key', privateKey: keyPair.privateKey },
      });
      const verifiedEntry = await verifyReleaseCatalogEntry(baseEntry, { crypto, publicKey: keyPair.publicKey });
      const reverseDeps = resolveReverseDependencies({
        entries: [consumerEntry, baseEntry],
        targets: [{ moduleId: 'domain.base', revision: '1.0.0' }],
        catalogEpoch: 2,
      });
      return Response.json({
        ok:
          baseManifest.schema === MODULE_MANIFEST_SCHEMA &&
          baseEntry.schema === RELEASE_CATALOG_ENTRY_SCHEMA &&
          reverseDeps.schema === REVERSE_DEP_RESULT_SCHEMA &&
          verifiedManifest.ok &&
          verifiedManifest.signatureVerified &&
          !tamperedManifest.ok &&
          tamperedManifest.code === 'manifest-digest-mismatch' &&
          verifiedEntry.ok &&
          verifiedEntry.signatureVerified &&
          reverseDeps.ok &&
          reverseDeps.directDependents.length === 1 &&
          reverseDeps.directDependents[0]?.moduleId === 'workflow.consumer',
      });
    }
    if (request.method === 'GET' && url.pathname === '/rollout-check') {
      const digestA = await canonicalDigest({ b: 2, a: -0 });
      const digestB = await canonicalDigest({ a: 0, b: 2 });
      const telemetry: unknown[] = [];
      const controller = createRolloutController({
        rolloutId: 'workerd-rollout',
        mode: 'compare',
        sampleRate: 1,
        candidateTimeoutMs: 250,
        onTelemetry(event) {
          telemetry.push(event);
        },
      });
      const legacyStep = defineStep({
        id: 'echo',
        inputs: { note: probeArtifact },
        outputs: { out: probeOutArtifact },
        run: ({ inputs }) => ({ out: { note: inputs.note.note } }),
      });
      const wrapped = wrapStepWithRollout({
        controller,
        legacy: legacyStep,
        candidate: ({ inputs }) => ({ out: { note: inputs.note.note } }),
      });
      const wf = compileWorkflow({
        inputs: { note: probeArtifact },
        outputs: { out: probeOutArtifact },
        steps: [wrapped],
      });
      const run = await runWorkflow(wf, { inputs: { note: { note: 'workerd-secret-note' } } });
      const last = telemetry[telemetry.length - 1] as { schema?: string; comparison?: string } | undefined;
      return Response.json({
        ok:
          digestA === digestB &&
          run.outputs.out.note === 'workerd-secret-note' &&
          last?.schema === ROLLOUT_TELEMETRY_SCHEMA &&
          last?.comparison === 'match' &&
          !JSON.stringify(last).includes('workerd-secret-note'),
      });
    }
    if (request.method === 'GET' && url.pathname === '/dynamic-check') {
      const crypto = createWebCryptoReceiptCrypto();
      const keyPair = await globalThis.crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
      const modules = { 'index.js': 'export default {};' };
      const computed = await computeDynamicBundleContentDigest(modules, 'index.js', crypto);
      const manifest = await createModuleManifest({
        moduleId: 'workerd.dyn',
        revision: '1.0.0',
        kind: 'step',
        contentDigest: computed.contentDigest,
        files: computed.files,
        publishedAt: '2026-12-31T00:00:00.000Z',
        provenance: { commit: 'a'.repeat(40), tool: 'owenbound-registry', toolVersion: '0.1.0-rc.6' },
        crypto,
        signing: { keyId: 'workerd-dyn-key', privateKey: keyPair.privateKey },
      });
      const verified = await verifyDynamicModule({
        manifest,
        mainModule: 'index.js',
        modules,
        crypto,
        publicKey: keyPair.publicKey,
      });
      if (!verified.ok) return Response.json({ ok: false, code: verified.code }, { status: 500 });
      let sawNullOutbound = false;
      const handler = createDynamicStepWorkerHandler(({ inputs }) => ({
        out: { note: \`dyn:\${(inputs['note'] as { note: string }).note}\` },
      }));
      const executor = createDynamicWorkerExecutor({
        loader: {
          get(_id, getCode) {
            const code = getCode();
            if (!(code instanceof Promise)) sawNullOutbound = code.globalOutbound === null;
            return { getEntrypoint: () => handler };
          },
        },
      });
      const runner = createVerifiedDynamicRunner({ executor });
      let forgedRejected = false;
      try {
        await runner.run({
          bundle: { ...verified.bundle } as never,
          stepId: 'dyn',
          inputs: { note: { note: 'x' } },
          signal: new AbortController().signal,
        });
      } catch (err) {
        forgedRejected = err instanceof DynamicModuleError && err.code === 'UNVERIFIED_BUNDLE';
      }
      const step = defineVerifiedDynamicStep({
        id: 'dyn',
        inputs: { note: probeArtifact },
        outputs: { out: probeOutArtifact },
        bundle: verified.bundle,
        runner,
      });
      const wf = compileWorkflow({
        inputs: { note: probeArtifact },
        outputs: { out: probeOutArtifact },
        steps: [step],
      });
      const run = await runWorkflow(wf, { inputs: { note: { note: 'ok' } } });
      return Response.json({
        ok:
          verified.bundle.schema === DYNAMIC_BUNDLE_SCHEMA &&
          sawNullOutbound &&
          forgedRejected &&
          run.outputs.out.note === 'dyn:ok',
      });
    }
    if (request.method === 'GET' && url.pathname === '/impact-check') {
      const crypto = createWebCryptoReceiptCrypto();
      const keyPair = await globalThis.crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
      const zeroDigest = \`sha256:\${'0'.repeat(64)}\` as const;
      const identity = createVerificationIdentity({
        subject: { kind: 'unit', suite: 'steps/base/run.test.ts', owner: 'steps/base/run.ts' },
        files: [{ path: 'steps/base/run.ts', role: 'handler', digest: zeroDigest }],
        runtime: { node: 'workerd', platform: 'workerd', arch: 'wasm', owenboundVersion: '0.1.0-rc.6', runnerArgs: [] },
        policyDigest: zeroDigest,
        toolVersion: '0.1.0-rc.6',
      });
      const receipt = await createVerificationReceipt({
        identity,
        verdict: { status: 'passed', exitCode: 0, durationMs: 2 },
        provenance: { recordedAt: '2026-12-31T00:00:00.000Z', commit: 'a'.repeat(40), tool: 'owenbound-check', toolVersion: '0.1.0-rc.6' },
        crypto,
        signing: { keyId: 'workerd-impact-key', privateKey: keyPair.privateKey },
      });
      const store = new MemoryReceiptStore({ crypto });
      await store.put(receipt);
      const baseManifest = await createModuleManifest({
        moduleId: 'impact.base',
        revision: '1.0.0',
        kind: 'step',
        contentDigest: zeroDigest,
        receiptDigests: [receipt.identityDigest],
        publishedAt: '2026-12-31T00:00:00.000Z',
        provenance: { commit: 'a'.repeat(40), tool: 'owenbound-registry', toolVersion: '0.1.0-rc.6' },
        crypto,
      });
      const consumerManifest = await createModuleManifest({
        moduleId: 'impact.app',
        revision: '1.0.0',
        kind: 'workflow',
        contentDigest: zeroDigest,
        dependencies: [{ moduleId: 'impact.base', revision: '1.0.0', manifestDigest: baseManifest.integrity.digest }],
        receiptDigests: [],
        publishedAt: '2026-12-31T00:00:00.000Z',
        provenance: { commit: 'a'.repeat(40), tool: 'owenbound-registry', toolVersion: '0.1.0-rc.6' },
        crypto,
      });
      const baseEntry = await createReleaseCatalogEntryFromManifest({ manifest: baseManifest, epoch: 1, crypto });
      const consumerEntry = await createReleaseCatalogEntryFromManifest({ manifest: consumerManifest, epoch: 2, crypto });
      const plan = await planRegistryImpact({
        entries: [baseEntry, consumerEntry],
        targets: [{ moduleId: 'impact.base', revision: '1.0.0' }],
        catalogEpoch: 2,
        receiptStore: store,
        receiptVerifyOptions: { publicKey: keyPair.publicKey },
      });
      return Response.json({
        ok:
          plan.schema === IMPACT_PLAN_SCHEMA &&
          plan.ok &&
          plan.mode === 'selective' &&
          plan.reused.length === 1 &&
          plan.reused[0]?.moduleId === 'impact.base' &&
          plan.toVerify.length === 1 &&
          plan.toVerify[0]?.moduleId === 'impact.app',
      });
    }
    return starterWorker.fetch(request);
  },
};
`);

  const { metafile } = await esbuild({
    entryPoints: [workerEntry],
    outfile: join(workerdDir, 'worker.mjs'),
    absWorkingDir: starterDir,
    bundle: true,
    conditions: ['workerd', 'worker', 'browser'],
    format: 'esm',
    metafile: true,
    nodePaths: [join(starterDir, 'node_modules')],
    platform: 'browser',
    target: 'es2022',
    tsconfigRaw: { compilerOptions: {} },
  });

  const resolvedInputs = Object.keys(metafile.inputs).map((entry) => {
    const abs = resolve(starterDir, entry);
    return existsSync(abs) ? realpathSync(abs) : abs;
  });
  const fromInstalled = resolvedInputs
    .filter((file) => isInside(realInstalledPkg, file))
    .map((file) => file.replaceAll('\\', '/'));
  assert.ok(
    fromInstalled.some((file) => file.endsWith('/dist/src/core/index.js')),
    `Expected ${manager} workerd bundle to resolve core entry from installed tarball.`,
  );
  assert.ok(
    fromInstalled.some((file) => file.endsWith('/dist/src/recording/recorder.js')),
    `Expected ${manager} workerd bundle to resolve recording entry from installed tarball.`,
  );
  assert.ok(
    fromInstalled.some((file) => file.endsWith('/dist/src/adapters/r2/index.js')),
    `Expected ${manager} workerd bundle to resolve R2 adapter entry from installed tarball.`,
  );
  assert.ok(
    fromInstalled.some((file) => file.endsWith('/dist/src/verification/index.js')),
    `Expected ${manager} workerd bundle to resolve verification entry from installed tarball.`,
  );
  assert.ok(
    fromInstalled.some((file) => file.endsWith('/dist/src/registry/index.js')),
    `Expected ${manager} workerd bundle to resolve registry entry from installed tarball.`,
  );
  assert.ok(
    fromInstalled.some((file) => file.endsWith('/dist/src/rollout/index.js')),
    `Expected ${manager} workerd bundle to resolve rollout entry from installed tarball.`,
  );
  assert.ok(
    fromInstalled.some((file) => file.endsWith('/dist/src/dynamic/index.js')),
    `Expected ${manager} workerd bundle to resolve dynamic entry from installed tarball.`,
  );
  assert.ok(
    fromInstalled.some((file) => file.endsWith('/dist/src/adapters/dynamic-worker/index.js')),
    `Expected ${manager} workerd bundle to resolve dynamic-worker adapter entry from installed tarball.`,
  );
  const realWorkerdDir = realpathSync(workerdDir);
  for (const file of resolvedInputs) {
    assert.ok(!isInside(join(realRepo, 'src'), file), `Bundled repository src/ file into ${manager} Worker: ${file}`);
    assert.ok(!isInside(join(realRepo, 'dist'), file), `Bundled repository dist/ file into ${manager} Worker: ${file}`);
    assert.ok(
      isInside(realStarter, file) || isInside(realWorkerdDir, file),
      `Bundled unexpected file outside ${manager} consumer into Worker: ${file}`,
    );
  }
  assertNoInspectorInRuntime({ bundleInputs: resolvedInputs });
  assertNoRegistryWorkerInRuntime({ bundleInputs: resolvedInputs });

  // Negative controls: workerd bundling must reject inspector or filesystem adapter imports in the core runtime consumer.
  for (const [label, specifier] of [
    ['inspector package', '@typicalday/owenbound-inspect/filesystem'],
    ['unexported filesystem adapter', '@typicalday/owenbound/adapters/filesystem'],
  ]) {
    const badEntry = join(workerdDir, `bad-${label.replaceAll(' ', '-')}.mjs`);
    writeFileSync(badEntry, `import { fileRecordingSink } from ${JSON.stringify(specifier)};\nexport default { fetch() { return new Response(String(Boolean(fileRecordingSink))); } };\n`);
    await assert.rejects(
      esbuild({
        entryPoints: [badEntry],
        outfile: join(workerdDir, `bad-${label.replaceAll(' ', '-')}.out.mjs`),
        absWorkingDir: starterDir,
        bundle: true,
        conditions: ['workerd', 'worker', 'browser'],
        format: 'esm',
        logLevel: 'silent',
        nodePaths: [join(starterDir, 'node_modules')],
        platform: 'browser',
        target: 'es2022',
        tsconfigRaw: { compilerOptions: {} },
      }),
      `Expected ${manager} workerd bundle to reject ${label} import (${specifier}).`,
    );
  }

  const fixtures = [
    {
      name: 'approve',
      body: readFileSync(join(starterDir, 'fixtures/approve.json'), 'utf8'),
      status: 200,
      expected: { approved: true, requestId: 'req-1001', risk: 'low', approvedCents: 4500 },
    },
    {
      name: 'refuse-over-limit',
      body: readFileSync(join(starterDir, 'fixtures/refuse-over-limit.json'), 'utf8'),
      status: 409,
      expected: { approved: false, requestId: 'req-1003', reason: 'over-limit' },
    },
    {
      name: 'refuse-high-risk',
      body: readFileSync(join(starterDir, 'fixtures/refuse-high-risk.json'), 'utf8'),
      status: 409,
      expected: { approved: false, requestId: 'req-1004', reason: 'high-risk' },
    },
    {
      name: 'refuse-summary',
      body: readFileSync(join(starterDir, 'fixtures/refuse-summary.json'), 'utf8'),
      status: 409,
      expected: { approved: false, requestId: 'req-1005', reason: 'insufficient-summary' },
    },
    {
      name: 'invalid-ingress',
      body: JSON.stringify({ requestId: 'req-bad', category: 'unknown', amountCents: 0, summary: ' ' }),
      status: 400,
      expected: { error: 'Invalid request payload.' },
    },
    {
      name: 'malformed-json',
      body: '{not-json',
      status: 400,
      expected: { error: 'Expected a JSON request body.' },
    },
  ];

  writeFileSync(join(workerdDir, 'probe.mjs'), `
const cases = ${JSON.stringify(fixtures)};
const canonical = (value) => JSON.stringify(Object.entries(value).sort());

export default {
  async test(_controller, { APP }) {
    for (const item of cases) {
      const response = await APP.fetch('https://starter.test/requests', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: item.body,
      });
      const actual = await response.json();
      if (response.status !== item.status || canonical(actual) !== canonical(item.expected)) {
        throw new Error(\`\${item.name}: expected HTTP \${item.status} \${JSON.stringify(item.expected)}, got HTTP \${response.status} \${JSON.stringify(actual)}\`);
      }
    }
    const missing = await APP.fetch('https://starter.test/health');
    if (missing.status !== 404) {
      throw new Error(\`Expected HTTP 404 on GET /health, got \${missing.status}\`);
    }
    const recorded = await APP.fetch('https://starter.test/recording-check');
    const recordedBody = await recorded.json();
    if (recorded.status !== 200 || recordedBody.ok !== true || recordedBody.status !== 'succeeded') {
      throw new Error(\`Portable recording check failed on workerd: HTTP \${recorded.status} \${JSON.stringify(recordedBody)}\`);
    }
    const receiptCheck = await APP.fetch('https://starter.test/receipt-check');
    const receiptBody = await receiptCheck.json();
    if (receiptCheck.status !== 200 || receiptBody.ok !== true || receiptBody.schema !== receiptBody.expectedSchema) {
      throw new Error(\`Portable verification receipt check failed on workerd: HTTP \${receiptCheck.status} \${JSON.stringify(receiptBody)}\`);
    }
    const registryCheck = await APP.fetch('https://starter.test/registry-check');
    const registryBody = await registryCheck.json();
    if (registryCheck.status !== 200 || registryBody.ok !== true) {
      throw new Error(\`Portable registry check failed on workerd: HTTP \${registryCheck.status} \${JSON.stringify(registryBody)}\`);
    }
    const rolloutCheck = await APP.fetch('https://starter.test/rollout-check');
    const rolloutBody = await rolloutCheck.json();
    if (rolloutCheck.status !== 200 || rolloutBody.ok !== true) {
      throw new Error(\`Portable rollout check failed on workerd: HTTP \${rolloutCheck.status} \${JSON.stringify(rolloutBody)}\`);
    }
    const dynamicCheck = await APP.fetch('https://starter.test/dynamic-check');
    const dynamicBody = await dynamicCheck.json();
    if (dynamicCheck.status !== 200 || dynamicBody.ok !== true) {
      throw new Error(\`Portable dynamic module check failed on workerd: HTTP \${dynamicCheck.status} \${JSON.stringify(dynamicBody)}\`);
    }
    const impactCheck = await APP.fetch('https://starter.test/impact-check');
    const impactBody = await impactCheck.json();
    if (impactCheck.status !== 200 || impactBody.ok !== true) {
      throw new Error(\`Portable registry impact check failed on workerd: HTTP \${impactCheck.status} \${JSON.stringify(impactBody)}\`);
    }
  },
};
`);
  writeFileSync(join(workerdDir, 'starter.wd-test'), `using Workerd = import "/workerd/workerd.capnp";

const tests :Workerd.Config = (services = [
  (name = "internet", network = (allow = [])),
  (name = "application", worker = (
    compatibilityDate = "2025-06-17",
    modules = [(name = "worker", esModule = embed "worker.mjs")],
  )),
  (name = "integration", worker = (
    compatibilityDate = "2025-06-17",
    modules = [(name = "probe", esModule = embed "probe.mjs")],
    bindings = [(name = "APP", service = "application")],
  )),
]);
`);

  execFileSync(workerdBinary, ['test', 'starter.wd-test', 'integration'], {
    cwd: workerdDir,
    env: {},
    stdio: 'inherit',
    timeout: 30_000,
  });
}

try {
  if (skipBuild) {
    assert.ok(existsSync(join(root, 'dist/src')), 'Missing dist/src; run npm run build before check:package with --skip-build.');
  }
  const [packed] = JSON.parse(run(npm, [
    'pack', ...(skipBuild ? ['--ignore-scripts'] : []), '--json', '--pack-destination', scratch,
  ], root));
  const tarball = join(scratch, packed.filename);
  const testedDigest = sha256(readFileSync(tarball));
  const app = join(scratch, 'customer');
  const pnpmApp = join(scratch, 'customer-pnpm');
  const tools = join(scratch, 'trusted-tools');
  const pnpmStoreDir = join(scratch, 'pnpm-store');
  mkdirSync(join(app, 'steps'), { recursive: true });
  mkdirSync(pnpmApp, { recursive: true });
  mkdirSync(tools);
  const files = new Set(packed.files.map(({ path }) => path));
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  assert.equal(packed.name, '@typicalday/owenbound');
  assert.equal(packed.filename, `typicalday-owenbound-${pkg.version}.tgz`);
  const manifest = JSON.parse(execFileSync('tar', ['-xOzf', tarball, 'package/package.json'], { encoding: 'utf8' }));
  assert.equal(manifest.name, packed.name);
  assert.equal(manifest.version, pkg.version);
  assert.equal(manifest.version, packed.version);
  assert.equal(manifest.license, 'Apache-2.0');
  assert.ok(manifest.private === undefined || manifest.private === false, 'The packed private field must be absent or false');
  assert.equal(manifest.publishConfig?.access, 'public');
  if (/^\d+\.\d+\.\d+-/u.test(manifest.version)) {
    assert.equal(manifest.publishConfig?.tag, 'next', 'Prereleases must use the next distribution tag');
  }
  assert.deepEqual(manifest.exports, pkg.exports);
  assert.deepEqual(manifest.bin, pkg.bin);
  assert.deepEqual(manifest.dependencies, pkg.dependencies);
  assert.deepEqual(Object.keys(manifest.dependencies ?? {}), ['@cfworker/json-schema']);
  assert.ok(files.has('README.md'), 'Missing README.md');
  assert.ok(files.has('LICENSE'), 'Missing LICENSE');
  const recordingSchema = 'dist/src/recording/invocation-record.schema.json';
  assert.ok(files.has(recordingSchema), 'Missing portable recording schema');
  for (const file of files) {
    if (file === recordingSchema) continue;
    if (file.startsWith('dist/src/')) {
      const source = file.slice('dist/'.length).replace(/\.(?:js|d\.ts)$/u, '.ts');
      assert.ok(existsSync(join(root, source)), `Packed build output has no current source: ${file}`);
    }
    assert.match(file, /^(?:README\.md|LICENSE|package\.json|dist\/src\/(?:core|recording|adapters\/r2|adapters\/dynamic-worker|verification|registry|rollout|dynamic)\/.+\.(?:js|d\.ts)|tools\/(?:adapter-isolation|application-isolation|bundle-archive|check|check-selection|declaration-isolation|npm-dependency-tree|receipt-closure|receipt-store|registry|test-isolation|policy|step-boundaries|step-dependency-report|step-scope)\.mjs)$/);
  }
  for (const target of Object.values(pkg.exports)) {
    if (typeof target === 'string') {
      assert.ok(files.has(target.slice(2)), `Missing exported file ${target}`);
      continue;
    }
    assert.ok(files.has(target.types.slice(2)), `Missing declaration ${target.types}`);
    assert.ok(files.has(target.default.slice(2)), `Missing module ${target.default}`);
  }

  assert.equal(pkg.bin['owenbound-policy'], 'tools/policy.mjs');
  assert.ok(files.has(pkg.bin['owenbound-policy']));
  assert.equal(pkg.bin['owenbound-check'], 'tools/check.mjs');
  assert.ok(files.has(pkg.bin['owenbound-check']));
  assert.equal(pkg.bin['owenbound-registry'], 'tools/registry.mjs');
  assert.ok(files.has(pkg.bin['owenbound-registry']));
  assert.equal(pkg.bin['owenbound-inspect'], undefined);
  assert.equal(pkg.exports['./adapters/filesystem'], undefined);
  assertNoInspectorInRuntime({ manifest, packedFiles: files });
  assertNoRegistryWorkerInRuntime({ manifest, packedFiles: files });
  for (const module of ['step-dependency-report', 'npm-dependency-tree', 'receipt-store', 'receipt-closure', 'registry']) {
    assert.ok(files.has(`tools/${module}.mjs`), `Missing tool module ${module}`);
  }
  for (const module of ['identity', 'receipt', 'store', 'http-store', 'r2-store', 'composite-store', 'index']) {
    assert.ok(files.has(`dist/src/verification/${module}.js`), `Missing dist/src/verification/${module}.js`);
    assert.ok(files.has(`dist/src/verification/${module}.d.ts`), `Missing dist/src/verification/${module}.d.ts`);
  }
  for (const module of ['common', 'manifest', 'catalog', 'reverse-deps', 'impact', 'index']) {
    assert.ok(files.has(`dist/src/registry/${module}.js`), `Missing dist/src/registry/${module}.js`);
    assert.ok(files.has(`dist/src/registry/${module}.d.ts`), `Missing dist/src/registry/${module}.d.ts`);
  }
  for (const module of ['types', 'controller', 'wrap-step', 'index']) {
    assert.ok(files.has(`dist/src/rollout/${module}.js`), `Missing dist/src/rollout/${module}.js`);
    assert.ok(files.has(`dist/src/rollout/${module}.d.ts`), `Missing dist/src/rollout/${module}.d.ts`);
  }
  for (const module of ['bundle', 'runner', 'index']) {
    assert.ok(files.has(`dist/src/dynamic/${module}.js`), `Missing dist/src/dynamic/${module}.js`);
    assert.ok(files.has(`dist/src/dynamic/${module}.d.ts`), `Missing dist/src/dynamic/${module}.d.ts`);
  }
  assert.ok(files.has('dist/src/adapters/dynamic-worker/index.js'), 'Missing dist/src/adapters/dynamic-worker/index.js');
  assert.ok(files.has('dist/src/adapters/dynamic-worker/index.d.ts'), 'Missing dist/src/adapters/dynamic-worker/index.d.ts');

  // Negative controls for inspector-in-runtime and registry-worker-in-runtime guards.
  assert.throws(
    () => assertNoInspectorInRuntime({
      manifest: { ...manifest, dependencies: { ...manifest.dependencies, '@typicalday/owenbound-inspect': pkg.version } },
    }),
    /Inspector package must not appear in runtime dependencies/u,
  );
  assert.throws(
    () => assertNoInspectorInRuntime({
      bundleInputs: [join(root, 'packages/inspect/filesystem/store.mjs')],
    }),
    /Inspector module entered runtime bundle/u,
  );
  assert.throws(
    () => assertNoInspectorInRuntime({
      bundleInputs: ['/tmp/consumer/node_modules/@typicalday/owenbound-inspect/filesystem/store.mjs'],
    }),
    /Inspector module entered runtime bundle/u,
  );
  assert.throws(
    () => assertNoRegistryWorkerInRuntime({
      manifest: { ...manifest, dependencies: { ...manifest.dependencies, '@typicalday/owenbound-registry-worker': pkg.version } },
    }),
    /Registry worker package must not appear in runtime dependencies/u,
  );
  assert.throws(
    () => assertNoRegistryWorkerInRuntime({
      packedFiles: ['packages/registry-worker/src/index.ts'],
    }),
    /Registry worker artifact must not be packed into core tarball/u,
  );
  assert.throws(
    () => assertNoRegistryWorkerInRuntime({
      bundleInputs: [join(root, 'packages/registry-worker/src/index.ts')],
    }),
    /Registry worker module entered core runtime bundle/u,
  );

  // Install trusted tooling (TypeScript + @types/node + core tarball) once for consumer checks and fresh dist check.
  writeFileSync(join(tools, 'package.json'), JSON.stringify({ name: 'trusted-owenbound-policy-check', private: true }));
  run(npm, [
    'install', '--save-dev', '--ignore-scripts', '--no-audit', '--no-fund', '--no-package-lock', '--prefer-offline',
    tarball, 'typescript@5.9.3', `@types/node@${pkg.devDependencies['@types/node']}`,
  ], tools);
  const tsc = join(tools, 'node_modules/typescript/bin/tsc');
  const trustedTypeRoots = join(tools, 'node_modules/@types');

  // Verify packed dist/src matches a fresh TypeScript build of current src/ and exercise stale-dist negative controls.
  const unpackedCoreRoot = join(scratch, 'unpacked-core');
  const freshDistDir = join(scratch, 'fresh-dist');
  mkdirSync(unpackedCoreRoot);
  execFileSync('tar', ['-xzf', tarball, '-C', unpackedCoreRoot]);
  run(tsc, ['-p', 'tsconfig.build.json', '--outDir', freshDistDir], root, 'inherit');
  const unpackedPackageDir = join(unpackedCoreRoot, 'package');
  assertFreshPackedDist(unpackedPackageDir, freshDistDir, root);

  const staleControlDir = join(scratch, 'stale-dist-control');
  cpSync(unpackedPackageDir, staleControlDir, { recursive: true });
  const coreEntryFile = join(staleControlDir, 'dist/src/core/index.js');
  const originalCoreEntry = readFileSync(coreEntryFile, 'utf8');
  writeFileSync(coreEntryFile, `${originalCoreEntry}\n// stale dist mutation\n`);
  assert.throws(
    () => assertFreshPackedDist(staleControlDir, freshDistDir, root),
    /Stale packed dist output/u,
  );
  writeFileSync(coreEntryFile, originalCoreEntry);

  const orphanFile = join(staleControlDir, 'dist/src/core/orphan-stale.js');
  writeFileSync(orphanFile, 'export const orphan = true;\n');
  assert.throws(
    () => assertFreshPackedDist(staleControlDir, freshDistDir, root),
    /Stale or orphan packed dist output/u,
  );
  rmSync(orphanFile);

  const verificationEntry = join(staleControlDir, 'dist/src/verification/index.js');
  rmSync(verificationEntry);
  assert.throws(
    () => assertFreshPackedDist(staleControlDir, freshDistDir, root),
    /Missing packed dist output/u,
  );
  console.log('Verified packed dist/src freshness against current src/ and stale-dist negative controls.');

  const pnpmTool = resolvePnpm();
  const cfSchemaTarball = stageLocalDependencyTarball(
    '@cfworker/json-schema',
    pkg.dependencies['@cfworker/json-schema'],
    scratch,
  );

  // Fresh npm core-only consumer on Node.
  installCoreInConsumer({ manager: 'npm', directory: app, tarball, pkg, pnpmTool, pnpmStoreDir, cfSchemaTarball });
  const installedProbe = join(app, 'recording-consumer.mjs');
  cpSync(join(root, '.dev/fixtures/recording-consumer.mjs'), installedProbe);
  run(installedProbe, [], scratch);
  rmSync(installedProbe);

  // Fresh pnpm core-only consumer on Node.
  installCoreInConsumer({ manager: 'pnpm', directory: pnpmApp, tarball, pkg, pnpmTool, pnpmStoreDir, cfSchemaTarball });
  const pnpmProbe = join(pnpmApp, 'recording-consumer.mjs');
  cpSync(join(root, '.dev/fixtures/recording-consumer.mjs'), pnpmProbe);
  run(pnpmProbe, [], pnpmApp);
  rmSync(pnpmProbe);

  writeFileSync(join(app, 'contract.ts'), `
import { ArtifactDefinition } from "@typicalday/owenbound/artifact";
import type { Step } from "@typicalday/owenbound/step-api";

const quoteSchema = {
  type: "object", properties: { text: { type: "string" } }, required: ["text"],
} as const;
class OriginalQuote extends ArtifactDefinition<{ text: string }> {
  constructor() { super("quote.original", quoteSchema); }
}
class RevisedQuote extends ArtifactDefinition<{ text: string }> {
  constructor() { super("quote.revised", quoteSchema); }
}
export const original = new OriginalQuote();
export const revised = new RevisedQuote();
export type ReviseHandler = Step<{ original: typeof original }, { revised: typeof revised }>["run"];
`);
  const stepPath = 'steps/revise.ts';
  const initial = `import type { ReviseHandler } from "../contract.js";
export const revise: ReviseHandler = ({ inputs }) => ({ revised: { text: inputs.original.text } });
`;
  writeFileSync(join(app, stepPath), initial);
  writeFileSync(join(app, '.owenbound-policy.json'), JSON.stringify({ steps: [{ path: stepPath, contract: 'contract.ts' }] }));
  const consumerSource = `
import { compileWorkflow, describeWorkflow, runWorkflow } from "@typicalday/owenbound";
import type { TraceEvent } from "@typicalday/owenbound";
import { StepDefinition } from "@typicalday/owenbound/step-api";
import {
  CompositeReceiptStore,
  HttpReceiptStore,
  MemoryReceiptStore,
  R2ReceiptStore,
  VERIFICATION_IDENTITY_SCHEMA,
  VERIFICATION_RECEIPT_SCHEMA,
  canonicalDigest,
  createVerificationIdentity,
  createVerificationReceipt,
  createWebCryptoReceiptCrypto,
  planVerification,
  verifyVerificationReceipt,
} from "@typicalday/owenbound/verification";
import type { RemoteReceiptTrustPolicy, VerificationSuite } from "@typicalday/owenbound/verification";
import {
  IMPACT_PLAN_SCHEMA,
  MODULE_MANIFEST_SCHEMA,
  RELEASE_CATALOG_ENTRY_SCHEMA,
  REVERSE_DEP_RESULT_SCHEMA,
  createModuleManifest,
  createReleaseCatalogEntryFromManifest,
  planRegistryImpact,
  resolveReverseDependencies,
  verifyModuleManifest,
} from "@typicalday/owenbound/registry";
import type { ImpactPlanV1, ModuleManifestV1, ReleaseCatalogEntryV1, ReverseDepResultV1 } from "@typicalday/owenbound/registry";
import { createRolloutController, wrapStepWithRollout } from "@typicalday/owenbound/rollout";
import {
  computeDynamicBundleContentDigest,
  createVerifiedDynamicRunner,
  defineVerifiedDynamicStep,
  verifyDynamicModule,
} from "@typicalday/owenbound/dynamic";
import { createDynamicStepWorkerHandler, createDynamicWorkerExecutor } from "@typicalday/owenbound/adapters/dynamic-worker";
import { original, revised } from "./contract.js";
import { revise } from "./steps/revise.js";

const step = new StepDefinition({
  id: "revise",
  inputs: { original },
  outputs: { revised },
  run: revise,
});
const workflow = compileWorkflow({ inputs: { original }, outputs: { revised }, steps: [step] });
const events: TraceEvent[] = [];
const result = await runWorkflow(workflow, {
  inputs: { original: { text: "  Owenbound  " } },
  onTrace(event) { events.push(event); },
});
const text: string = result.outputs.revised.text;
const suites: readonly VerificationSuite[] = [{ id: "revise-step", subjects: [{ kind: "step", step: "revise" }] }];
const plan = planVerification(workflow, suites, {
  baseline: { workflow, suites }, complete: true, changes: [{ kind: "implementation", step: "revise" }],
});
const receiptCrypto = createWebCryptoReceiptCrypto();
const zeroDigest = \`sha256:\${"0".repeat(64)}\` as const;
const receiptIdentity = createVerificationIdentity({
  subject: { kind: "unit", suite: "steps/revise.test.ts", owner: "steps/revise.ts" },
  files: [{ path: "steps/revise.ts", role: "handler", digest: zeroDigest }],
  runtime: { node: "v22", platform: "linux", arch: "x64", owenboundVersion: "0.1.0-rc.5", runnerArgs: [] },
  policyDigest: zeroDigest,
  toolVersion: "0.1.0-rc.5",
});
const createdReceipt = await createVerificationReceipt({
  identity: receiptIdentity,
  verdict: { status: "passed", exitCode: 0, durationMs: 1 },
  provenance: { recordedAt: "2026-12-30T00:00:00.000Z", commit: null, tool: "owenbound-check", toolVersion: "0.1.0-rc.5" },
  crypto: receiptCrypto,
});
const trustPolicy: RemoteReceiptTrustPolicy = { allowUnsigned: true };
const receiptStore = new MemoryReceiptStore({ crypto: receiptCrypto });
const r2Store = new R2ReceiptStore({
  bucket: { async get() { return null; }, async put() { return {}; } },
  crypto: receiptCrypto,
  trust: trustPolicy,
});
const httpStore = new HttpReceiptStore({
  baseUrl: "https://receipts.example.test/cache",
  crypto: receiptCrypto,
  trust: trustPolicy,
  fetch: async () => new Response(null, { status: 404 }),
});
const compositeStore = new CompositeReceiptStore({
  local: receiptStore,
  remote: r2Store,
  crypto: receiptCrypto,
  trust: trustPolicy,
});
void [httpStore, compositeStore];
await receiptStore.put(createdReceipt);
const verifiedReceipt = await verifyVerificationReceipt(await receiptStore.get(createdReceipt.identityDigest), {
  crypto: receiptCrypto,
  expectedIdentityDigest: createdReceipt.identityDigest,
});
const moduleManifest: ModuleManifestV1 = await createModuleManifest({
  moduleId: "quote.revise",
  revision: "1.0.0",
  kind: "step",
  contentDigest: zeroDigest,
  dependencies: [],
  receiptDigests: [createdReceipt.identityDigest],
  publishedAt: "2026-12-30T00:00:00.000Z",
  provenance: { commit: null, tool: "owenbound-registry", toolVersion: "0.1.0-rc.5" },
  crypto: receiptCrypto,
});
const verifiedManifest = await verifyModuleManifest(moduleManifest, { crypto: receiptCrypto });
const catalogEntry: ReleaseCatalogEntryV1 = await createReleaseCatalogEntryFromManifest({
  manifest: moduleManifest,
  epoch: 1,
  crypto: receiptCrypto,
});
const reverseDeps: ReverseDepResultV1 = resolveReverseDependencies({
  entries: [catalogEntry],
  targets: [{ moduleId: "quote.revise", revision: "1.0.0" }],
  catalogEpoch: 1,
});
const impactPlan: ImpactPlanV1 = await planRegistryImpact({
  entries: [catalogEntry],
  targets: [{ moduleId: "quote.revise", revision: "1.0.0" }],
  catalogEpoch: 1,
  receiptStore,
  requireSignedReceipts: false,
});
const canonHash = await canonicalDigest({ a: 1, b: 2 });
const rolloutController = createRolloutController({ rolloutId: "consumer-rollout", mode: "compare", sampleRate: 1 });
const rolledStep = wrapStepWithRollout({ controller: rolloutController, legacy: step, candidate: revise });
const dynModules = { "index.js": "export default {};" };
const dynComputed = await computeDynamicBundleContentDigest(dynModules, "index.js", receiptCrypto);
const dynKeyPair = await globalThis.crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
const dynManifest = await createModuleManifest({
  moduleId: "quote.revise-dyn",
  revision: "1.0.0",
  kind: "step",
  contentDigest: dynComputed.contentDigest,
  files: dynComputed.files,
  publishedAt: "2026-12-31T00:00:00.000Z",
  provenance: { commit: null, tool: "owenbound-registry", toolVersion: "0.1.0-rc.6" },
  crypto: receiptCrypto,
  signing: { keyId: "consumer-dyn-key", privateKey: dynKeyPair.privateKey },
});
const dynVerified = await verifyDynamicModule({
  manifest: dynManifest,
  mainModule: "index.js",
  modules: dynModules,
  crypto: receiptCrypto,
  publicKey: dynKeyPair.publicKey,
});
if (!dynVerified.ok) throw new Error("Consumer dynamic module verification failed");
const dynHandler = createDynamicStepWorkerHandler(({ inputs }) => ({
  revised: { text: String((inputs["original"] as { text: string }).text).trim() },
}));
const dynExec = createDynamicWorkerExecutor({
  loader: { get: (_id, getCode) => { void getCode(); return { getEntrypoint: () => dynHandler }; } },
});
const dynRunner = createVerifiedDynamicRunner({ executor: dynExec });
const dynStep = defineVerifiedDynamicStep({
  id: "revise",
  inputs: { original },
  outputs: { revised },
  bundle: dynVerified.bundle,
  runner: dynRunner,
});
const dynWorkflow = compileWorkflow({ inputs: { original }, outputs: { revised }, steps: [dynStep] });
const dynResult = await runWorkflow(dynWorkflow, { inputs: { original: { text: "  Owenbound  " } } });
const rolledWorkflow = compileWorkflow({ inputs: { original }, outputs: { revised }, steps: [rolledStep] });
const rolledResult = await runWorkflow(rolledWorkflow, { inputs: { original: { text: "  Owenbound  " } } });
if (text !== "Owenbound" || describeWorkflow(workflow).steps.length !== 1 ||
    events.length !== 2 || events[0] !== result.trace[0] || events[1] !== result.trace[1] ||
    result.trace[0]?.inputs[0]?.artifactName !== "quote.original" ||
    result.trace[1]?.outputs[0]?.artifactName !== "quote.revised" ||
    result.trace[1]?.outputs[0]?.source.kind !== "step" || plan.mode !== "selective" ||
    plan.selected[0]?.id !== "revise-step" ||
    receiptIdentity.schema !== VERIFICATION_IDENTITY_SCHEMA ||
    createdReceipt.schema !== VERIFICATION_RECEIPT_SCHEMA ||
    !verifiedReceipt.ok ||
    moduleManifest.schema !== MODULE_MANIFEST_SCHEMA ||
    !verifiedManifest.ok ||
    catalogEntry.schema !== RELEASE_CATALOG_ENTRY_SCHEMA ||
    reverseDeps.schema !== REVERSE_DEP_RESULT_SCHEMA ||
    !reverseDeps.ok ||
    impactPlan.schema !== IMPACT_PLAN_SCHEMA ||
    !impactPlan.ok ||
    impactPlan.reused.length !== 1 ||
    !canonHash.startsWith("sha256:") ||
    dynResult.outputs.revised.text !== "Owenbound" ||
    rolledResult.outputs.revised.text !== "Owenbound") {
  throw new Error("Unexpected output from isolated Owenbound consumer");
}
console.log(JSON.stringify({ text, status: result.trace[1]?.status, selected: plan.selected[0]?.id }));
`;
  writeFileSync(join(app, 'consumer.mts'), consumerSource);
  const base = commitFixture(app, ['package.json', 'consumer.mts', 'contract.ts', '.owenbound-policy.json', stepPath]);
  const valid = initial.replace('inputs.original.text', 'inputs.original.text.trim()');
  writeFileSync(join(app, stepPath), valid);
  const policy = join(tools, 'node_modules', '.bin', 'owenbound-policy');
  const check = join(tools, 'node_modules', '.bin', 'owenbound-check');
  const registryBin = join(app, 'node_modules', '.bin', 'owenbound-registry');
  assert.match(run(registryBin, ['--help'], app), /Usage: owenbound-registry/u);
  assert.match(
    execFileSync(join(pnpmApp, 'node_modules', '.bin', 'owenbound-registry'), ['--help'], { cwd: pnpmApp, encoding: 'utf8' }),
    /Usage: owenbound-registry/u,
  );
  const policyArgs = [app, base, stepPath];
  run(policy, policyArgs, tools, 'inherit');
  const withoutTypeScript = spawnSync(process.execPath, [
    join(app, 'node_modules', '.bin', 'owenbound-policy'), ...policyArgs,
  ], { cwd: app, encoding: 'utf8' });
  assert.equal(withoutTypeScript.status, 1);
  assert.match(withoutTypeScript.stderr, /Install TypeScript in the trusted policy tool installation/u);
  const deny = (reason) => {
    const checked = spawnSync(process.execPath, [policy, ...policyArgs], { cwd: tools, encoding: 'utf8' });
    assert.equal(checked.status, 1, checked.stderr);
    assert.match(checked.stderr, reason);
  };
  writeFileSync(join(app, stepPath), valid.replace('({ revised:', '(fetch("https://example.test/"), { revised:'));
  deny(/ambient name fetch/u);
  writeFileSync(join(app, stepPath), valid);
  const graph = join(app, 'consumer.mts');
  const graphSource = readFileSync(graph, 'utf8');
  writeFileSync(graph, `${graphSource}// Changed the graph outside the delegated task.\n`);
  deny(/Out-of-scope paths:[\s\S]*consumer\.mts/u);
  writeFileSync(graph, graphSource);
  const inventory = join(app, '.owenbound-policy.json');
  const inventorySource = readFileSync(inventory, 'utf8');
  writeFileSync(inventory, JSON.stringify({ steps: [] }));
  deny(/Out-of-scope paths:[\s\S]*\.owenbound-policy\.json/u);
  writeFileSync(inventory, inventorySource);
  console.log('Consumer policy rejected an ambient effect and changes to the graph or inventory.');

  run(tsc, ['--module', 'NodeNext', '--target', 'ES2023', '--strict', '--outDir', 'dist', 'consumer.mts'], app, 'inherit');
  run(join(app, 'dist/consumer.mjs'), [], app, 'inherit');

  // Compile and run the same consumer TypeScript program against the fresh pnpm installation.
  mkdirSync(join(pnpmApp, 'steps'), { recursive: true });
  cpSync(join(app, 'contract.ts'), join(pnpmApp, 'contract.ts'));
  cpSync(join(app, stepPath), join(pnpmApp, stepPath));
  writeFileSync(join(pnpmApp, 'consumer.mts'), consumerSource);
  run(tsc, ['--module', 'NodeNext', '--target', 'ES2023', '--strict', '--outDir', 'dist', 'consumer.mts'], pnpmApp, 'inherit');
  run(join(pnpmApp, 'dist/consumer.mjs'), [], pnpmApp, 'inherit');
  console.log(`Verified core-only consumers on Node with npm and pnpm ${pnpmTool.version}.`);

  let inspectorTarball;
  if (checksInspector) {
    const [inspector] = JSON.parse(run(npm, [
      'pack', '--workspace', '@typicalday/owenbound-inspect', '--ignore-scripts', '--json', '--pack-destination', scratch,
    ], root));
    assert.equal(inspector.name, '@typicalday/owenbound-inspect');
    assert.equal(inspector.filename, `typicalday-owenbound-inspect-${pkg.version}.tgz`);
    inspectorTarball = join(scratch, inspector.filename);
    const inspectorDigest = sha256(readFileSync(inspectorTarball));
    const inspectorManifest = JSON.parse(execFileSync('tar', [
      '-xOzf', inspectorTarball, 'package/package.json',
    ], { encoding: 'utf8' }));
    assert.equal(inspectorManifest.name, inspector.name);
    assert.equal(inspectorManifest.version, pkg.version);
    assert.equal(inspectorManifest.license, 'Apache-2.0');
    assert.deepEqual(inspectorManifest.publishConfig, manifest.publishConfig);
    assert.deepEqual(inspectorManifest.peerDependencies, { [pkg.name]: pkg.version });
    assert.equal(inspectorManifest.dependencies, undefined);
    assert.deepEqual(inspectorManifest.bin, { 'owenbound-inspect': 'cli.mjs' });
    assert.deepEqual(inspectorManifest.exports, {
      './filesystem': { types: './filesystem/store.d.mts', default: './filesystem/store.mjs' },
    });
    assert.deepEqual(inspector.files.map(({ path }) => path).sort(), [
      'LICENSE', 'README.md', 'cli.mjs', 'filesystem/store.d.mts', 'filesystem/store.mjs',
      'package.json', 'server.mjs', 'ui/app.mjs', 'ui/dom.mjs', 'ui/graph.mjs',
      'ui/index.html', 'ui/record.mjs', 'ui/style.css',
    ]);

    const local = join(scratch, 'local-inspector');
    mkdirSync(local);
    writeFileSync(join(local, 'package.json'), JSON.stringify({ name: 'owenbound-inspector-check', private: true, type: 'module' }));
    run(npm, [
      'install', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund', '--no-package-lock', '--prefer-offline',
      tarball, inspectorTarball,
    ], local);
    const localInstalled = JSON.parse(run(npm, ['ls', '--omit=dev', '--all', '--json'], local));
    assert.deepEqual(Object.keys(localInstalled.dependencies).sort(), [pkg.name, inspector.name]);
    assert.equal(localInstalled.dependencies[inspector.name].dependencies[pkg.name].version, pkg.version);
    const localBin = join(local, 'node_modules/.bin/owenbound-inspect');
    assert.match(run(localBin, ['--help'], local), /owenbound-inspect/);
    const localProbe = join(local, 'recording-consumer.mjs');
    cpSync(join(root, '.dev/fixtures/recording-consumer.mjs'), localProbe);
    run(localProbe, [localBin], local);
    writeFileSync(join(local, 'filesystem-consumer.mts'), `
import type { RecordingSink } from "@typicalday/owenbound/recording";
import { fileRecordingSink, listRecordings } from "@typicalday/owenbound-inspect/filesystem";
import type { RecordingSummary } from "@typicalday/owenbound-inspect/filesystem";

const sink: RecordingSink = fileRecordingSink("recordings");
const list: Promise<RecordingSummary[]> = listRecordings("recordings");
void [sink, list];
`);
    run(tsc, ['--module', 'NodeNext', '--target', 'ES2023', '--strict', '--noEmit', 'filesystem-consumer.mts'], local, 'inherit');
    assert.equal(sha256(readFileSync(inspectorTarball)), inspectorDigest, 'The inspector tarball changed during the package checks.');
    console.log(`Verified ${inspector.name}@${inspector.version} with the isolated filesystem sink and inspector CLI.`);
  } else {
    console.log('Installed inspector package deferred by repository selection.');
  }

  if (fullExamples) {
    const { workerdBinary, workerdVersion, esbuild } = loadWorkerdToolchain();
    const starterSource = join(root, 'examples/starter');
    const ignored = new Set(['node_modules', 'dist', '.git']);

    for (const manager of ['npm', 'pnpm']) {
      const starterDir = join(scratch, `starter-${manager}`);
      cpSync(starterSource, starterDir, {
        recursive: true,
        filter: (file) => !relative(starterSource, file).split('/').some((part) => ignored.has(part)),
      });
      installCoreInConsumer({ manager, directory: starterDir, tarball, pkg, pnpmTool, pnpmStoreDir, cfSchemaTarball });

      // Portable recording and inspector absence probe on Node.
      const starterProbe = join(starterDir, 'recording-consumer.mjs');
      cpSync(join(root, '.dev/fixtures/recording-consumer.mjs'), starterProbe);
      run(starterProbe, [], starterDir);
      rmSync(starterProbe);

      // Starter CLI execution on Node: approved (exit 0), typed refusal (exit 3), invalid input (exit 2).
      const approveInput = readFileSync(join(starterDir, 'fixtures/approve.json'), 'utf8');
      const approvedOutput = run('--disable-warning=ExperimentalWarning', [
        '--experimental-strip-types', 'cli.ts', approveInput,
      ], starterDir);
      assert.deepEqual(JSON.parse(approvedOutput), {
        approved: true, requestId: 'req-1001', risk: 'low', approvedCents: 4500,
      });

      const refuseInput = readFileSync(join(starterDir, 'fixtures/refuse-over-limit.json'), 'utf8');
      const refusedCli = spawnSync(process.execPath, [
        '--disable-warning=ExperimentalWarning', '--experimental-strip-types', 'cli.ts', refuseInput,
      ], { cwd: starterDir, encoding: 'utf8' });
      assert.equal(refusedCli.status, 3, refusedCli.stderr);
      assert.deepEqual(JSON.parse(refusedCli.stdout), {
        approved: false, requestId: 'req-1003', reason: 'over-limit',
      });

      // Strict TypeScript compilation against the consumer's installed @typicalday/owenbound.
      const starterSuites = fullSuites(starterDir);
      assert.deepEqual(starterSuites, [
        'integration.test.ts',
        'steps/assess-request/run.test.ts',
        'steps/decide-request/run.test.ts',
        'workflow.test.ts',
      ]);
      run(tsc, [
        '--module', 'NodeNext', '--target', 'ES2023', '--strict', '--types', 'node', '--typeRoots', trustedTypeRoots,
        '--exactOptionalPropertyTypes', '--noUncheckedIndexedAccess', '--verbatimModuleSyntax', '--erasableSyntaxOnly',
        '--rewriteRelativeImportExtensions', '--noEmit',
        'workflow.ts', 'starter.ts', 'worker.ts', 'cli.ts',
        ...starterSuites,
      ], starterDir, 'inherit');

      // Run starter unit, acceptance, and integration suites directly on Node.
      runTests(starterDir, starterSuites);

      // Trusted owenbound-check and owenbound-policy against a committed baseline.
      const starterBase = commitFixture(starterDir, listCommitableFiles(starterDir));
      const starterReceiptStore = join(scratch, `starter-receipts-${manager}`);
      run(check, ['--full', '--base', starterBase, '--receipt-store', starterReceiptStore, '--write-receipts'], starterDir, 'inherit');
      const starterReceiptPlan = JSON.parse(run(check, [
        '--plan', '--json', '--full', '--base', starterBase, '--receipt-store', starterReceiptStore, '--use-receipts',
      ], starterDir));
      assert.equal(starterReceiptPlan.receipts?.summary?.reused, 4);
      assert.equal(starterReceiptPlan.receipts?.summary?.toRun, 0);

      const assessStep = 'steps/assess-request/run.ts';
      const assessPath = join(starterDir, assessStep);
      const assessOriginal = readFileSync(assessPath, 'utf8');
      writeFileSync(assessPath, `// Candidate starter step edit\n${assessOriginal}`);
      const starterPlan = run(check, ['--base', starterBase, '--plan'], starterDir);
      assert.match(starterPlan, /Verification mode: selective/u);
      assert.deepEqual([...starterPlan.matchAll(/^Run (\S+) —/gmu)].map(([, file]) => file), [
        'integration.test.ts',
        'steps/assess-request/run.test.ts',
        'workflow.test.ts',
      ]);
      assert.match(starterPlan, /^Defer steps\/decide-request\/run\.test\.ts$/mu);
      run(policy, [starterDir, starterBase, assessStep], tools, 'inherit');

      // Negative control: step handler attempting to import the optional inspector must be rejected by policy.
      writeFileSync(
        assessPath,
        `import { fileRecordingSink } from '@typicalday/owenbound-inspect/filesystem';\nvoid fileRecordingSink;\n${assessOriginal}`,
      );
      const inspectorStepRejection = spawnSync(process.execPath, [policy, starterDir, starterBase, assessStep], {
        cwd: tools, encoding: 'utf8',
      });
      assert.equal(inspectorStepRejection.status, 1);
      assert.match(inspectorStepRejection.stderr, /Import only approved modules/u);
      writeFileSync(assessPath, assessOriginal);

      // Qualify the same installed consumer on workerd, including inspector-in-runtime negative controls.
      await qualifyStarterOnWorkerd({
        manager,
        starterDir,
        workerdDir: join(scratch, `workerd-starter-${manager}`),
        workerdBinary,
        esbuild,
        repoRoot: root,
      });
      console.log(`Qualified examples/starter from the single tarball on ${manager} (Node + workerd ${workerdVersion}).`);
    }
  }

  if (!values['smoke-only']) {
    const createOrder = join(scratch, 'order-fixture');
    const orderSource = join(root, 'examples/create-order');
    const ignored = new Set(['node_modules', 'dist', '.git']);
    cpSync(orderSource, createOrder, {
      recursive: true,
      filter: (file) => !relative(orderSource, file).split('/').some((part) => ignored.has(part)),
    });
    if (!existsSync(join(createOrder, 'package.json'))) {
      writeFileSync(join(createOrder, 'package.json'), JSON.stringify({ name: 'create-order-check', private: true, type: 'module' }));
    }
    const orderBase = fullExamples ? commitFixture(createOrder, ['.']) : undefined;
    const installOrder = (...additional) => run(npm, [
      'install', '--no-save', '--ignore-scripts', '--no-audit', '--no-fund', '--no-package-lock', '--prefer-offline',
      tarball, ...additional,
    ], createOrder);
    if (checksInspector) {
      installOrder();
      assert.ok(!existsSync(join(createOrder, 'node_modules/@typicalday/owenbound-inspect')));
      assert.ok(!existsSync(join(createOrder, 'node_modules/hono')));
      const { order, receipt } = await import('../examples/create-order/tests/order-cases.mjs');
      const result = run('--disable-warning=ExperimentalWarning', [
        '--experimental-strip-types', 'hosts/cli.ts', JSON.stringify(order),
      ], createOrder);
      assert.deepEqual(JSON.parse(result), receipt);
    }
    installOrder(
      `hono@${pkg.devDependencies.hono}`, `@types/node@${pkg.devDependencies['@types/node']}`,
      ...(inspectorTarball === undefined ? [] : [inspectorTarball]),
    );

    const orderInventory = JSON.parse(readFileSync(join(createOrder, '.owenbound-policy.json'), 'utf8'));
    const orderSuites = fullSuites(createOrder);
    const orderChecks = fullExamples ? orderSuites : values.suite;
    for (const suite of orderChecks) assert.ok(orderSuites.includes(suite), `Unknown installed order suite ${suite}`);
    if (fullExamples) {
      run(tsc, [
        '--module', 'NodeNext', '--target', 'ES2023', '--strict', '--types', 'node',
        '--exactOptionalPropertyTypes', '--noUncheckedIndexedAccess', '--verbatimModuleSyntax', '--erasableSyntaxOnly',
        '--rewriteRelativeImportExtensions', '--outDir', 'dist',
        'hosts/http.ts', 'hosts/cli.ts',
        ...orderChecks.filter((file) => file.endsWith('.ts')),
      ], createOrder, 'inherit');
      run(check, ['--full', '--base', orderBase], createOrder, 'inherit');

      for (const { path: step } of orderInventory.steps) {
        const path = join(createOrder, step);
        const contents = readFileSync(path, 'utf8');
        writeFileSync(path, `// Candidate step edit\n${contents}`);
        run(policy, [createOrder, orderBase, step], tools, 'inherit');
        writeFileSync(path, contents);
      }

      const baseRate = 'domains/delivery/steps/calculate-base-rate/run.ts';
      const baseRatePath = join(createOrder, baseRate);
      const baseRateSource = readFileSync(baseRatePath, 'utf8');
      writeFileSync(baseRatePath, `// Candidate reusable step edit\n${baseRateSource}`);
      const selected = run(check, ['--base', orderBase, '--plan'], createOrder);
      assert.match(selected, /Verification mode: selective/u);
      assert.deepEqual([...selected.matchAll(/^Run (\S+) —/gmu)].map(([, file]) => file), [
        'domains/delivery/steps/calculate-base-rate/run.test.ts',
        'tests/cli.test.mjs',
        'tests/http.test.mjs',
        'tests/recording.test.mjs',
        'workflows/delivery-check/delivery-check.test.ts',
        'workflows/order/order.test.mjs',
      ]);
      assert.match(selected, /^Defer workflows\/order\/steps\/price-order\/run\.test\.ts$/mu);
      writeFileSync(baseRatePath, baseRateSource);
      console.log('Installed owenbound-check selected the base-rate suite and both consuming workflows.');

      const price = 'workflows/order/steps/price-order/run.ts';
      const protectedTest = join(createOrder, 'workflows/order/steps/price-order/run.test.ts');
      const protectedSource = readFileSync(protectedTest, 'utf8');
      writeFileSync(protectedTest, `// Out-of-scope test edit\n${protectedSource}`);
      const protectedRefusal = spawnSync(process.execPath, [policy, createOrder, orderBase, price], { cwd: tools, encoding: 'utf8' });
      assert.equal(protectedRefusal.status, 1);
      assert.match(protectedRefusal.stderr, /Out-of-scope paths:[\s\S]*workflows\/order\/steps\/price-order\/run\.test\.ts/u);
      assert.doesNotMatch(protectedRefusal.stdout, /Verification mode/u);
      writeFileSync(protectedTest, protectedSource);
      console.log('Trusted task scope rejected a protected pricing-test edit before execution.');
    } else {
      console.log(`Installed order suites: ${orderChecks.join(', ')}`);
      runTests(createOrder, orderChecks);
    }
  } else {
    console.log('Installed example suites deferred by repository selection.');
  }

  const testedBytes = readFileSync(tarball);
  assert.equal(sha256(testedBytes), testedDigest, 'The tarball changed during the package checks.');
  if (retained !== undefined) {
    mkdirSync(retained);
    try {
      writeFileSync(join(retained, packed.filename), testedBytes, { flag: 'wx' });
      writeFileSync(join(retained, 'SHA256SUMS'), `${testedDigest}  ${packed.filename}\n`, { flag: 'wx' });
      writeFileSync(join(retained, 'VERIFICATION.txt'), [
        `Verification mode: ${examplesMode}`,
        `Git revision: ${execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim()}`,
        'Installed package consumer: passed (npm + pnpm)',
        `Installed example suites: ${fullExamples ? 'all (starter npm/pnpm Node+workerd, create-order)' : values.suite?.join(', ') ?? 'deferred'}`,
        '',
      ].join('\n'), { flag: 'wx' });
    } catch (error) {
      rmSync(retained, { recursive: true, force: true });
      throw error;
    }
    console.log(`Retained the tested package in ${retained}.`);
  }
  console.log(`Verified ${packed.name}@${packed.version} in isolated npm and pnpm consumers (${packed.entryCount} files, ${packed.size} packed bytes).`);
  console.log(`SHA-256 ${testedDigest}  ${packed.filename}`);
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
