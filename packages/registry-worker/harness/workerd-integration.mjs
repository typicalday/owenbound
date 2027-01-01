import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const require = createRequire(import.meta.url);
const { default: workerd, version } = require('workerd');

const harnessDir = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(harnessDir, '..');
const repoRoot = resolve(pkgRoot, '../..');

function resolveVerificationEntry(root) {
  const distPath = join(root, 'dist/src/verification/index.js');
  if (existsSync(distPath)) return distPath;
  const srcPath = join(root, 'src/verification/index.ts');
  if (existsSync(srcPath)) return srcPath;
  throw new Error('Could not resolve @typicalday/owenbound/verification');
}

const verificationEntry = resolveVerificationEntry(repoRoot);
const boundaryPlugin = {
  name: 'owenbound-workerd-verification-resolve',
  setup(buildApi) {
    buildApi.onResolve({ filter: /^[^./]/ }, (args) => {
      if (args.path.startsWith('node:')) {
        return { errors: [{ text: `Forbidden Node.js built-in import in workerd bundle: ${args.path}` }] };
      }
      if (args.path === '@typicalday/owenbound/verification') {
        return { path: verificationEntry };
      }
      if (args.path === '@cfworker/json-schema') {
        if (args.importer.includes('/src/core/') || args.importer.includes('/dist/src/core/')) {
          return undefined;
        }
        return {
          errors: [{ text: `Direct import of @cfworker/json-schema is forbidden outside Owenbound core: ${args.importer}` }],
        };
      }
      return {
        errors: [{ text: `Forbidden external dependency in workerd bundle: ${args.path} (from ${args.importer})` }],
      };
    });
  },
};

const tempDir = mkdtempSync(join(tmpdir(), 'owenbound-registry-workerd-'));
try {
  const bundleOptions = {
    bundle: true,
    format: 'esm',
    platform: 'browser',
    conditions: ['workerd', 'worker', 'browser'],
    target: 'es2022',
    metafile: true,
    nodePaths: [join(repoRoot, 'node_modules')],
    plugins: [boundaryPlugin],
    tsconfigRaw: { compilerOptions: {} },
  };

  const appBuild = await build({
    ...bundleOptions,
    entryPoints: [join(harnessDir, 'workerd-app.mjs')],
    outfile: join(tempDir, 'app.mjs'),
  });
  const appMeta = Object.values(appBuild.metafile.outputs)[0];
  assert.equal(appMeta.imports.length, 0, 'Worker bundle must have zero external imports');
  assert.ok(appMeta.exports.includes('default'), 'Worker bundle must export default');
  assert.ok(appMeta.exports.includes('RegistryCatalogDO'), 'Worker bundle must export RegistryCatalogDO');

  const probeBuild = await build({
    ...bundleOptions,
    entryPoints: [join(harnessDir, 'probe.mjs')],
    outfile: join(tempDir, 'probe.mjs'),
  });
  const probeMeta = Object.values(probeBuild.metafile.outputs)[0];
  assert.equal(probeMeta.imports.length, 0, 'Probe bundle must have zero external imports');

  mkdirSync(join(tempDir, 'do-storage'), { recursive: true });
  copyFileSync(join(harnessDir, 'registry.wd-test'), join(tempDir, 'registry.wd-test'));

  console.log(`Running registry-worker integration harness inside workerd ${version}...`);
  execFileSync(workerd, ['test', 'registry.wd-test', 'integration'], {
    cwd: tempDir,
    env: {},
    stdio: 'inherit',
    timeout: 30_000,
  });
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
