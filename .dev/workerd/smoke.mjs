import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import {
  assertBundledFromTarball,
  extractVerifiedTarball,
  resolvePackageDirOption,
  resolveTarballExport,
  verifyRetainedTarball,
} from './package-tarball.mjs';

const require = createRequire(import.meta.url);
const { default: workerd, version } = require('workerd');
const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const rootPkg = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8'));
const packageDir = resolvePackageDirOption();
const verified = verifyRetainedTarball(packageDir, {
  expectedName: rootPkg.name,
  expectedVersion: rootPkg.version,
});
const directory = mkdtempSync(join(tmpdir(), 'owenbound-workerd-smoke-'));

try {
  const { packageRoot, exportsMap } = extractVerifiedTarball(verified.tarballPath, join(directory, 'unpacked'), {
    expectedName: rootPkg.name,
    expectedVersion: rootPkg.version,
  });
  const owenboundTarballPlugin = {
    name: 'owenbound-verified-tarball',
    setup(buildApi) {
      buildApi.onResolve({ filter: /^@typicalday\/owenbound(?:\/.*)?$/ }, (args) => ({
        path: resolveTarballExport(args.path, exportsMap),
      }));
    },
  };
  const { metafile } = await build({
    entryPoints: [fileURLToPath(new URL('./recording-worker.mjs', import.meta.url))],
    outfile: join(directory, 'worker.mjs'),
    bundle: true,
    conditions: ['workerd', 'worker', 'browser'],
    format: 'esm',
    metafile: true,
    nodePaths: [join(repoRoot, 'node_modules')],
    platform: 'browser',
    plugins: [owenboundTarballPlugin],
    target: 'es2022',
    // Exercise exports from the verified retained tarball instead of workspace source or local dist/.
    tsconfigRaw: { compilerOptions: {} },
  });
  assertBundledFromTarball(Object.keys(metafile.inputs), {
    cwd: process.cwd(),
    repoRoot,
    packageRoot,
  });
  copyFileSync(new URL('../../examples/create-order/tests/order-cases.mjs', import.meta.url), join(directory, 'order-cases.mjs'));
  for (const fixture of ['probe.mjs', 'smoke.wd-test']) {
    copyFileSync(new URL(fixture, import.meta.url), join(directory, fixture));
  }
  console.log(`Verified tarball ${verified.filename} (SHA-256 ${verified.digest}).`);
  console.log(`Verifying HTTP examples and portable recording with workerd ${version}.`);
  execFileSync(workerd, ['test', 'smoke.wd-test', 'integration'], {
    cwd: directory,
    env: {},
    stdio: 'inherit',
    timeout: 30_000,
  });
} finally {
  rmSync(directory, { recursive: true, force: true });
}
