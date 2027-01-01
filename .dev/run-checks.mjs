import { execFileSync } from 'node:child_process';
import { appendFileSync, existsSync, globSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { discoverTests, fullSuites, planChecks, reportPlan, reportStepDependencies, runTests } from '../tools/check-selection.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const [command, ...args] = process.argv.slice(2);
const { values } = parseArgs({
  args,
  options: {
    base: { type: 'string' },
    full: { type: 'boolean' },
    plan: { type: 'boolean' },
    'retain-package': { type: 'string' },
    'defer-workerd': { type: 'boolean' },
  },
});
const runNpm = (npmArgs, env = process.env) => (
  process.env.npm_execpath
    ? execFileSync(process.execPath, [process.env.npm_execpath, ...npmArgs], { cwd: root, env, stdio: 'inherit' })
    : execFileSync('npm', npmArgs, { cwd: root, env, stdio: 'inherit' })
);
const npm = (...npmArgs) => runNpm(npmArgs);
const installedExample = 'examples/create-order/';
const orderWorkerSuites = new Set(['workflows/order/order.test.mjs', 'tests/http.test.mjs']
  .map((file) => installedExample + file));
const workerdSuite = 'examples/normalize-message/normalize-message.test.ts';
// These platform suites exercise the framework without importing application code.
const independentPlatformTests = new Set([
  'test/typed-declarations.test.ts', 'test/workflow.test.ts', 'test/verification.test.ts',
  'test/verification-receipts.test.ts', 'test/registry.test.ts', 'test/registry-impact.test.ts',
  'test/rollout.test.ts', 'test/dynamic.test.ts',
  '.dev/check-selection.test.mjs', '.dev/check-receipts.test.mjs', '.dev/receipt-store.test.mjs',
  '.dev/registry-cli.test.mjs',
  '.dev/pr-scope.test.mjs', '.dev/step-boundaries.test.mjs',
  '.dev/npm-dependency-tree.test.mjs', '.dev/step-dependency-report.test.mjs',
  'test/recording.test.ts', 'test/r2-recording.test.ts', '.dev/runtime-boundaries.test.mjs',
  '.dev/workerd/smoke.test.mjs', 'packages/inspect/test/inspector.test.mjs',
]);

try {
  const plan = planChecks(root, { base: values.base, full: values.full, examples: true });
  await reportStepDependencies(root, plan, { examples: true });
  npm('run', 'lint:isolation');
  const repositoryTests = ['test', '.dev', 'packages'].flatMap((directory) => discoverTests(root, directory));
  const tests = plan.mode === 'full'
    ? [...new Set([
      ...repositoryTests,
      ...discoverTests(root, 'examples'),
      ...globSync('examples/**/.owenbound-policy.json', { cwd: root, exclude: ['**/node_modules', '**/dist'] })
        .flatMap((manifest) => fullSuites(root, manifest)),
    ])].sort()
    : plan.selected.map(({ file }) => file);
  const verifiesOrder = tests.some((file) => orderWorkerSuites.has(file));
  if (plan.mode === 'selective') {
    for (const file of repositoryTests) {
      const cliFixtureUnchanged = file === '.dev/step-dependency-cli.test.mjs' &&
        !plan.changed.some((path) => path.startsWith('examples/normalize-message/'));
      if (independentPlatformTests.has(file) || cliFixtureUnchanged) {
        plan.deferred.push(file);
      } else {
        tests.push(file);
        plan.selected.push({ file, reasons: ['Repository integration has no narrower verified scope'] });
      }
    }
  }
  reportPlan(plan, tests);
  if (!values.plan) {
    if (command === 'check') npm('run', 'typecheck');
    npm('run', 'build');
    runTests(root, tests);

    if (command === 'check') {
      const orderSuites = tests.filter((file) => file.startsWith(installedExample))
        .map((file) => file.slice(installedExample.length));
      const packageSelection = plan.mode === 'full' ? []
        : orderSuites.length ? orderSuites.flatMap((file) => ['--suite', file]) : ['--smoke-only'];
      const runWorkerd = plan.mode === 'full' || verifiesOrder || tests.includes(workerdSuite);
      const needsTempPackageDir = runWorkerd && !values['defer-workerd'] && !values['retain-package'];
      const tempPackageRoot = needsTempPackageDir ? mkdtempSync(join(tmpdir(), 'owenbound-checked-package-')) : undefined;
      const packageDir = values['retain-package'] ?? (tempPackageRoot ? join(tempPackageRoot, 'package') : undefined);
      const retain = packageDir ? ['--retain', packageDir] : [];
      try {
        // Reuse the dist/ output produced by the build step immediately above instead of rebuilding in prepack.
        runNpm(['run', 'check:package', '--', ...retain, ...packageSelection], {
          ...process.env,
          OWENBOUND_SKIP_PREPACK: '1',
        });

        if (values['defer-workerd'] && process.env.GITHUB_OUTPUT) {
          appendFileSync(process.env.GITHUB_OUTPUT, `mode=${plan.mode}\nworkerd=${runWorkerd}\n`);
        }
        if (runWorkerd && !values['defer-workerd']) {
          if (!existsSync(new URL('./workerd/node_modules/.bin/workerd', import.meta.url))) {
            npm('--prefix', '.dev/workerd', 'ci', '--ignore-scripts');
          }
          runNpm(['--prefix', '.dev/workerd', 'test', '--', '--package-dir', packageDir], {
            ...process.env,
            OWENBOUND_PACKAGE_DIR: packageDir,
          });
        }
      } finally {
        if (tempPackageRoot) rmSync(tempPackageRoot, { recursive: true, force: true });
      }
    }
  }
} catch (error) {
  if (error.status === undefined) console.error(error.message);
  process.exitCode = error.status || 1;
}
