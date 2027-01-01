import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { buildStepDependencyReport } from '../tools/step-dependency-report.mjs';

const step = 'steps/rate/run.ts';
const helper = 'steps/rate/helper.ts';
const unrelated = 'steps/unrelated/run.ts';
const deps = { formatter: '1.0.0' };
const pkg = { name: 'report-fixture', dependencies: deps };
const inventory = { isolation: { steps: [{ path: step, private: [helper] }, { path: unrelated }] } };
const frozen = (name, version) => ({
  version,
  integrity: `sha512-${createHash('sha512').update(`${name}:${version}`).digest('base64')}`,
});

function lock(version) {
  return {
    lockfileVersion: 3,
    packages: {
      '': pkg,
      'node_modules/formatter': { ...frozen('formatter', '1.0.0'), dependencies: { decimal: '^1.0.0' } },
      'node_modules/formatter/node_modules/decimal': frozen('decimal', version),
      'node_modules/decimal': frozen('decimal', '9.0.0'),
    },
  };
}

function fixture(t, app = '') {
  const root = mkdtempSync(join(tmpdir(), 'owenbound-step-dependency-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const git = (...args) => execFileSync('git', [
    '-c', 'user.name=Report Owner', '-c', 'user.email=owner@example.test', '-c', 'commit.gpgSign=false', ...args,
  ], { cwd: root, encoding: 'utf8' }).trim();
  const write = (path, contents) => {
    const file = join(root, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, typeof contents === 'string' ? contents : JSON.stringify(contents));
  };
  const source = (path, contents) => write(join(app, path), contents);
  source('.owenbound-policy.json', inventory);
  source(step, "import { format } from './helper.js';\nexport const run = () => format('data');\n");
  source(helper, "import { format } from 'formatter';\n");
  source(unrelated, "import type { Formatter } from 'formatter';\n");
  write('package.json', pkg);
  write('package-lock.json', lock('1.0.0'));
  git('init', '--quiet', '--initial-branch=main');
  const commit = () => {
    git('add', '.');
    git('commit', '--quiet', '-m', 'Approve baseline');
    return git('rev-parse', 'HEAD');
  };
  return { root, write, source, commit };
}

test('attributes a nested npm change through the step-private source and ignores a type-only import', (t) => {
  const app = 'examples/orders/rates';
  const { root, write, commit } = fixture(t, app);
  const baseline = commit();
  write('package-lock.json', lock('1.1.0'));
  const result = buildStepDependencyReport(root, { baseline, changed: ['package-lock.json'], examples: true });
  assert.equal(result.available, true);
  assert.deepEqual(result.affectedSteps.map(({ path }) => path), [`${app}/${step}`]);
  const [entry] = result.affectedSteps;
  const chain = (version) => [
    `${app}/${step}`, `${app}/${helper}`, 'formatter@1.0.0',
    `decimal@${version} (node_modules/formatter/node_modules/decimal)`,
  ];
  assert.deepEqual(entry.before, [chain('1.0.0')]);
  assert.deepEqual(entry.after, [chain('1.1.0')]);
  assert.ok(result.limitations.some((line) => line.includes('shared workflow')));
});

test('finds installation roots independently for examples and retains unknown dependency comparisons', (t) => {
  const app = 'examples/rates';
  const { root, source, write, commit } = fixture(t, app);
  source('package.json', pkg);
  source('package-lock.json', lock('1.0.0'));
  const baseline = commit();
  write('package-lock.json', lock('1.1.0'));
  let result = buildStepDependencyReport(root, { baseline, changed: ['package-lock.json'], examples: true });
  assert.deepEqual(result.affectedSteps, []);
  source('package-lock.json', '{');
  result = buildStepDependencyReport(root, { baseline, changed: [`${app}/package-lock.json`], examples: true });
  assert.deepEqual(result.affectedSteps, []);
  assert.ok(result.limitations.includes(`Current: ${app}/package-lock.json: Invalid JSON`));
});

test('checks enclosing npm workspace ownership before trusting a nested lockfile', async (t) => {
  for (const [app, owned] of [['examples/packages/rates', true], ['examples/rates', false]]) {
    await t.test(app, (t) => {
      const { root, source, write, commit } = fixture(t, app);
      write('package.json', { ...pkg, workspaces: ['examples/packages/*'] });
      source('package.json', { ...pkg, name: 'rates' });
      source('package-lock.json', lock('1.0.0'));
      const baseline = commit();
      source('package-lock.json', lock('1.1.0'));
      const result = buildStepDependencyReport(root, {
        baseline, changed: [`${app}/package-lock.json`], examples: true,
      });
      assert.equal(result.available, true);
      assert.deepEqual(result.affectedSteps.map(({ path }) => path), owned ? [] : [`${app}/${step}`]);
      assert.equal(result.limitations.filter((line) => line.includes('Unsupported npm workspace resolution')).length,
        owned ? 2 : 0);
    });
  }
});

test('reports the step using a changed nested copy while preserving attribution in a large lockfile', (t) => {
  const { root, source, write, commit } = fixture(t);
  const manifest = { ...pkg, dependencies: { ...deps, decimal: '9.0.0' } };
  const writeLock = (version) => {
    const data = lock(version);
    data.packages[''] = manifest;
    write('package-lock.json', JSON.stringify(data) + ' '.repeat(1024 * 1024));
  };
  source(unrelated, "import { decimal } from 'decimal';\n");
  write('package.json', manifest);
  writeLock('1.0.0');
  const baseline = commit();
  writeLock('1.1.0');
  const result = buildStepDependencyReport(root, { baseline, changed: ['package-lock.json'] });
  assert.equal(result.available, true);
  assert.deepEqual(result.affectedSteps.map(({ path }) => path), [step]);
  assert.equal(result.affectedSteps[0].after[0].at(-1), 'decimal@1.1.0 (node_modules/formatter/node_modules/decimal)');
});

test('reports dynamic and undeclared runtime imports without treating the baseline trace as removed', (t) => {
  const { root, source, commit } = fixture(t);
  const baseline = commit();
  source(helper, "import { anything } from 'undeclared';\nexport const format = () => import('formatter');\n");
  const result = buildStepDependencyReport(root, { baseline, changed: [helper] });
  assert.deepEqual(result.affectedSteps, []);
  assert.ok(result.limitations.some((line) => line.includes('Unsupported dynamic load')));
  assert.ok(result.limitations.some((line) => line.includes('Undeclared runtime package undeclared')));
});

test('reports confirmed dependency changes alongside unsupported dynamic loads', (t) => {
  const { root, source, write, commit } = fixture(t);
  source(helper, "import { format } from 'formatter';\nexport const load = (name) => import(name);\n");
  const baseline = commit();
  write('package-lock.json', lock('1.1.0'));
  const result = buildStepDependencyReport(root, { baseline, changed: ['package-lock.json'] });
  const chain = (version) => [
    step, helper, 'formatter@1.0.0',
    `decimal@${version} (node_modules/formatter/node_modules/decimal)`,
  ];
  assert.deepEqual(result.affectedSteps, [{
    path: step,
    reasons: ['Runtime dependency changed for import "formatter"'],
    before: [chain('1.0.0')],
    after: [chain('1.1.0')],
  }]);
  for (const label of ['Baseline', 'Current']) {
    assert.ok(result.limitations.includes(
      `${label}: ${step} -> ${helper}: Unsupported dynamic load, import alias, or runtime re-export`,
    ));
  }
});

test('reports a moved transitive installation alongside an unsupported dynamic load', (t) => {
  const { root, source, write, commit } = fixture(t);
  source(helper, "import { format } from 'formatter';\nexport const load = (name) => import(name);\n");
  const hoisted = lock('1.0.0');
  delete hoisted.packages['node_modules/formatter/node_modules/decimal'];
  hoisted.packages['node_modules/decimal'] = frozen('decimal', '1.0.0');
  write('package-lock.json', hoisted);
  const baseline = commit();
  write('package-lock.json', lock('1.1.0'));

  const result = buildStepDependencyReport(root, { baseline, changed: ['package-lock.json'] });
  assert.deepEqual(result.affectedSteps.map(({ path }) => path), [step]);
  const [entry] = result.affectedSteps;
  assert.deepEqual(entry.before.map((chain) => chain.at(-1)), [
    'decimal@1.0.0 (node_modules/decimal)',
    'formatter@1.0.0 (node_modules/formatter)',
  ]);
  assert.deepEqual(entry.after.map((chain) => chain.at(-1)), [
    'formatter@1.0.0 (node_modules/formatter)',
    'decimal@1.1.0 (node_modules/formatter/node_modules/decimal)',
  ]);
  for (const label of ['Baseline', 'Current']) {
    assert.ok(result.limitations.includes(
      `${label}: ${step} -> ${helper}: Unsupported dynamic load, import alias, or runtime re-export`,
    ));
  }
});

test('warns about unchanged build resolution config when only a lockfile changes', (t) => {
  const app = 'examples/rates';
  const { root, source, write, commit } = fixture(t, app);
  source('vite.config.mjs', "export default { resolve: { alias: { formatter: './local.js' } } };\n");
  const baseline = commit();
  write('package-lock.json', lock('1.1.0'));
  const result = buildStepDependencyReport(root, { baseline, changed: ['package-lock.json'], examples: true });
  assert.equal(result.available, true);
  assert.deepEqual(result.affectedSteps, []);
  for (const label of ['Baseline', 'Current']) {
    assert.ok(result.limitations.includes(
      `${label}: ${app}/${step}: Unsupported build resolution in ${app}/vite.config.mjs`,
    ));
  }
});

test('rejects symlinked candidate implementation sources without reading their targets', (t) => {
  const { root, source, commit } = fixture(t);
  const baseline = commit();
  rmSync(join(root, helper));
  symlinkSync('run.ts', join(root, helper));
  source('tsconfig.json', '{ "compilerOptions": {} }');
  const result = buildStepDependencyReport(root, { baseline, changed: [helper] });
  assert.deepEqual(result.affectedSteps, []);
  assert.ok(result.limitations.some((line) => line.includes('Expected a regular, non-executable file')));
});

test('does not attribute a built-in import to a registry package with the same name', (t) => {
  const { root, source, write, commit } = fixture(t);
  source(helper, "import { Buffer } from 'buffer';\n");
  const manifest = { ...pkg, dependencies: { buffer: '*' } };
  const writeLock = (version) => write('package-lock.json', {
    lockfileVersion: 3,
    packages: { '': manifest, 'node_modules/buffer': frozen('buffer', version) },
  });
  write('package.json', manifest);
  writeLock('5.0.0');
  const baseline = commit();
  writeLock('6.0.0');
  const result = buildStepDependencyReport(root, { baseline, changed: ['package-lock.json'] });
  assert.deepEqual(result.affectedSteps, []);
  assert.ok(result.limitations.some((line) => line.includes('Node built-in buffer has no npm lockfile identity')));
});

test('supports trusted --app <root-rel> mapping for embedded apps while isolating sibling apps', (t) => {
  const app = 'apps/orders';
  const sibling = 'apps/billing';
  const { root, write, commit } = fixture(t, app);
  write(`${sibling}/.owenbound-policy.json`, inventory);
  write(`${sibling}/${step}`, "import { format } from './helper.js';\nexport const run = () => format('billing');\n");
  write(`${sibling}/${helper}`, "import { format } from 'formatter';\n");
  write(`${sibling}/${unrelated}`, "import type { Formatter } from 'formatter';\n");
  const baseline = commit();
  write('package-lock.json', lock('1.1.0'));

  const result = buildStepDependencyReport(root, { baseline, changed: ['package-lock.json'], app });
  assert.equal(result.available, true);
  assert.deepEqual(result.affectedSteps.map(({ path }) => path), [`${app}/${step}`]);
  assert.equal(
    result.affectedSteps[0].after[0].at(-1),
    'decimal@1.1.0 (node_modules/formatter/node_modules/decimal)',
  );
  assert.ok(!result.affectedSteps.some(({ path }) => path.startsWith(`${sibling}/`)));
});

test('rejects --app negative controls: parent traversal, symlinks, non-root checkout, missing base, hidden tracked paths, and escaping changed paths', (t) => {
  const app = 'apps/orders';
  const { root, write, commit } = fixture(t, app);
  const baseline = commit();
  write('package-lock.json', lock('1.1.0'));

  for (const invalidApp of [
    '../outside', 'apps/../orders', '/abs/orders', '.', './apps/orders',
    'apps/orders/', '.hidden/orders', 'apps/node_modules', 'apps/dist', '',
  ]) {
    const result = buildStepDependencyReport(root, { baseline, changed: ['package-lock.json'], app: invalidApp });
    assert.equal(result.available, false, `expected rejection for --app ${JSON.stringify(invalidApp)}`);
    assert.deepEqual(result.affectedSteps, []);
    assert.ok(result.limitations.some((line) => /Invalid --app path/u.test(line)), result.limitations.join('\n'));
  }

  const conflict = buildStepDependencyReport(root, {
    baseline, changed: ['package-lock.json'], examples: true, app,
  });
  assert.equal(conflict.available, false);
  assert.ok(conflict.limitations.some((line) => /Cannot combine --app with examples mode/u.test(line)));

  const nonRoot = buildStepDependencyReport(join(root, app), {
    baseline, changed: ['../package-lock.json'], app,
  });
  assert.equal(nonRoot.available, false);
  assert.ok(nonRoot.limitations.some((line) => /repository checkout root/u.test(line)));

  const missingBase = buildStepDependencyReport(root, {
    baseline: '0'.repeat(40), changed: ['package-lock.json'], app,
  });
  assert.equal(missingBase.available, false);
  assert.ok(missingBase.limitations.some((line) => /missing from the checkout/u.test(line)));

  const escapingChanged = buildStepDependencyReport(root, {
    baseline, changed: ['../outside/package-lock.json'], app,
  });
  assert.equal(escapingChanged.available, false);
  assert.ok(escapingChanged.limitations.some((line) => /escapes checkout root/u.test(line)));

  const symlinkApp = 'apps/linked-orders';
  symlinkSync('orders', join(root, symlinkApp));
  const symlinkResult = buildStepDependencyReport(root, {
    baseline, changed: ['package-lock.json'], app: symlinkApp,
  });
  assert.equal(symlinkResult.available, false);
  assert.ok(symlinkResult.limitations.some((line) => /Expected a real directory for --app path/u.test(line)));
  rmSync(join(root, symlinkApp));

  execFileSync('git', ['update-index', '--assume-unchanged', 'package.json'], { cwd: root });
  const hiddenResult = buildStepDependencyReport(root, { baseline, changed: ['package-lock.json'], app });
  assert.equal(hiddenResult.available, false);
  assert.ok(hiddenResult.limitations.some((line) => /hidden tracked paths/u.test(line)));
});

test('fails closed on pnpm lockfiles and workspaces without YAML parsing in standalone and --app modes', async (t) => {
  await t.test('standalone pnpm-lock.yaml with unparsed YAML content', (t) => {
    const { root, write, commit } = fixture(t);
    rmSync(join(root, 'package-lock.json'));
    write('pnpm-lock.yaml', 'lockfileVersion: "9.0"\n:not:valid:yaml: [\n');
    const baseline = commit();
    write('pnpm-lock.yaml', 'lockfileVersion: "9.0"\n:still:unparsed: [\n');

    const result = buildStepDependencyReport(root, { baseline, changed: ['pnpm-lock.yaml'] });
    assert.equal(result.available, true);
    assert.deepEqual(result.affectedSteps, []);
    assert.ok(result.limitations.some((line) => /pnpm-lock\.yaml: pnpm lockfile dependency attribution is unsupported/u.test(line)));
    assert.ok(result.limitations.some((line) => /Unsupported pnpm workspace or lockfile resolution in pnpm-lock\.yaml/u.test(line)));
  });

  await t.test('embedded --app inside root pnpm workspace without local npm lockfile', (t) => {
    const app = 'apps/orders';
    const { root, source, write, commit } = fixture(t, app);
    rmSync(join(root, 'package-lock.json'));
    write('pnpm-workspace.yaml', 'packages:\n  - apps/*\n');
    write('pnpm-lock.yaml', 'lockfileVersion: "9.0"\n');
    source('package.json', { name: 'orders', dependencies: deps });
    const baseline = commit();
    write('pnpm-lock.yaml', 'lockfileVersion: "9.0"\n# updated\n');

    const result = buildStepDependencyReport(root, { baseline, changed: ['pnpm-lock.yaml'], app });
    assert.equal(result.available, true);
    assert.deepEqual(result.affectedSteps, []);
    assert.ok(result.limitations.some((line) => /pnpm-lock\.yaml: pnpm lockfile dependency attribution is unsupported/u.test(line)));
    assert.ok(result.limitations.some((line) => /pnpm-workspace\.yaml: pnpm workspace or lockfile dependency attribution is unsupported/u.test(line)));
    assert.ok(result.limitations.some((line) => /Unsupported pnpm workspace or lockfile resolution in pnpm-/u.test(line)));
    assert.ok(!result.limitations.some((line) => /Missing installation manifest or lockfile/u.test(line)));
  });

  await t.test('enclosing pnpm-workspace.yaml refuses to trust a nested package-lock.json', (t) => {
    const app = 'apps/orders';
    const { root, source, write, commit } = fixture(t, app);
    write('pnpm-workspace.yaml', 'packages:\n  - apps/*\n');
    source('package.json', { ...pkg, name: 'orders' });
    source('package-lock.json', lock('1.0.0'));
    const baseline = commit();
    source('package-lock.json', lock('1.1.0'));

    const result = buildStepDependencyReport(root, {
      baseline, changed: [`${app}/package-lock.json`], app,
    });
    assert.equal(result.available, true);
    assert.deepEqual(result.affectedSteps, []);
    assert.ok(result.limitations.some((line) => /Unsupported pnpm workspace or lockfile resolution in pnpm-workspace\.yaml/u.test(line)));
  });

  await t.test('pnpm-workspace.yaml, .pnpmfile.cjs, package.json pnpm config, and symlinked pnpm-lock.yaml fail closed', (t) => {
    const app = 'apps/orders';
    const { root, source, write, commit } = fixture(t, app);
    source(step, 'export const run = () => "pure";\n');
    source(helper, 'export const format = (value: string) => value;\n');
    write('package.json', { ...pkg, packageManager: 'pnpm@9.12.0', pnpm: { overrides: { decimal: '1.1.0' } } });
    write('pnpm-workspace.yaml', 'packages:\n  - apps/*\n');
    write('.pnpmfile.cjs', 'module.exports = { hooks: {} };\n');
    write('pnpm-lock.yaml', 'lockfileVersion: "9.0"\n');
    const baseline = commit();
    rmSync(join(root, 'pnpm-lock.yaml'));
    symlinkSync('pnpm-workspace.yaml', join(root, 'pnpm-lock.yaml'));

    const result = buildStepDependencyReport(root, {
      baseline, changed: ['pnpm-workspace.yaml', '.pnpmfile.cjs', 'pnpm-lock.yaml'], app,
    });
    assert.equal(result.available, true);
    assert.deepEqual(result.affectedSteps, []);
    assert.ok(result.limitations.some((line) => /pnpm-workspace\.yaml: pnpm workspace configuration dependency attribution is unsupported/u.test(line)));
    assert.ok(result.limitations.some((line) => /\.pnpmfile\.cjs: pnpm workspace configuration dependency attribution is unsupported/u.test(line)));
    assert.ok(result.limitations.some((line) => /package\.json: pnpm package manager configuration is unsupported/u.test(line)));
    assert.ok(result.limitations.some((line) => /Expected a regular, non-executable file at pnpm-lock\.yaml/u.test(line)));
  });
});
