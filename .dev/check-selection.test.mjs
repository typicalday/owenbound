import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import * as checkSelection from '../tools/check-selection.mjs';
import { changedPaths, planChecks, verificationPlanSchema } from '../tools/check-selection.mjs';

const checkCli = fileURLToPath(new URL('../tools/check.mjs', import.meta.url));
const normalizeExample = new URL('../examples/normalize-message/', import.meta.url);
const createOrderExample = new URL('../examples/create-order/', import.meta.url);

const app = 'examples/orders';
const step = (id) => `steps/step-${id}/run.ts`;
const unit = (id) => `steps/step-${id}/run.test.ts`;
const owner = (id) => ({ path: step(id), unit: [unit(id)] });
const workflows = [
  { path: 'primary.ts', steps: [1, 2, 3, 4, 5].map(step), acceptance: ['primary.test.ts'] },
  { path: 'secondary.ts', steps: [2, 3, 6].map(step), acceptance: ['secondary.test.ts'] },
];

function checkout(t) {
  const root = mkdtempSync(join(tmpdir(), 'owenbound-check-selection-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const git = (...args) => execFileSync('git', [
    '-c', 'user.name=Example Owner', '-c', 'user.email=owner@example.test', '-c', 'commit.gpgSign=false', ...args,
  ], { cwd: root, encoding: 'utf8' }).trim();
  const write = (file, source = '// candidate change\n') => {
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(join(root, file), source);
  };
  const edit = (file, source) => write(`${app}/${file}`, source);
  const enroll = (registeredWorkflows = workflows) => edit('.owenbound-policy.json', JSON.stringify({
    isolation: { steps: [1, 2, 3, 4, 5, 6].map(owner), workflows: registeredWorkflows },
  }));
  git('init', '--quiet', '--initial-branch=main');
  for (const id of [1, 2, 3, 4, 5, 6]) {
    edit(step(id), '// approved source\n');
    edit(unit(id), '// approved unit suite\n');
  }
  for (const { path, acceptance: [suite] } of workflows) {
    edit(path, '// approved workflow\n');
    edit(suite, '// approved acceptance suite\n');
  }
  enroll();
  git('add', '.');
  git('commit', '--quiet', '-m', 'Approve ownership and suites');
  const base = git('rev-parse', 'HEAD');
  git('switch', '--quiet', '-c', 'change');
  const plan = (options) => planChecks(root, { examples: true, ...options });
  return { root, base, git, write, edit, enroll, plan };
}

const suiteFiles = (result) => result.selected.map(({ file }) => file.slice(app.length + 1));

test('steps 3 and 5 select their units and both consuming workflows, including an independent branch', (t) => {
  const fixture = checkout(t);
  fixture.edit(step(3));
  fixture.git('add', '.');
  fixture.git('commit', '--quiet', '-m', 'Change reusable step three');
  fixture.edit(step(5));
  const result = fixture.plan();
  assert.equal(result.mode, 'selective');
  assert.equal(result.baseline, fixture.base);
  assert.deepEqual(suiteFiles(result), ['primary.test.ts', 'secondary.test.ts', unit(3), unit(5)]);
  assert.deepEqual(result.deferred, [1, 2, 4, 6].map((id) => `${app}/${unit(id)}`));
  assert.deepEqual(result.selected[0].reasons, [
    `Workflow schedules changed step ${app}/${step(3)}`,
    `Workflow schedules changed step ${app}/${step(5)}`,
  ]);
  assert.deepEqual(suiteFiles(fixture.plan({ base: 'HEAD' })), ['primary.test.ts', unit(5)]);
});

test('a workflow edit selects its acceptance alone, and mixed changes add relevant step suites', (t) => {
  const fixture = checkout(t);
  fixture.edit('secondary.ts');
  assert.deepEqual(suiteFiles(fixture.plan()), ['secondary.test.ts']);
  fixture.edit(step(5));
  assert.deepEqual(suiteFiles(fixture.plan()), ['primary.test.ts', 'secondary.test.ts', unit(5)]);
});

test('enrolled test edits select that suite, and informational documentation defers all suites', (t) => {
  const fixture = checkout(t);
  fixture.write('docs/runbook.md');
  fixture.edit('README.md');
  const docs = fixture.plan();
  assert.equal(docs.mode, 'selective');
  assert.equal(docs.selected.length, 0);
  assert.equal(docs.deferred.length, 8);
  fixture.edit(unit(3));
  assert.deepEqual(suiteFiles(fixture.plan()), [unit(3)]);
});

test('renames, deletions, untracked files, and platform changes are never classified as isolated edits', (t) => {
  const { root, base, edit, write, plan } = checkout(t);
  renameSync(join(root, app, step(3)), join(root, app, 'steps/renamed.ts'));
  rmSync(join(root, app, step(5)));
  edit('another-test.ts');
  write('src/runtime.ts');
  assert.deepEqual(changedPaths(root, base), [
    `${app}/another-test.ts`, `${app}/steps/renamed.ts`, `${app}/${step(3)}`, `${app}/${step(5)}`, 'src/runtime.ts',
  ]);
  assert.equal(plan().mode, 'full');
});

test('changed inventory and unenrolled suites broaden verification', (t) => {
  const fixture = checkout(t);
  fixture.enroll(workflows.slice(0, 1));
  assert.equal(fixture.plan().mode, 'full');
  fixture.git('restore', '.');
  fixture.edit('unknown.test.ts');
  const result = fixture.plan();
  assert.equal(result.mode, 'full');
  assert.match(result.reasons[0], /Unenrolled suites/u);
});

test('missing baselines and explicit full verification never defer suites', (t) => {
  const fixture = checkout(t);
  assert.equal(fixture.plan({ base: 'missing-revision' }).mode, 'full');
  assert.equal(fixture.plan({ full: true }).mode, 'full');
  assert.deepEqual(fixture.plan({ full: true }).deferred, []);
});

test('an installed command can classify files in a nested checkout and detects changes outside the app', (t) => {
  const fixture = checkout(t);
  fixture.edit(step(5));
  const root = join(fixture.root, app);
  const result = planChecks(root);
  assert.equal(result.mode, 'selective');
  assert.deepEqual(result.selected.map(({ file }) => file), ['primary.test.ts', unit(5)]);
  fixture.write('package-lock.json', '{}');
  assert.equal(planChecks(root).mode, 'full');
});

test('the repository selects order host integration for order workflow and HTTP suite changes', (t) => {
  const fixture = checkout(t);
  const order = 'examples/create-order';
  const orderStep = 'steps/order/run.ts';
  const acceptance = 'workflows/order/order.test.mjs';
  const orderUnit = 'steps/order/run.test.ts';
  const orderWorkflow = 'workflows/order/workflow.ts';
  const hostSuites = ['tests/cli.test.mjs', 'tests/http.test.mjs', 'tests/recording.test.mjs'];
  const deliveryWorkflow = 'workflows/delivery/workflow.ts';
  const deliverySuite = 'workflows/delivery/delivery.test.mjs';
  for (const file of [orderStep, orderUnit, orderWorkflow, acceptance, deliveryWorkflow, deliverySuite, ...hostSuites]) {
    fixture.write(`${order}/${file}`);
  }
  fixture.write(`${order}/.owenbound-policy.json`, JSON.stringify({
    isolation: {
      steps: [{ path: orderStep, unit: [orderUnit] }],
      workflows: [
        { path: orderWorkflow, steps: [orderStep], acceptance: [acceptance], integration: hostSuites },
        { path: deliveryWorkflow, steps: [orderStep], acceptance: [deliverySuite], integration: [] },
      ],
    },
  }));
  const inspectorSuite = 'packages/inspect/test/inspector.test.mjs';
  fixture.write(inspectorSuite);
  for (const file of ['.dev/run-checks.mjs', 'tools/check-selection.mjs', 'tools/step-scope.mjs']) {
    fixture.write(file, readFileSync(new URL(`../${file}`, import.meta.url), 'utf8'));
  }
  // Observe the repository runner's package invocation without building or installing the synthetic project.
  fixture.write('npm-fixture.mjs', 'console.log(JSON.stringify(process.argv.slice(2)));');
  fixture.git('add', '.');
  fixture.git('commit', '--quiet', '-m', 'Approve repository test fixtures');
  const baseline = fixture.git('rev-parse', 'HEAD');

  function check(...args) {
    const summary = join(fixture.root, 'check-output.txt');
    const stdout = execFileSync(process.execPath, [
      '.dev/run-checks.mjs', 'check', '--base', baseline, '--defer-workerd', ...args,
    ], {
      cwd: fixture.root, encoding: 'utf8',
      env: { ...process.env, npm_execpath: join(fixture.root, 'npm-fixture.mjs'), GITHUB_OUTPUT: summary },
    });
    const workerd = readFileSync(summary, 'utf8');
    rmSync(summary);
    return { stdout, workerd };
  }
  function assertSelection(result, { mode, worker, host, packageArgs }) {
    assert.ok(result.stdout.includes(`Verification mode: ${mode}`));
    assert.equal(result.workerd, `mode=${mode}
workerd=${worker}
`);
    for (const file of hostSuites) {
      const selected = host === true || host === file;
      assert.ok(result.stdout.includes(selected ? `Run ${order}/${file} —` : `Defer ${order}/${file}`));
    }
    assert.ok(result.stdout.includes(mode === 'full' ? `Run ${inspectorSuite} —` : `Defer ${inspectorSuite}`));
    assert.ok(result.stdout.includes(JSON.stringify(['run', 'check:package', '--', ...packageArgs])));
  }

  fixture.edit(step(3));
  assertSelection(check(), { mode: 'selective', worker: false, host: false, packageArgs: ['--smoke-only'] });
  fixture.git('restore', '.');
  fixture.write(`${order}/${deliveryWorkflow}`, '// changed delivery workflow\n');
  assertSelection(check(), { mode: 'selective', worker: false, host: false, packageArgs: ['--suite', deliverySuite] });
  fixture.git('restore', '.');
  fixture.write(`${order}/${orderWorkflow}`, '// changed order workflow\n');
  assertSelection(check(), {
    mode: 'selective', worker: true, host: true,
    packageArgs: [...hostSuites, acceptance].flatMap((file) => ['--suite', file]),
  });
  fixture.git('restore', '.');
  const httpSuite = 'tests/http.test.mjs';
  fixture.write(`${order}/${httpSuite}`, '// changed HTTP suite\n');
  assertSelection(check(), { mode: 'selective', worker: true, host: httpSuite, packageArgs: ['--suite', httpSuite] });
  fixture.git('restore', '.');
  fixture.write(`${order}/${orderUnit}`, '// changed unit suite\n');
  assertSelection(check(), { mode: 'selective', worker: false, host: false, packageArgs: ['--suite', orderUnit] });
  assertSelection(check('--full'), { mode: 'full', worker: true, host: true, packageArgs: [] });
  for (const file of ['package-lock.json', 'unknown.mjs']) {
    fixture.write(file, '{}');
    assertSelection(check(), { mode: 'full', worker: true, host: true, packageArgs: [] });
    rmSync(join(fixture.root, file));
  }
});

function appCheckout(t, sourceUrl = normalizeExample) {
  const root = mkdtempSync(join(tmpdir(), 'owenbound-check-cli-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  cpSync(sourceUrl, root, {
    recursive: true,
    filter: (path) => !path.endsWith('/node_modules') && !path.endsWith('/dist') && !path.endsWith('/.git'),
  });
  const git = (...args) => execFileSync('git', [
    '-c', 'user.name=Fixture Owner', '-c', 'user.email=owner@example.test', '-c', 'commit.gpgSign=false', ...args,
  ], { cwd: root, encoding: 'utf8' }).trim();
  const write = (file, source) => {
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(join(root, file), source);
  };
  const read = (file) => readFileSync(join(root, file), 'utf8');
  git('init', '--quiet', '--initial-branch=main');
  git('add', '.');
  git('commit', '--quiet', '-m', 'Approve application baseline');
  const base = git('rev-parse', 'HEAD');
  const runCli = (...args) => spawnSync(process.execPath, [checkCli, ...args], { cwd: root, encoding: 'utf8' });
  const runPlanJson = (...args) => {
    const result = runCli('--plan', '--json', ...args);
    assert.equal(result.stderr, '', `unexpected stderr: ${result.stderr}`);
    const document = JSON.parse(result.stdout);
    return { status: result.status, document };
  };
  return { root, base, git, write, read, runCli, runPlanJson };
}

test('tools/check-selection.mjs preserves all public exports and planChecks keys', (t) => {
  for (const name of [
    'git', 'checkBaseline', 'gitCheckout', 'changedPaths', 'planChecks',
    'discoverTests', 'fullSuites', 'reportPlan', 'reportStepDependencies', 'runTests',
  ]) {
    assert.equal(typeof checkSelection[name], 'function', `missing export ${name}`);
  }
  assert.equal(verificationPlanSchema, 'owenbound.verification-plan.v1');

  const fixture = checkout(t);
  fixture.edit(step(3));
  const selective = fixture.plan();
  assert.deepEqual(Object.keys(selective).sort(), ['baseline', 'changed', 'deferred', 'mode', 'reasons', 'selected']);
  assert.deepEqual(Object.keys(selective.selected[0]).sort(), ['file', 'reasons']);

  const full = fixture.plan({ full: true });
  assert.deepEqual(Object.keys(full).sort(), ['baseline', 'changed', 'deferred', 'mode', 'reasons', 'selected']);
});

test('--plan --json emits owenbound.verification-plan.v1 for clean, selective, full, and human modes', (t) => {
  const appFixture = appCheckout(t, createOrderExample);
  const clean = appFixture.runPlanJson('--base', appFixture.base);
  assert.equal(clean.status, 0);
  assert.equal(clean.document.schema, 'owenbound.verification-plan.v1');
  assert.equal(clean.document.mode, 'selective');
  assert.deepEqual(clean.document.baseline, { requested: appFixture.base, commit: appFixture.base });
  assert.equal(clean.document.candidate.head, appFixture.base);
  assert.equal(clean.document.candidate.dirty, false);
  assert.match(clean.document.candidate.statusDigest, /^sha256:[0-9a-f]{64}$/u);
  assert.equal(clean.document.candidate.untrackedCount, 0);
  assert.equal(clean.document.lint.status, 'passed');
  assert.deepEqual(clean.document.lint.findings, []);
  assert.deepEqual(clean.document.dependencyReport, {
    triggered: false, triggers: [], available: false, affectedSteps: [], limitations: [],
  });
  assert.deepEqual(clean.document.changed, []);
  assert.deepEqual(clean.document.selected, []);
  assert.ok(clean.document.deferred.length > 0);
  assert.equal(clean.document.coverage.scope, 'selective');
  assert.equal(clean.document.coverage.complete, true);
  assert.equal(clean.document.coverage.enrolledSuites, clean.document.deferred.length);
  assert.equal(clean.document.coverage.selectedSuites, 0);
  assert.equal(clean.document.coverage.deferredSuites, clean.document.deferred.length);
  assert.deepEqual(clean.document.coverage.limitations, []);
  assert.deepEqual(clean.document.fallbackReasons, []);

  const baseRate = 'domains/delivery/steps/calculate-base-rate/run.ts';
  const originalBaseRate = appFixture.read(baseRate);
  appFixture.write(baseRate, `// edit 1\n${originalBaseRate}`);
  const editOne = appFixture.runPlanJson('--base', appFixture.base);
  assert.equal(editOne.status, 0);
  assert.equal(editOne.document.mode, 'selective');
  assert.equal(editOne.document.candidate.dirty, true);
  assert.equal(editOne.document.candidate.untrackedCount, 0);
  assert.notEqual(editOne.document.candidate.statusDigest, clean.document.candidate.statusDigest);
  assert.deepEqual(editOne.document.changed, [baseRate]);
  const unitSelection = editOne.document.selected.find(
    ({ file }) => file === 'domains/delivery/steps/calculate-base-rate/run.test.ts',
  );
  assert.deepEqual(unitSelection?.reasonCodes, ['step-implementation-changed']);
  const workflowSelection = editOne.document.selected.find(
    ({ file }) => file === 'workflows/order/order.test.mjs',
  );
  assert.deepEqual(workflowSelection?.reasonCodes, ['workflow-schedules-changed-step']);
  assert.ok(editOne.document.deferred.includes('workflows/order/steps/price-order/run.test.ts'));
  assert.equal(
    editOne.document.coverage.enrolledSuites,
    editOne.document.selected.length + editOne.document.deferred.length,
  );
  assert.equal(editOne.document.coverage.complete, true);

  appFixture.write(baseRate, `// edit 2\n${originalBaseRate}`);
  const editTwo = appFixture.runPlanJson('--base', appFixture.base);
  assert.notEqual(editTwo.document.candidate.statusDigest, editOne.document.candidate.statusDigest);

  // Human CLI mode preserves exact text reporting and exit code.
  const human = appFixture.runCli('--plan', '--base', appFixture.base);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /Owenbound application isolation passed\./u);
  assert.match(human.stdout, /^Verification mode: selective$/mu);
  assert.match(human.stdout, /^Run domains\/delivery\/steps\/calculate-base-rate\/run\.test\.ts —/mu);
  assert.match(human.stdout, /^Defer workflows\/order\/steps\/price-order\/run\.test\.ts$/mu);

  // Workflow source and registered test edits emit their respective reasonCodes.
  appFixture.git('restore', '.');
  const deliveryWorkflow = 'workflows/delivery-check/workflow.ts';
  const priceUnit = 'workflows/order/steps/price-order/run.test.ts';
  appFixture.write(deliveryWorkflow, `// workflow edit\n${appFixture.read(deliveryWorkflow)}`);
  appFixture.write(priceUnit, `// test edit\n${appFixture.read(priceUnit)}`);
  const mixed = appFixture.runPlanJson('--base', appFixture.base);
  assert.equal(mixed.status, 0);
  assert.equal(mixed.document.mode, 'selective');
  assert.deepEqual(
    mixed.document.selected.find(({ file }) => file === 'workflows/delivery-check/delivery-check.test.ts')?.reasonCodes,
    ['workflow-source-changed'],
  );
  assert.deepEqual(
    mixed.document.selected.find(({ file }) => file === priceUnit)?.reasonCodes,
    ['registered-test-changed'],
  );

  // Explicit --full populates all suites with full-verification + explicit-full reasonCodes.
  const explicitFull = appFixture.runPlanJson('--base', appFixture.base, '--full');
  assert.equal(explicitFull.status, 0);
  assert.equal(explicitFull.document.mode, 'full');
  assert.deepEqual(explicitFull.document.deferred, []);
  assert.equal(explicitFull.document.selected.length, explicitFull.document.coverage.enrolledSuites);
  assert.deepEqual(explicitFull.document.fallbackReasons, [
    { code: 'explicit-full', message: 'Full verification explicitly requested' },
  ]);
  for (const entry of explicitFull.document.selected) {
    assert.deepEqual(entry.reasonCodes, ['full-verification', 'explicit-full']);
  }
  assert.equal(explicitFull.document.coverage.complete, true);
});

test('negative control: bare --json without --plan is rejected with exit 1 and empty stdout', (t) => {
  const appFixture = appCheckout(t);
  for (const args of [['--json'], ['--json', '--full'], ['--json', '--base', appFixture.base]]) {
    const result = appFixture.runCli(...args);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /--json requires --plan/u);
  }
});

test('negative control: lint failures emit valid owenbound.verification-plan.v1 JSON with exit 1', (t) => {
  const appFixture = appCheckout(t);
  const handler = 'steps/normalize-message/run.ts';
  const originalHandler = appFixture.read(handler);

  // 1. Forbidden ambient capability in step implementation.
  appFixture.write(handler, originalHandler.replace('return {', 'void fetch("https://example.test/");\n  return {'));
  const ambientFail = appFixture.runPlanJson('--base', appFixture.base);
  assert.equal(ambientFail.status, 1);
  assert.equal(ambientFail.document.schema, 'owenbound.verification-plan.v1');
  assert.equal(ambientFail.document.lint.status, 'failed');
  assert.ok(ambientFail.document.lint.findings.some((finding) => /ambient name fetch/u.test(finding)));
  assert.equal(ambientFail.document.coverage.complete, false);
  assert.ok(ambientFail.document.coverage.limitations.includes('Application isolation lint failed'));
  assert.ok(ambientFail.document.selected.length > 0);

  // 2. Malformed .owenbound-policy.json still produces valid JSON with exit 1.
  appFixture.git('restore', '.');
  appFixture.write('.owenbound-policy.json', '{');
  const malformedPolicy = appFixture.runPlanJson('--base', appFixture.base);
  assert.equal(malformedPolicy.status, 1);
  assert.equal(malformedPolicy.document.schema, 'owenbound.verification-plan.v1');
  assert.equal(malformedPolicy.document.mode, 'full');
  assert.equal(malformedPolicy.document.lint.status, 'failed');
  assert.ok(malformedPolicy.document.lint.findings.length > 0);
  assert.equal(malformedPolicy.document.coverage.complete, false);
  assert.equal(malformedPolicy.document.coverage.enrolledSuites, null);

  // 3. Lockfile change combined with forbidden external import still includes dependencyReport and lint findings.
  appFixture.git('restore', '.');
  const helper = 'steps/normalize-message/text.ts';
  const deps = { formatter: '1.0.0' };
  const locked = (name, version) => ({
    version,
    integrity: `sha512-${createHash('sha512').update(`${name}@${version}`).digest('base64')}`,
  });
  const writeLock = (version) => appFixture.write('package-lock.json', JSON.stringify({
    name: 'lint-fail-lock-fixture',
    lockfileVersion: 3,
    packages: {
      '': { name: 'lint-fail-lock-fixture', dependencies: deps },
      'node_modules/formatter': locked('formatter', version),
    },
  }));
  const inventory = JSON.parse(appFixture.read('.owenbound-policy.json'));
  inventory.isolation.steps[0].private = [helper];
  appFixture.write('.owenbound-policy.json', JSON.stringify(inventory));
  appFixture.write('package.json', JSON.stringify({ name: 'lint-fail-lock-fixture', private: true, type: 'module', dependencies: deps }));
  appFixture.write(handler, `import { format } from './text.ts';\n${originalHandler.replace("words.join(' ')", "format(words.join(' '))")}`);
  appFixture.write(helper, "import { formatText } from 'formatter';\nexport const format = (text: string) => formatText(text);\n");
  writeLock('1.0.0');
  appFixture.git('add', '.');
  appFixture.git('commit', '--quiet', '-m', 'Baseline with external import');
  const lockBase = appFixture.git('rev-parse', 'HEAD');
  writeLock('1.1.0');

  const lockLintFail = appFixture.runPlanJson('--base', lockBase);
  assert.equal(lockLintFail.status, 1);
  assert.equal(lockLintFail.document.mode, 'full');
  assert.equal(lockLintFail.document.lint.status, 'failed');
  assert.ok(lockLintFail.document.lint.findings.some((finding) => /Import only approved modules for private: formatter/u.test(finding)));
  assert.equal(lockLintFail.document.dependencyReport.triggered, true);
  assert.deepEqual(lockLintFail.document.dependencyReport.triggers, ['package-lock.json']);
  assert.equal(lockLintFail.document.dependencyReport.available, true);
  assert.deepEqual(lockLintFail.document.dependencyReport.affectedSteps.map(({ path }) => path), [handler]);
  assert.equal(lockLintFail.document.fallbackReasons[0]?.code, 'npm-lockfile-changed');
});

test('pnpm lockfile and workspace triggers fail closed without custom YAML parsing', (t) => {
  const appFixture = appCheckout(t);
  // Commit valid-looking pnpm files in baseline; ordinary step edits must remain selective.
  appFixture.write('pnpm-lock.yaml', "lockfileVersion: '9.0'\n");
  appFixture.write('pnpm-workspace.yaml', "packages:\n  - 'packages/*'\n");
  appFixture.git('add', '.');
  appFixture.git('commit', '--quiet', '-m', 'Add baseline pnpm files');
  const pnpmBase = appFixture.git('rev-parse', 'HEAD');

  const handler = 'steps/normalize-message/run.ts';
  const originalHandler = appFixture.read(handler);
  appFixture.write(handler, `// selective edit under pnpm\n${originalHandler}`);
  const selectiveUnderPnpm = appFixture.runPlanJson('--base', pnpmBase);
  assert.equal(selectiveUnderPnpm.status, 0);
  assert.equal(selectiveUnderPnpm.document.mode, 'selective');
  assert.equal(selectiveUnderPnpm.document.dependencyReport.triggered, false);
  assert.equal(selectiveUnderPnpm.document.coverage.complete, true);

  // Modifying pnpm-lock.yaml (even with non-YAML garbage) fails closed to full verification.
  appFixture.git('restore', '.');
  appFixture.write('pnpm-lock.yaml', ':::not valid yaml[[[\n');
  const lockJson = appFixture.runPlanJson('--base', pnpmBase);
  assert.equal(lockJson.status, 0);
  assert.equal(lockJson.document.mode, 'full');
  assert.deepEqual(lockJson.document.deferred, []);
  assert.deepEqual(lockJson.document.fallbackReasons, [
    { code: 'pnpm-lockfile-changed', message: 'Changed path requires the full suite: pnpm-lock.yaml' },
  ]);
  assert.equal(lockJson.document.dependencyReport.triggered, true);
  assert.deepEqual(lockJson.document.dependencyReport.triggers, ['pnpm-lock.yaml']);
  assert.equal(lockJson.document.dependencyReport.available, false);
  assert.ok(lockJson.document.dependencyReport.limitations.some((line) => /pnpm lockfile/u.test(line)));
  assert.equal(lockJson.document.coverage.complete, false);
  const lockHuman = appFixture.runCli('--plan', '--base', pnpmBase);
  assert.equal(lockHuman.status, 0, lockHuman.stderr);
  assert.match(lockHuman.stdout, /Step dependency report \(advisory\)/u);
  assert.match(lockHuman.stdout, /Coverage: pnpm-lock\.yaml: pnpm lockfile/u);
  assert.match(lockHuman.stdout, /Lockfile changes require full verification\./u);
  assert.match(lockHuman.stdout, /^Verification mode: full$/mu);

  // Modifying pnpm-workspace.yaml fails closed to full verification.
  appFixture.git('restore', '.');
  appFixture.write('pnpm-workspace.yaml', ':::invalid yaml{{{\n');
  const workspaceJson = appFixture.runPlanJson('--base', pnpmBase);
  assert.equal(workspaceJson.status, 0);
  assert.equal(workspaceJson.document.mode, 'full');
  assert.deepEqual(workspaceJson.document.deferred, []);
  assert.deepEqual(workspaceJson.document.fallbackReasons, [
    { code: 'pnpm-workspace-changed', message: 'Changed path requires the full suite: pnpm-workspace.yaml' },
  ]);
  assert.equal(workspaceJson.document.dependencyReport.triggered, true);
  assert.deepEqual(workspaceJson.document.dependencyReport.triggers, ['pnpm-workspace.yaml']);
  assert.equal(workspaceJson.document.dependencyReport.available, false);
  assert.ok(workspaceJson.document.dependencyReport.limitations.some((line) => /pnpm workspace/u.test(line)));
  assert.equal(workspaceJson.document.coverage.complete, false);
  const workspaceHuman = appFixture.runCli('--plan', '--base', pnpmBase);
  assert.equal(workspaceHuman.status, 0, workspaceHuman.stderr);
  assert.match(workspaceHuman.stdout, /Coverage: pnpm-workspace\.yaml: pnpm workspace/u);
  assert.match(workspaceHuman.stdout, /Workspace changes require full verification\./u);

  // Nested app checkout also triggers full mode when parent workspace pnpm files change.
  const nested = checkout(t);
  const nestedRoot = join(nested.root, app);
  nested.edit(step(5));
  assert.equal(planChecks(nestedRoot).mode, 'selective');
  nested.write('pnpm-lock.yaml', 'lockfileVersion: 9.0\n');
  assert.equal(planChecks(nestedRoot).mode, 'full');
  rmSync(join(nested.root, 'pnpm-lock.yaml'));
  nested.write('pnpm-workspace.yaml', 'packages:\n  - examples/*\n');
  assert.equal(planChecks(nestedRoot).mode, 'full');
});

test('negative control: missing baseline emits valid full-mode JSON with candidate state and coverage limitation', (t) => {
  const appFixture = appCheckout(t);
  const missing = appFixture.runPlanJson('--base', 'missing-revision');
  assert.equal(missing.status, 0);
  assert.equal(missing.document.schema, 'owenbound.verification-plan.v1');
  assert.equal(missing.document.mode, 'full');
  assert.deepEqual(missing.document.baseline, { requested: 'missing-revision', commit: null });
  assert.equal(missing.document.changed, null);
  assert.equal(missing.document.candidate.head, appFixture.base);
  assert.equal(missing.document.candidate.dirty, false);
  assert.match(missing.document.candidate.statusDigest, /^sha256:[0-9a-f]{64}$/u);
  assert.equal(missing.document.candidate.untrackedCount, 0);
  assert.equal(missing.document.fallbackReasons[0]?.code, 'baseline-unavailable');
  assert.equal(missing.document.coverage.complete, false);
  assert.ok(missing.document.coverage.limitations.includes('Baseline comparison is unavailable'));
  assert.deepEqual(missing.document.deferred, []);
  assert.ok(missing.document.selected.length > 0);
  for (const entry of missing.document.selected) {
    assert.deepEqual(entry.reasonCodes, ['full-verification', 'baseline-unavailable']);
  }
});

test('negative control: symlinks fail closed across steps, docs, and policy manifests without following targets', (t) => {
  const appFixture = appCheckout(t);

  // 1. Dangling symlink under docs/ must not be skipped as informational markdown or crash hashing.
  mkdirSync(join(appFixture.root, 'docs'), { recursive: true });
  symlinkSync('/nonexistent/owenbound-symlink-target', join(appFixture.root, 'docs/notes.md'));
  const docLink = appFixture.runPlanJson('--base', appFixture.base);
  assert.equal(docLink.document.schema, 'owenbound.verification-plan.v1');
  assert.equal(docLink.document.mode, 'full');
  assert.equal(docLink.document.fallbackReasons[0]?.code, 'doc-file-changed-type');
  assert.equal(docLink.document.candidate.dirty, true);
  assert.equal(docLink.document.candidate.untrackedCount, 1);
  assert.match(docLink.document.candidate.statusDigest, /^sha256:[0-9a-f]{64}$/u);
  rmSync(join(appFixture.root, 'docs'), { recursive: true, force: true });

  // 2. Enrolled step replaced with a symlink triggers full mode and lint failure (exit 1, valid JSON).
  const handler = 'steps/normalize-message/run.ts';
  rmSync(join(appFixture.root, handler));
  symlinkSync('contract.ts', join(appFixture.root, handler));
  const stepLink = appFixture.runPlanJson('--base', appFixture.base);
  assert.equal(stepLink.status, 1);
  assert.equal(stepLink.document.mode, 'full');
  assert.equal(stepLink.document.fallbackReasons[0]?.code, 'enrolled-file-changed-type');
  assert.equal(stepLink.document.lint.status, 'failed');
  assert.equal(stepLink.document.candidate.dirty, true);
  appFixture.git('restore', '.');

  // 3. Symlinked .owenbound-policy.json still emits valid JSON with exit 1.
  appFixture.write('alt-policy.json', appFixture.read('.owenbound-policy.json'));
  rmSync(join(appFixture.root, '.owenbound-policy.json'));
  symlinkSync('alt-policy.json', join(appFixture.root, '.owenbound-policy.json'));
  const policyLink = appFixture.runPlanJson('--base', appFixture.base);
  assert.equal(policyLink.status, 1);
  assert.equal(policyLink.document.mode, 'full');
  assert.equal(policyLink.document.lint.status, 'failed');
  assert.equal(policyLink.document.coverage.complete, false);
});

test('negative control: hidden tracked paths and untracked/gitignored files fail closed and update candidate digest', (t) => {
  const appFixture = appCheckout(t);
  appFixture.write('.gitignore', 'ignored-secret.txt\n');
  appFixture.git('add', '.gitignore');
  appFixture.git('commit', '--quiet', '-m', 'Add gitignore');
  const base = appFixture.git('rev-parse', 'HEAD');

  const clean = appFixture.runPlanJson('--base', base);
  assert.equal(clean.status, 0);
  assert.equal(clean.document.candidate.dirty, false);
  assert.equal(clean.document.candidate.untrackedCount, 0);

  // Trusted build output directories (node_modules, dist) do not dirty the candidate or count as untracked.
  appFixture.write('node_modules/pkg/index.js', 'export {};\n');
  appFixture.write('dist/output.js', 'export {};\n');
  const withBuildOutputs = appFixture.runPlanJson('--base', base);
  assert.equal(withBuildOutputs.status, 0);
  assert.equal(withBuildOutputs.document.mode, 'selective');
  assert.equal(withBuildOutputs.document.candidate.dirty, false);
  assert.equal(withBuildOutputs.document.candidate.untrackedCount, 0);
  assert.equal(withBuildOutputs.document.candidate.statusDigest, clean.document.candidate.statusDigest);

  // Hidden tracked path via assume-unchanged marks candidate dirty and forces full verification.
  const handler = 'steps/normalize-message/run.ts';
  appFixture.git('update-index', '--assume-unchanged', handler);
  const hidden = appFixture.runPlanJson('--base', base);
  assert.equal(hidden.status, 0);
  assert.equal(hidden.document.mode, 'full');
  assert.deepEqual(hidden.document.fallbackReasons, [
    { code: 'hidden-tracked-paths', message: 'The checkout has hidden tracked paths' },
  ]);
  assert.equal(hidden.document.candidate.dirty, true);
  assert.notEqual(hidden.document.candidate.statusDigest, clean.document.candidate.statusDigest);
  appFixture.git('update-index', '--no-assume-unchanged', handler);

  // Untracked files, including gitignored files, fail closed and update untrackedCount and statusDigest.
  appFixture.write('scratch.txt', 'first\n');
  appFixture.write('ignored-secret.txt', 'alpha\n');
  const untrackedOne = appFixture.runPlanJson('--base', base);
  assert.equal(untrackedOne.status, 0);
  assert.equal(untrackedOne.document.mode, 'full');
  assert.equal(untrackedOne.document.fallbackReasons[0]?.code, 'unclassified-path-changed');
  assert.equal(untrackedOne.document.candidate.dirty, true);
  assert.equal(untrackedOne.document.candidate.untrackedCount, 2);
  assert.ok(untrackedOne.document.changed.includes('scratch.txt'));
  assert.ok(untrackedOne.document.changed.includes('ignored-secret.txt'));
  assert.notEqual(untrackedOne.document.candidate.statusDigest, clean.document.candidate.statusDigest);

  appFixture.write('ignored-secret.txt', 'beta\n');
  const untrackedTwo = appFixture.runPlanJson('--base', base);
  assert.notEqual(untrackedTwo.document.candidate.statusDigest, untrackedOne.document.candidate.statusDigest);
});

test('--app <root-rel> scopes owenbound-check to a nested monorepo app and fails closed on out-of-app changes and unsafe --app paths', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'owenbound-check-app-scope-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const appRel = 'apps/normalize';
  cpSync(normalizeExample, join(root, appRel), {
    recursive: true,
    filter: (path) => !path.endsWith('/node_modules') && !path.endsWith('/dist') && !path.endsWith('/.git'),
  });
  mkdirSync(join(root, 'apps/other'), { recursive: true });
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'monorepo-root', private: true, type: 'module' }, null, 2));
  writeFileSync(join(root, 'apps/other/index.ts'), 'export const other = 1;\n');

  const git = (...args) => execFileSync('git', [
    '-c', 'user.name=Monorepo Owner', '-c', 'user.email=owner@example.test', '-c', 'commit.gpgSign=false', ...args,
  ], { cwd: root, encoding: 'utf8' }).trim();
  git('init', '--quiet', '--initial-branch=main');
  git('add', '.');
  git('commit', '--quiet', '-m', 'Initial monorepo baseline');
  const base = git('rev-parse', 'HEAD');

  const runCli = (args, cwd = root) => spawnSync(process.execPath, [checkCli, ...args], { cwd, encoding: 'utf8' });
  const runPlanJson = (...args) => {
    const res = runCli(['--plan', '--json', ...args]);
    assert.equal(res.stderr, '', `unexpected stderr: ${res.stderr}`);
    return { status: res.status, document: JSON.parse(res.stdout) };
  };

  // Clean nested --app plan is selective with 0 selected and passed lint.
  const clean = runPlanJson('--app', appRel, '--base', base);
  assert.equal(clean.status, 0);
  assert.equal(clean.document.mode, 'selective');
  assert.equal(clean.document.lint.status, 'passed');
  assert.deepEqual(clean.document.selected, []);
  assert.ok(clean.document.deferred.length > 0);

  // Step edit inside apps/normalize selects only the affected suites.
  const handlerPath = join(root, appRel, 'steps/normalize-message/run.ts');
  const originalHandler = readFileSync(handlerPath, 'utf8');
  writeFileSync(handlerPath, `// nested app step edit\n${originalHandler}`);
  const selective = runPlanJson('--app', appRel, '--base', base);
  assert.equal(selective.status, 0);
  assert.equal(selective.document.mode, 'selective');
  assert.equal(selective.document.lint.status, 'passed');
  assert.ok(selective.document.selected.some(({ file }) => file === 'steps/normalize-message/run.test.ts'));

  // Human CLI mode with --app runs policy lint --app and reports plan cleanly.
  const human = runCli(['--app', appRel, '--plan', '--base', base]);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /Owenbound application isolation passed\./u);
  assert.match(human.stdout, /^Verification mode: selective$/mu);

  // Out-of-app change (sibling app or root lockfile/workspace) fails closed to full verification.
  git('restore', '.');
  writeFileSync(join(root, 'apps/other/index.ts'), 'export const other = 2;\n');
  const siblingChange = runPlanJson('--app', appRel, '--base', base);
  assert.equal(siblingChange.status, 0);
  assert.equal(siblingChange.document.mode, 'full');
  assert.equal(siblingChange.document.fallbackReasons[0]?.code, 'unclassified-path-changed');
  git('restore', '.');

  writeFileSync(join(root, 'pnpm-workspace.yaml'), "packages:\n  - 'apps/*'\n");
  const workspaceChange = runPlanJson('--app', appRel, '--base', base);
  assert.equal(workspaceChange.status, 0);
  assert.equal(workspaceChange.document.mode, 'full');
  assert.equal(workspaceChange.document.fallbackReasons[0]?.code, 'pnpm-workspace-changed');
  rmSync(join(root, 'pnpm-workspace.yaml'));

  // Negative controls: traversal, missing dir, symlinked --app dir, duplicate --app, and non-root cwd fail closed.
  symlinkSync('normalize', join(root, 'apps/linked-app'));
  for (const [args, cwd, pattern] of [
    [['--app', '../escape', '--plan', '--base', base], root, /Invalid --app path/u],
    [['--app', 'apps/../apps/normalize', '--plan', '--base', base], root, /Invalid --app path/u],
    [['--app', 'apps/missing', '--plan', '--base', base], root, /Expected a real directory for --app path/u],
    [['--app', 'apps/linked-app', '--plan', '--base', base], root, /Expected a real directory for --app path/u],
    [['--app', appRel, '--app', 'apps/other', '--plan', '--base', base], root, /Provide --app at most once/u],
    [['--app', appRel, '--plan', '--base', base], join(root, 'apps'), /Provide the repository checkout root when using --app/u],
  ]) {
    const failed = runCli(args, cwd);
    assert.equal(failed.status, 1, `expected failure for ${JSON.stringify(args)}`);
    assert.match(failed.stderr, pattern);
  }
});
