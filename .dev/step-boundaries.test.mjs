import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { checkStepBoundaries } from './check-step-boundaries.mjs';
import { lintApplication } from '../tools/application-isolation.mjs';
import { inspectFile } from '../tools/step-boundaries.mjs';

const step = 'examples/normalize-message/steps/normalize.ts';
const workflow = 'examples/normalize-message/workflow.ts';
const contracts = 'examples/normalize-message/contracts.ts';
const validWorkflow = "import { normalize } from './steps/normalize.ts';\n";
const validStep = `
import type { NormalizeMessageHandler } from '../contracts.ts';
export const normalize: NormalizeMessageHandler = ({ inputs, signal }) => {
  const parts = Array.from(inputs.request.message.trim().split(/\\s+/u));
  let count = 0;
  for (const part of parts) { if (part.length > 0) count += 1; }
  if (signal.aborted) throw new Error('cancelled');
  return { result: { message: parts.join(' '), words: count } } as const;
};`;

function write(root, file, content) {
  mkdirSync(dirname(join(root, file)), { recursive: true });
  writeFileSync(join(root, file), content);
}

function fixture(t, stepSource) {
  const root = mkdtempSync(join(os.tmpdir(), 'owenbound-policy-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  write(root, 'src/core/index.ts', '');
  write(root, 'src/core/step-api.ts', '');
  write(root, contracts, '');
  write(root, workflow, validWorkflow);
  write(root, step, stepSource);
  return root;
}

function checkPilot(root) {
  return [
    ...inspectFile(join(root, step), root, {
      allowedImports: new Set(['../contracts.ts', '@typicalday/owenbound/step-api']),
      step: true,
    }),
    ...inspectFile(join(root, workflow), root, {
      allowedImports: new Set(['./steps/normalize.ts', '@typicalday/owenbound']),
      step: false,
    }),
  ];
}

test('accepts business reason values from validated input paths and output literals', (t) => {
  const direct = 'export const normalize = ({ inputs: data }) => ({ reason: data.request.reason });';
  const destructured = 'export const normalize = (context) => { const { reason } = context.inputs.request; return { reason }; };';
  for (const source of [direct, destructured]) {
    assert.deepEqual(checkPilot(fixture(t, source)), []);
  }
});

function withStatement(statement) {
  return `export const normalize = () => { ${statement} };`;
}

const rejected = [
  ['sibling step import', "import type { other } from './other.ts';", /approved modules/],
  ['raw Node import', "import { readFileSync } from 'node:fs';", /approved modules/],
  ['runtime contract import', "import { messageInput } from '../contracts.ts';", /Use import type/],
  ['unscoped package import', "import type { Step } from 'owenbound/step-api';", /approved modules/],
  ['scoped package root in a step', "import type { Step } from '@typicalday/owenbound';", /approved modules/],
  ['scoped verification import in a step', "import type { VerificationSuite } from '@typicalday/owenbound/verification';", /approved modules/],
  ['scoped runtime step API import', "import { defineStep } from '@typicalday/owenbound/step-api';", /Use import type/],
  ['path alias', "import type { other } from '@alias';", /approved modules/],
  ['re-export escape', "export { other } from '../contracts.ts';", /re-exports/],
  ['import equals alias', "import raw = require('node:fs');", /import aliases/],
  ['dynamic import', withStatement("return import('node:fs');"), /dynamic imports/],
  ['type import expression', 'type Fs = typeof import("node:fs");', /dynamic imports/],
  ['fetch', withStatement('return fetch("http://example.test");'), /ambient name fetch/],
  ['global object', withStatement('return globalThis;'), /ambient name globalThis/],
  ['require alias', withStatement('const read = require; return read("node:fs");'), /ambient name require/],
  ['host shorthand', withStatement('return { fetch };'), /ambient name fetch/],
  ['ambient process', withStatement('return process.env;'), /ambient name process/],
  ['clock', withStatement('return Date.now();'), /ambient name Date/],
  ['timer', withStatement('setTimeout(() => {}, 0);'), /ambient name setTimeout/],
  ['abort timer', withStatement('return AbortSignal.timeout(10);'), /ambient name AbortSignal/],
  ['abort reason', 'export const normalize = ({ signal }) => signal.reason;', /Member reason/],
  ['destructured abort reason', 'export const normalize = ({ signal }) => { const { reason } = signal; return reason; };', /Member reason/],
  ['aliased abort reason', 'export const normalize = (context) => { const signal = context.signal; return signal.reason; };', /Member reason/],
  ['reassigned context path', 'export const normalize = (context) => { context = {}; return context.inputs.request.reason; };', /input binding unchanged/],
  ['evaluation', withStatement('return eval("1");'), /ambient name eval/],
  ['function constructor', withStatement('return new Function("return 1");'), /ambient name Function/],
  ['constructor escape', withStatement('return (() => {}).constructor;'), /Member constructor/],
  ['computed alias', withStatement('const key = "constructor"; return (() => {})[key];'), /Computed member/],
  ['destructured escape', withStatement('const { constructor: fn } = (() => {}); return fn;'), /Member constructor/],
  ['unsafe cast', withStatement('return 1 as unknown as string;'), /Remove the assertion/],
  ['any annotation', withStatement('const value: any = 1; return value;'), /Replace any/],
  ['non-null assertion', withStatement('const value = null; return value!;'), /Remove the assertion/],
  ['suppression directive', '// @ts-nocheck\n', /suppression directive/],
  ['reference directive', '/// <reference types="node" />\n', /triple-slash reference/],
  ['ambient declaration', 'declare const fetch: (url: string) => string;\n', /Ambient declarations/],
  ['mutable module state', "let shared = '';\n", /Only type declarations/],
  ['mutable constant outside handler', 'const shared: string[] = [];\n', /Only type declarations/],
  ['direct intrinsic write', withStatement('Array.isArray = () => false;'), /Writes to members/],
  ['aliased intrinsic write', withStatement('const array = Array; array.isArray = () => false;'), /Writes to members/],
  ['intrinsic passed to a local mutator', withStatement('try { [].push.call(Array, 1); } catch {}'), /ambient name Array/],
  ['builtin receiver rebinding', withStatement('return [].push.call({ length: 0 }, 1);'), /Member call/],
  ['destructuring write', withStatement('({ length: Array.length } = { length: 2 });'), /destructuring targets/],
  ['global delete', withStatement('delete Array.isArray;'), /Writes to members/],
];

for (const [name, source, evidence] of rejected) {
  test(`rejects ${name}`, (t) => {
    const candidate = source.startsWith('export const normalize') ? source : `${source}\n${validStep}`;
    const findings = checkPilot(fixture(t, candidate));
    assert.ok(findings.some((finding) => evidence.test(finding)), findings.join('\n'));
  });
}

test('accepts typed local work and a literal const assertion', (t) => {
  assert.deepEqual(checkPilot(fixture(t, validStep)), []);
});

test('accepts the scoped workflow entry and step API type import', (t) => {
  const root = fixture(t, `import type { Step } from '@typicalday/owenbound/step-api';\n${validStep}`);
  write(root, workflow, `import { compileWorkflow } from '@typicalday/owenbound';\n${validWorkflow}`);
  assert.deepEqual(checkPilot(root), []);
});

const scopeChecker = fileURLToPath(new URL('./check-step-scope.mjs', import.meta.url));

function git(root, ...args) {
  return execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function scopeFixture(t) {
  const root = fixture(t, validStep);
  write(root, '.dev/pr-scope-policy.json', JSON.stringify({ delegatedPaths: [step] }));
  git(root, 'init', '-q');
  git(root, 'add', '.');
  git(root, '-c', 'user.name=Policy Fixture', '-c', 'user.email=fixture@example.test', 'commit', '-qm', 'Baseline');
  const base = git(root, 'rev-parse', 'HEAD').trim();
  return { root, check: () => spawnSync(process.execPath, [scopeChecker, base, step], { cwd: root, encoding: 'utf8' }) };
}

test('scope guard accepts an approved existing step edited in index and checkout', (t) => {
  const { root, check } = scopeFixture(t);
  write(root, step, validStep.replace('count += 1', 'count++'));
  git(root, 'add', step);
  write(root, step, `${validStep}\n`);
  write(root, 'node_modules/dep/index.js', '');
  write(root, '.dev/workerd/node_modules/dep/index.js', '');
  write(root, 'dist/script.js', '');
  const result = check();
  assert.equal(result.status, 0, result.stderr);
});

for (const [name, edit, message] of [
  ['unstaged contract edit', (root) => write(root, contracts, '// changed'), /contracts\.ts/],
  ['staged contract edit restored in the checkout', (root) => {
    write(root, contracts, '// staged');
    git(root, 'add', contracts);
    write(root, contracts, '');
  }, /contracts\.ts/],
  ['committed contract edit restored in the index', (root) => {
    write(root, contracts, '// committed');
    git(root, 'add', contracts);
    git(root, '-c', 'user.name=Policy Fixture', '-c', 'user.email=fixture@example.test', 'commit', '-qm', 'Candidate');
    write(root, contracts, '');
    git(root, 'add', contracts);
  }, /contracts\.ts/],
  ['tracked path hidden by Git index flags', (root) => {
    git(root, 'update-index', '--assume-unchanged', contracts);
    write(root, contracts, '// hidden');
  }, /Hidden paths/],
  ['new source ignored by Git configuration', (root) => {
    write(root, '.git/info/exclude', 'hidden.ts\n');
    write(root, 'hidden.ts', '');
  }, /hidden\.ts/],
  ['renamed step', (root) => renameSync(join(root, step), join(root, step.replace(/normalize\.ts$/u, 'other.ts'))), /Retain .*normalize\.ts/],
]) {
  test(`scope guard rejects ${name}`, (t) => {
    const { root, check } = scopeFixture(t);
    edit(root);
    const result = check();
    assert.equal(result.status, 1);
    assert.match(result.stderr, message);
  });
}

const manifest = {
  steps: [
    { path: 'steps/domain/run.ts', contract: 'steps/domain/contract.ts' },
    { path: 'steps/observe/run.ts', contract: 'steps/observe/contract.ts' },
  ],
  isolation: {
    steps: [
      { path: 'steps/domain/run.ts', private: ['steps/domain/private.ts'], unit: ['steps/domain/run.test.ts'], unitSupport: ['steps/domain/fixture.ts'] },
      { path: 'steps/observe/run.ts', unit: ['steps/observe/run.test.ts'] },
    ],
    declarations: ['artifacts.ts', 'steps/domain/contract.ts', 'steps/observe/contract.ts'],
    workflows: [
      { path: 'workflow.ts', steps: ['steps/domain/run.ts', 'steps/observe/run.ts'], acceptance: ['workflow.test.ts'] },
      { path: 'second.ts', steps: ['steps/domain/run.ts'], acceptance: ['workflow.test.ts'] },
    ],
    adapters: ['run.ts'],
    verification: ['test-driver.ts'],
  },
};

const registeredGraph = `
import { compileWorkflow, StepDefinition } from '@typicalday/owenbound';
import { request, result, observed } from './artifacts.ts';
import { entry } from './steps/domain/run.ts';
import { contract } from './steps/domain/contract.ts';
import { observer } from './steps/observe/run.ts';
import { observerContract } from './steps/observe/contract.ts';

export const graph = compileWorkflow({
  inputs: { request },
  steps: [new StepDefinition({ ...contract, run: entry }), new StepDefinition({ ...observerContract, run: observer })],
  outputs: { result, observed },
});
`;

function appFixture(t) {
  const root = mkdtempSync(join(os.tmpdir(), 'owenbound-app-lint-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const files = {
    'artifacts.ts': `
      import { ArtifactDefinition } from '@typicalday/owenbound/artifact';
      export type Amount = number;
      const maximum = { type: 'integer', maximum: 300 };
      const schema = { ...maximum, maximum: maximum.maximum * 12, minimum: 0 };
      export const request = new ArtifactDefinition<Amount>('request', schema);
      export const result = new ArtifactDefinition<Amount>('result', schema);
      export const observed = new ArtifactDefinition<Amount>('observed', schema);
    `,
    'steps/domain/contract.ts': `
      import { request, result } from '../../artifacts.ts';
      export const contract = { id: 'domain', inputs: { request }, outputs: { result } };
    `,
    'steps/domain/run.ts': `
      import type { Amount } from '../../artifacts.ts';
      import { value } from './private.ts';
      export const entry = ({ inputs }) => { const amount: Amount = inputs.request; return { result: value(amount) }; };
    `,
    'steps/domain/private.ts': `
      import type { Amount } from '../../artifacts.ts';
      const base = 1;
      export function value(input: Amount) { return input + base; }
    `,
    'steps/domain/fixture.ts': 'export const signal = new AbortController().signal;',
    'steps/domain/run.test.ts': `
      import assert from 'node:assert/strict';
      import { test } from 'node:test';
      import { entry } from './run.js';
      import { signal } from './fixture.ts';
      test('one step', () => assert.deepEqual(entry({ inputs: { request: 4 }, signal }), { result: 5 }));
    `,
    'steps/observe/contract.ts': `
      import { result, observed } from '../../artifacts.ts';
      export const observerContract = { id: 'observe', inputs: { result }, outputs: { observed } };
    `,
    'steps/observe/run.ts': 'export const observer = ({ inputs }) => ({ observed: inputs.result });',
    'steps/observe/run.test.ts': `
      import { test } from 'node:test';
      import { observer } from './run.ts';
      test('second step', () => observer({ inputs: { result: 1 }, signal: new AbortController().signal }));
    `,
    'workflow.ts': registeredGraph,
    'second.ts': registeredGraph.replace(", new StepDefinition({ ...observerContract, run: observer })", '')
      .replace("import { observer } from './steps/observe/run.ts';", '')
      .replace('outputs: { result, observed }', 'outputs: { result }'),
    'run.ts': `
      import { runWorkflow } from '@typicalday/owenbound';
      import { graph } from './workflow.ts';
      export async function run(request: unknown) {
        const { outputs } = await runWorkflow(graph, { inputs: { request } });
        return outputs.result;
      }
    `,
    'workflow.test.ts': `
      import assert from 'node:assert/strict';
      import { test } from 'node:test';
      import { runWorkflow } from '@typicalday/owenbound';
      import { graph } from './second.ts';
      import { run } from './run.ts';
      test('both workflows', async () => {
        assert.equal(await run(1), 2);
        assert.equal((await runWorkflow(graph, { inputs: { request: 2 } })).outputs.result, 3);
      });
    `,
    'test-driver.ts': `
      import { graph } from './workflow.ts';
      export const entries = [graph];
    `,
    '.owenbound-policy.json': JSON.stringify(manifest),
  };
  for (const [file, content] of Object.entries(files)) write(root, file, content);
  return { root, files };
}

test('application linter accepts owned helpers, shared declarations, isolated units, and a handler registered in two graphs', (t) => {
  const { root } = appFixture(t);
  assert.deepEqual(lintApplication(root), []);
});

test('application linter enforces host enrollment and the approved host imports', (t) => {
  const { root, files } = appFixture(t);
  const approval = structuredClone(manifest);
  approval.isolation.hosts = [{
    path: 'hosts/http.ts',
    imports: ['../run.ts', '../steps/domain/run.ts'],
    typeImports: ['@typicalday/owenbound/recording'],
  }];
  const host = `
    import { run } from '../run.ts';
    import type { InvocationOutcome } from '@typicalday/owenbound/recording';
    export const execute = run;
  `;
  write(root, 'hosts/http.ts', host);
  assert.match(lintApplication(root).join('\n'), /hosts\/http\.ts: unclassified executable source/u);
  assert.deepEqual(lintApplication(root, { inventory: approval }), []);
  write(root, 'hosts/http.ts', `
    ${host}
    import { fileRecordingSink } from '@typicalday/owenbound-inspect/filesystem';
    import { createInvocationRecorder } from '@typicalday/owenbound/recording';
    import { entry } from '../steps/domain/run.ts';
    await import('../run.ts');
  `);
  const hostFindings = lintApplication(root, { inventory: approval });
  for (const specifier of ['@typicalday/owenbound-inspect/filesystem', '@typicalday/owenbound/recording', '../steps/domain/run.ts']) {
    assert.ok(hostFindings
      .some((finding) => finding.includes(`Import only approved modules for host: ${specifier}.`)), specifier);
  }
  assert.match(hostFindings.join('\n'), /approved static imports/u);
  write(root, 'hosts/http.ts', host);
  write(root, 'steps/domain/run.ts', `import { execute } from '../../hosts/http.ts';\n${files['steps/domain/run.ts']}`);
  write(root, 'run.ts', `import { execute } from './hosts/http.ts';\n${files['run.ts']}`);
  const findings = lintApplication(root, { inventory: approval }).join('\n');
  assert.match(findings, /handler: ..\/..\/hosts\/http\.ts/u);
  assert.match(findings, /adapter: .\/hosts\/http\.ts/u);
});

test('integration suites enroll under every workflow they exercise through a host', (t) => {
  const { root } = appFixture(t);
  const approval = structuredClone(manifest);
  approval.isolation.hosts = [{ path: 'hosts/http.ts', imports: ['../second.ts'] }];
  approval.isolation.workflows[1].integration = ['tests/http.test.mjs'];
  write(root, 'hosts/http.ts', "import { graph } from '../second.ts';\nexport const app = graph;");
  write(root, 'tests/http.test.mjs', `
    import { test } from 'node:test';
    import { app } from '../hosts/http.ts';
    test('serves the graph', () => { if (!app) throw new Error('Missing app'); });
  `);
  assert.deepEqual(lintApplication(root, { inventory: approval }), []);
  approval.isolation.workflows[0].integration = ['tests/http.test.mjs'];
  assert.match(lintApplication(root, { inventory: approval }).join('\n'),
    /Integration suite must have a static dependency on its registered workflow workflow\.ts/u);
});

const applicationRejections = [
  ['sibling handler import', 'steps/domain/run.ts', (text) => `import { observer } from '../observe/run.ts';\n${text}`, /handler: ..\/observe\/run/],
  ['parent workflow import', 'steps/domain/run.ts', (text) => `import { graph } from '../../workflow.ts';\n${text}`, /handler: ..\/..\/workflow/],
  ['sibling handler behind a private helper', 'steps/domain/private.ts', (text) => `import { observer } from '../observe/run.js';\n${text}`, /private: ..\/observe\/run/],
  ['runtime constant from a declarative module', 'steps/domain/private.ts', (text) => `import { request } from '../../artifacts.ts';\n${text}`, /private: ..\/..\/artifacts/],
  ['runtime workflow import from private code', 'steps/domain/private.ts', (text) => `import { graph } from '../../workflow.ts';\n${text}`, /private: ..\/..\/workflow/],
  ['direct import of a private file by another step', 'steps/observe/run.ts', (text) => `import { value } from '../domain/private.ts';\n${text}`, /handler: ..\/domain\/private/],
  ['persistent mutation of a private function', 'steps/domain/private.ts', (text) => text.replace('return input + base;', 'value = () => 7; return input + base;'), /Keep module bindings unchanged/],
  ['a private re-export', 'steps/domain/private.ts', (text) => `${text}\nexport { observer } from '../observe/run.ts';`, /re-exports/],
  ['arbitrary executable schema helper', 'artifacts.ts', (text) => `${text}\nexport const determine = (request) => request.amount > 7;`, /declarative JSON Schema/],
  ['shared tariff metadata', 'artifacts.ts', (text) => `${text}\nexport const hiddenTariff = { type: 'string', tariff: { a: 4, b: 5 } };`, /declarative JSON Schema/],
  ['arbitrary artifact schema expression', 'artifacts.ts', (text) => text.replace("'request', schema", "'request', Math.random()"), /declarative JSON Schema/],
  ['contract with hidden fields', 'steps/domain/contract.ts', (text) => text.replace("id: 'domain',", "id: 'domain', tariff: 19,"), /declarative JSON Schema/],
  ['arbitrary compose logic', 'workflow.ts', (text) => `${text}\nexport function policy(amount) { return amount < 7; }`, /executable statement in a workflow/],
  ['wrapped handler run', 'workflow.ts', (text) => text.replace('run: entry', 'run: (inputs) => entry(inputs)'), /exact inventoried handler/],
  ['applying a structurally different owner contract', 'workflow.ts', (text) => text.replace('...contract, run: entry', '...observerContract, run: entry'), /its own approved contract/],
  ['missing a manifest registration', 'workflow.ts', (text) => text.replace(", new StepDefinition({ ...observerContract, run: observer })", ''), /must match its owner inventory/],
  ['duplicate a manifest registration', 'workflow.ts', (text) => text.replace('run: entry }),', 'run: entry }), new StepDefinition({ ...contract, run: entry }),'), /each handler must be registered once/],
  ['production direct handler invocation through an import', 'run.ts', (text) => `import { entry } from './steps/domain/run.ts';\n${text}`, /adapter: .\/steps\/domain\/run/],
  ['adapter import from test driver', 'run.ts', (text) => `import { entries } from './test-driver.ts';\n${text}`, /adapter: .\/test-driver/],
  ['inline adapter eligibility decision', 'run.ts', (text) => text.replace('const { outputs }', 'if (request.amount > 10) return null; const { outputs }'), /Use transport operations/],
  ['inline adapter rate arithmetic', 'run.ts', (text) => text.replace('inputs: { request }', 'inputs: { request: request.amount * 10 }'), /Use transport operations/],
  ['dynamic import in an adapter', 'run.ts', (text) => `${text}\nawait import('./steps/domain/run.ts');`, /approved static imports/],
  ['other step behind a nominal unit fixture', 'steps/domain/fixture.ts', (text) => `import { observer } from '../observe/run.ts';\n${text}`, /unit support: ..\/observe\/run/],
  ['test-only runtime capabilities in the unit', 'steps/domain/run.test.ts', (text) => `import { createRequire } from 'node:module';\n${text}`, /unit: node:module/],
  ['ambient evaluator in unit support', 'steps/domain/fixture.ts', (text) => `${text}\nconst run = globalThis.eval;`, /ambient name globalThis/],
  ['a nominal suite that imports its owner without calling it', 'steps/domain/run.test.ts', (text) => text.replace('entry({ inputs: { request: 4 }, signal })', 'entry'), /Unit suite must register a test and directly call/],
  ['an acceptance suite with no dependency on its registered graph', 'workflow.test.ts', (text) => text.replace("import { graph } from './second.ts';", ''), /static dependency on its registered workflow second.ts/],
];

for (const [name, path, edit, evidence] of applicationRejections) {
  test(`application linter rejects ${name}`, (t) => {
    const { root, files } = appFixture(t);
    write(root, path, edit(files[path]));
    const findings = lintApplication(root);
    assert.ok(findings.some((finding) => evidence.test(finding)), findings.join('\n'));
  });
}

test('application linter rejects executable sources that were added outside the owner inventory', (t) => {
  const { root, files } = appFixture(t);
  write(root, 'new/workflow.ts', files['workflow.ts']);
  write(root, 'new/other.mjs', 'export const hidden = () => 1;');
  write(root, 'new/other.cts', 'export const hidden = () => 1;');
  write(root, 'new/other', '#!/usr/bin/env node\nconsole.log(1)');
  symlinkSync('../workflow.ts', join(root, 'new/link.ts'));
  const findings = lintApplication(root);
  for (const path of ['new/workflow.ts', 'new/other.mjs', 'new/other.cts', 'new/other', 'new/link.ts']) {
    assert.ok(findings.some((finding) => finding.startsWith(`${path}:`)), findings.join('\n'));
  }
});

test('application linter detects a missing inventory for any direct example app', (t) => {
  const root = mkdtempSync(join(os.tmpdir(), 'owenbound-app-tree-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  write(root, 'examples/unenrolled/workflow.ts', registeredGraph);
  assert.match(checkStepBoundaries(root).join('\n'), /examples\/unenrolled\/.owenbound-policy.json:/u);
});

test('application linter requires exclusive enrollment of units and workflow acceptance', (t) => {
  const { root } = appFixture(t);
  const approval = structuredClone(manifest);
  approval.isolation.steps[0].unit = [];
  assert.match(lintApplication(root, { inventory: approval }).join('\n'), /at least one isolated unit/u);
  approval.isolation.steps[0].unit = ['steps/observe/run.test.ts'];
  assert.match(lintApplication(root, { inventory: approval }).join('\n'), /keep its suites in the step folder/u);
  approval.isolation.steps[0].unit = ['steps/domain/run.test.ts'];
  approval.isolation.workflows[0].acceptance = [];
  assert.match(lintApplication(root, { inventory: approval }).join('\n'), /enroll distinct acceptance suites/u);
});

test('packaged policy modes authorize an approved private edit and refuse an escape or protected edit', (t) => {
  const { root, files } = appFixture(t);
  const policy = fileURLToPath(new URL('../tools/policy.mjs', import.meta.url));
  const run = (...args) => spawnSync(process.execPath, [policy, ...args], { cwd: root, encoding: 'utf8' });
  const lint = run('lint');
  assert.equal(lint.status, 0, lint.stderr);
  git(root, 'init', '-q');
  git(root, 'add', '.');
  git(root, '-c', 'user.name=Policy Fixture', '-c', 'user.email=fixture@example.test', 'commit', '-qm', 'Approve ownership');
  const base = git(root, 'rev-parse', 'HEAD').trim();
  const scope = (path = 'steps/domain/private.ts') => run(root, base, path);
  write(root, 'steps/domain/private.ts', files['steps/domain/private.ts'].replace('const base = 1', 'const base = 2'));
  const approved = scope();
  assert.equal(approved.status, 0, approved.stderr);
  const handlerOnly = scope('steps/domain/run.ts');
  assert.equal(handlerOnly.status, 1);
  assert.match(handlerOnly.stderr, /Out-of-scope paths:[\s\S]*domain\/private\.ts/u);
  write(root, 'steps/domain/run.ts', `${files['steps/domain/run.ts']}
// another implementation path`);
  const both = scope();
  assert.equal(both.status, 1);
  assert.match(both.stderr, /Out-of-scope paths:[\s\S]*domain\/run\.ts/u);
  write(root, 'steps/domain/run.ts', files['steps/domain/run.ts']);
  write(root, 'steps/domain/private.ts', `import { observer } from '../observe/run.ts';\n${files['steps/domain/private.ts']}`);
  const illegalImport = scope();
  assert.equal(illegalImport.status, 1);
  assert.match(illegalImport.stderr, /private: ..\/observe\/run/u);
  write(root, 'steps/domain/private.ts', files['steps/domain/private.ts']);
  write(root, 'steps/domain/fixture.ts', `${files['steps/domain/fixture.ts']}\n// protected test support`);
  const illegalEdit = scope();
  assert.equal(illegalEdit.status, 1);
  assert.match(illegalEdit.stderr, /Out-of-scope paths:[\s\S]*domain\/fixture.ts/u);
});

test('application linter recognizes default node:test imports at both levels', (t) => {
  const { root, files } = appFixture(t);
  for (const path of ['steps/domain/run.test.ts', 'workflow.test.ts']) {
    write(root, path, files[path].replace("import { test } from 'node:test';", "import test from 'node:test';"));
  }
  assert.deepEqual(lintApplication(root), []);
});

test('application linter requires a canonical owner folder for private sources', (t) => {
  const { root } = appFixture(t);
  const approval = structuredClone(manifest);
  approval.isolation.steps[0].private = ['steps/observe/hidden.ts'];
  assert.match(lintApplication(root, { inventory: approval }).join('\n'), /private production source must be .ts in steps\/domain/u);
});

test('application linter rejects reading schema-derived pricing directly in an adapter', (t) => {
  const { root, files } = appFixture(t);
  write(root, 'artifacts.ts', files['artifacts.ts'].replace('const schema = ', 'export const schema = '));
  write(root, 'run.ts', `import { schema } from './artifacts.ts';\n${files['run.ts'].replace('inputs: { request }', 'inputs: { request: schema.maximum }')}`);
  assert.match(lintApplication(root).join('\n'), /adapter: .\/artifacts\.ts/u);
});

test('application linter requires acceptance enrollment for all reachable graphs and rejects direct step dependencies', (t) => {
  const { root, files } = appFixture(t);
  const approval = structuredClone(manifest);
  approval.isolation.workflows[1].acceptance = ['second.test.ts'];
  write(root, 'second.test.ts', `
    import { test } from 'node:test';
    import { runWorkflow } from '@typicalday/owenbound';
    import { graph } from './second.ts';
    test('second workflow', () => runWorkflow(graph, { inputs: { request: 2 } }));
  `);
  assert.match(lintApplication(root, { inventory: approval }).join('\n'),
    /workflow.test.ts:.*must enroll under every reachable workflow: second.ts/u);
  write(root, 'workflow.test.ts', `import { entry } from './steps/domain/run.ts';\n${files['workflow.test.ts']}`);
  assert.match(lintApplication(root).join('\n'), /acceptance: .\/steps\/domain\/run.ts/u);
});

test('application linter follows a literal CLI probe to its graph and rejects mutable launch arguments', (t) => {
  const { root, files } = appFixture(t);
  const approval = structuredClone(manifest);
  approval.isolation.adapters.push('cli.ts');
  write(root, 'cli.ts', `
    import { run } from './run.ts';
    async function main(args: string[]) {
      const [input] = args;
      if (input === undefined) return 2;
      console.log(JSON.stringify(await run(JSON.parse(input))));
      return 0;
    }
    process.exitCode = await main(process.argv.slice(2));
  `);
  const reference = "fileURLToPath(new URL('./cli.ts', import.meta.url))";
  const suite = files['workflow.test.ts'].replace("import { run } from './run.ts';", `
    import { spawnSync } from 'node:child_process';
    import { fileURLToPath } from 'node:url';
  `).replace('assert.equal(await run(1), 2);', `
    assert.equal(spawnSync(process.execPath, ['--experimental-strip-types', ${reference}, '1'], { encoding: 'utf8' }).status, 0);
  `);
  write(root, 'workflow.test.ts', suite);
  assert.deepEqual(lintApplication(root, { inventory: approval }), []);
  write(root, 'workflow.test.ts', suite.replace(`['--experimental-strip-types', ${reference}, '1']`, `[...argumentsList, '1']`));
  assert.match(lintApplication(root, { inventory: approval }).join('\n'), /Launch only a literal registered CLI adapter/u);

  write(root, 'workflow.test.ts', suite);
  approval.isolation.workflows[0].acceptance = ['first.test.ts'];
  write(root, 'first.test.ts', `
    import { test } from 'node:test';
    import { run } from './run.ts';
    test('first workflow', () => run(2));
  `);
  assert.match(lintApplication(root, { inventory: approval }).join('\n'),
    /workflow.test.ts:.*must enroll under every reachable workflow: workflow.ts/u);
});

test('step checker rejects all TypeScript suppression directive forms and ignores string literals', (t) => {
  const bypasses = [
    ['triple-slash ts-ignore', '/// @ts-ignore\n'],
    ['quad-slash ts-expect-error', '//// @ts-expect-error\n'],
    ['block comment ts-ignore', '/* @ts-ignore */\n'],
    ['jsdoc ts-expect-error', '/** @ts-expect-error */\n'],
    ['multiline block ts-nocheck', '/*\n * @ts-nocheck\n */\n'],
    ['uppercase ts-nocheck', '// @TS-NOCHECK\n'],
    ['trailing line ts-ignore', 'export const normalize = () => { const value = 1; // @ts-ignore\n return { result: { message: String(value), words: 1 } }; };'],
    ['inline block ts-expect-error', 'export const normalize = () => ({ result: { message: String(/* @ts-expect-error */ 1), words: 1 } });'],
  ];
  for (const [name, source] of bypasses) {
    const candidate = source.startsWith('export const normalize') ? source : `${source}${validStep}`;
    const findings = checkPilot(fixture(t, candidate));
    assert.ok(findings.some((finding) => /suppression directive/u.test(finding)), `${name}: ${findings.join('\n')}`);
  }
  const allowedStringAndCheck = `// @ts-check\nexport const normalize = () => ({ result: { message: '// @ts-ignore /* @ts-nocheck */', words: 1 } });`;
  assert.deepEqual(checkPilot(fixture(t, allowedStringAndCheck)), []);
});

test('application linter rejects suppression directive bypasses across all module roles', (t) => {
  const cases = [
    ['adapter', 'run.ts', '/// @ts-ignore\n'],
    ['declaration', 'artifacts.ts', '/** @ts-expect-error */\n'],
    ['unit', 'steps/domain/run.test.ts', '/*\n * @ts-nocheck\n */\n'],
    ['verification', 'test-driver.ts', '// @TS-NOCHECK\n'],
  ];
  for (const [role, path, directive] of cases) {
    const { root, files } = appFixture(t);
    write(root, path, `${directive}${files[path]}`);
    const findings = lintApplication(root);
    assert.ok(findings.some((finding) => /suppression directive/u.test(finding)), `${role}: ${findings.join('\n')}`);
  }
  const { root } = appFixture(t);
  const approval = structuredClone(manifest);
  approval.isolation.hosts = [{ path: 'hosts/http.ts', imports: ['../run.ts'] }];
  write(root, 'hosts/http.ts', `import { run } from '../run.ts';\n/* @ts-ignore */\nexport const execute = run;`);
  assert.match(lintApplication(root, { inventory: approval }).join('\n'), /suppression directive/u);
});

test('step checker accepts local Set, Map, and safe local numeric indexing while rejecting escapes', (t) => {
  const accepted = `
    import type { NormalizeMessageHandler } from '../contracts.ts';
    export const normalize: NormalizeMessageHandler = ({ inputs }) => {
      const words: readonly string[] = inputs.request.message.trim().split(/\\s+/u);
      const seen: Set<string> = new Set();
      const counts: Map<string, number> = new Map();
      const readonlySeen: ReadonlySet<string> = seen;
      const readonlyCounts: ReadonlyMap<string, number> = counts;
      let cursor = 0;
      for (let i = 0; i < words.length; i += 1) {
        const current = words[i];
        const next = words[i + 1];
        const previous = words[cursor];
        cursor = cursor + 1;
        seen.add(current);
        counts.set(current, (counts.get(current) ?? 0) + (next === previous ? 1 : 1));
      }
      const last = words[words.length - 1];
      const mid = words[Math.floor(words.length / 2)];
      const coerced = words[Number(0)];
      return { result: { message: [last, mid, coerced, String(readonlySeen.size), String(readonlyCounts.size)].join(' '), words: seen.size } };
    };
  `;
  assert.deepEqual(checkPilot(fixture(t, accepted)), []);

  const rejectedControls = [
    ['module-scope Set in step', 'const cache = new Set<string>();\n', /Only type declarations/],
    ['module-scope Map in step', 'const cache = new Map<string, number>();\n', /Only type declarations/],
    ['Set constructor alias', withStatement('const S = Set; return new S();'), /ambient name Set/],
    ['Map prototype access', withStatement('return Map.prototype;'), /ambient name Map|Member prototype/],
    ['WeakMap constructor', withStatement('return new WeakMap();'), /ambient name WeakMap/],
    ['reassigned index to string', withStatement('let i = 0; i = "constructor"; return (() => {})[i];'), /Computed member/],
    ['fake numeric type annotation on string', withStatement('const key: number = "constructor"; return (() => {})[key];'), /Computed member/],
    ['string concatenation with number', withStatement('return (() => {})[0 + "constructor"];'), /Computed member/],
    ['unverified length property', withStatement('const obj = { length: "constructor" }; return (() => {})[obj.length];'), /Computed member/],
    ['uncoerced parameter index', withStatement('const pick = (items: readonly string[], i: number) => items[i]; return pick([], 0);'), /Computed member/],
    ['indexed write on local array', withStatement('const items = [1, 2]; const i = 0; items[i] = 3; return items;'), /Writes to members/],
    ['for-in reassigned index', withStatement('let i = 0; for (i in { constructor: 1 }) {} return (() => {})[i];'), /Computed member/],
  ];
  for (const [name, source, evidence] of rejectedControls) {
    const candidate = source.startsWith('export const normalize') ? source : `${source}${validStep}`;
    const findings = checkPilot(fixture(t, candidate));
    assert.ok(findings.some((finding) => evidence.test(finding)), `${name}: ${findings.join('\n')}`);
  }

  const { root, files } = appFixture(t);
  write(root, 'steps/domain/private.ts', `const shared = new Map<string, number>();\n${files['steps/domain/private.ts']}`);
  assert.match(lintApplication(root).join('\n'), /Only type declarations/u);
});

test('application linter closes verification and host bypasses while accepting valid static usage', (t) => {
  const { root } = appFixture(t);
  const approval = structuredClone(manifest);
  approval.isolation.hosts = [{
    path: 'hosts/http.ts',
    imports: ['node:url', 'node:module', 'node:vm', '../run.ts'],
  }];
  const validHost = `
    import { fileURLToPath } from 'node:url';
    import { run } from '../run.ts';
    export const location = fileURLToPath(import.meta.url);
    export const arg = process.argv[1];
    export const execute = run;
  `;
  const validVerification = `
    import { fileURLToPath } from 'node:url';
    import { planVerification } from '@typicalday/owenbound/verification';
    import { graph } from './workflow.ts';
    export const driverPath = fileURLToPath(import.meta.url);
    export const targets = [graph, planVerification];
  `;
  write(root, 'hosts/http.ts', validHost);
  write(root, 'test-driver.ts', validVerification);
  assert.deepEqual(lintApplication(root, { inventory: approval }), []);

  const verificationRejections = [
    ['dynamic import', "export const load = () => import('./second.ts');", /approved static imports/],
    ['direct handler import', "import { entry } from './steps/domain/run.ts';\nexport const entries = [entry];", /verification: \.\/steps\/domain\/run\.ts/],
    ['private module import', "import { value } from './steps/domain/private.ts';\nexport const entries = [value];", /verification: \.\/steps\/domain\/private\.ts/],
    ['node:module import', "import { createRequire } from 'node:module';\nexport const req = createRequire;", /verification: node:module/],
    ['node:vm import', "import { runInNewContext } from 'node:vm';\nexport const exec = runInNewContext;", /verification: node:vm/],
    ['new Function', "export const run = new Function('return 1');", /dynamic evaluation or reflection \(Function\)/],
    ['indirect eval', "export const run = (0, eval)('1');", /dynamic evaluation or reflection \(eval\)/],
    ['globalThis reflection', "export const run = globalThis['eval'];", /dynamic evaluation or reflection \(globalThis\)/],
    ['process.getBuiltinModule', "export const mod = process.getBuiltinModule('node:module');", /reflective loading or dynamic evaluation/],
    ['aliased process', "const proc = process;\nexport const argv = proc.argv;", /explicit named properties on process/],
    ['import.meta.resolve', "export const target = import.meta.resolve('./workflow.ts');", /approved static imports/],
  ];
  for (const [name, source, evidence] of verificationRejections) {
    write(root, 'hosts/http.ts', validHost);
    write(root, 'test-driver.ts', source);
    const findings = lintApplication(root, { inventory: approval });
    assert.ok(findings.some((finding) => evidence.test(finding)), `verification ${name}: ${findings.join('\n')}`);
  }

  const hostRejections = [
    ['new Function', "import { run } from '../run.ts';\nexport const bad = new Function('return 1');\nexport const execute = run;", /dynamic evaluation or reflection \(Function\)/],
    ['aliased eval', "import { run } from '../run.ts';\nconst runEval = eval;\nexport const bad = runEval('1');\nexport const execute = run;", /dynamic evaluation or reflection \(eval\)/],
    ['indirect eval', "import { run } from '../run.ts';\nexport const bad = (0, eval)('1');\nexport const execute = run;", /dynamic evaluation or reflection \(eval\)/],
    ['globalThis.Function', "import { run } from '../run.ts';\nexport const bad = globalThis.Function;\nexport const execute = run;", /dynamic evaluation or reflection \(globalThis\)/],
    ['constructor escape', "import { run } from '../run.ts';\nexport const bad = (() => {}).constructor;\nexport const execute = run;", /reflective loading or dynamic evaluation/],
    ['template constructor escape', "import { run } from '../run.ts';\nexport const bad = (() => {})[`constructor`];\nexport const execute = run;", /reflective loading or dynamic evaluation/],
    ['process.getBuiltinModule', "import { run } from '../run.ts';\nexport const bad = process.getBuiltinModule('node:module');\nexport const execute = run;", /reflective loading or dynamic evaluation/],
    ['aliased process', "import { run } from '../run.ts';\nconst proc = process;\nexport const bad = proc.env;\nexport const execute = run;", /explicit named properties on process/],
    ['node:module createRequire', "import { createRequire } from 'node:module';\nimport { run } from '../run.ts';\nexport const bad = createRequire;\nexport const execute = run;", /host: node:module/],
    ['node:vm', "import { runInNewContext } from 'node:vm';\nimport { run } from '../run.ts';\nexport const bad = runInNewContext;\nexport const execute = run;", /host: node:vm/],
    ['import.meta.resolve', "import { run } from '../run.ts';\nexport const bad = import.meta.resolve('../steps/domain/run.ts');\nexport const execute = run;", /approved static imports/],
  ];
  for (const [name, source, evidence] of hostRejections) {
    write(root, 'test-driver.ts', validVerification);
    write(root, 'hosts/http.ts', source);
    const findings = lintApplication(root, { inventory: approval });
    assert.ok(findings.some((finding) => evidence.test(finding)), `host ${name}: ${findings.join('\n')}`);
  }
});

test('application linter restores describeWorkflow in frameworkExports with proper role boundaries', (t) => {
  const { root, files } = appFixture(t);
  write(root, 'run.ts', `
    import { describeWorkflow, runWorkflow } from '@typicalday/owenbound';
    import { graph } from './workflow.ts';
    export function describe() { return describeWorkflow(graph); }
    export async function run(request: unknown) {
      const { outputs } = await runWorkflow(graph, { inputs: { request } });
      return outputs.result;
    }
  `);
  write(root, 'workflow.test.ts', `
    import assert from 'node:assert/strict';
    import { test } from 'node:test';
    import { describeWorkflow, runWorkflow } from '@typicalday/owenbound';
    import { graph } from './second.ts';
    import { describe, run } from './run.ts';
    test('describes and runs', async () => {
      assert.equal(describe().steps.length, 2);
      assert.equal(describeWorkflow(graph).steps.length, 1);
      assert.equal(await run(1), 2);
      assert.equal((await runWorkflow(graph, { inputs: { request: 2 } })).outputs.result, 3);
    });
  `);
  assert.deepEqual(lintApplication(root), []);

  write(root, 'artifacts.ts', `import { describeWorkflow } from '@typicalday/owenbound';\n${files['artifacts.ts']}`);
  assert.match(lintApplication(root).join('\n'), /declaration: @typicalday\/owenbound/u);
});

test('application linter accepts single-node graph unit tests and rejects multi-node or fake step graphs', (t) => {
  const { root, files } = appFixture(t);
  write(root, 'steps/domain/run.test.ts', `
    import assert from 'node:assert/strict';
    import { test } from 'node:test';
    import { compileWorkflow, describeWorkflow, runWorkflow, StepDefinition, WorkflowRunError } from '@typicalday/owenbound';
    import { contract } from './contract.ts';
    import { entry } from './run.ts';

    const workflow = compileWorkflow({
      inputs: contract.inputs,
      steps: [new StepDefinition({ ...contract, run: entry })],
      outputs: contract.outputs,
    });

    test('runs single-node graph', async () => {
      assert.equal(describeWorkflow(workflow).steps.length, 1);
      const { outputs } = await runWorkflow(workflow, { inputs: { request: 4 } });
      assert.deepEqual(outputs, { result: 5 });
      await assert.rejects(() => runWorkflow(workflow, { inputs: { request: -1 } }), WorkflowRunError);
    });
  `);
  assert.deepEqual(lintApplication(root), []);

  // Also accept defineStep from @typicalday/owenbound/step-api, explicit artifacts, Map, safe numeric indexing, and unit support factory.
  write(root, 'steps/domain/fixture.ts', `
    import { compileWorkflow } from '@typicalday/owenbound';
    import { defineStep } from '@typicalday/owenbound/step-api';
    import { request, result } from '../../artifacts.ts';
    import { contract } from './contract.ts';
    import { entry } from './run.ts';

    const step = defineStep({ ...contract, run: entry });
    export const singleGraph = compileWorkflow({
      inputs: { request },
      steps: [step],
      outputs: { result },
    });
    export function buildGraph() {
      return compileWorkflow({
        inputs: contract.inputs,
        steps: [defineStep({ ...contract, run: entry })],
        outputs: contract.outputs,
      });
    }
  `);
  write(root, 'steps/domain/run.test.ts', `
    import assert from 'node:assert/strict';
    import { test } from 'node:test';
    import { runWorkflow } from '@typicalday/owenbound';
    import { buildGraph, singleGraph } from './fixture.ts';

    test('runs single-node graph from support', async () => {
      const inputs = [1, 2];
      const results = new Map<number, number>();
      for (let i = 0; i < inputs.length; i += 1) {
        const value = inputs[i];
        const { outputs } = await runWorkflow(singleGraph, { inputs: { request: value } });
        results.set(value, outputs.result);
      }
      assert.equal(results.get(1), 2);
      assert.deepEqual((await runWorkflow(buildGraph(), { inputs: { request: 3 } })).outputs, { result: 4 });
    });
  `);
  assert.deepEqual(lintApplication(root), []);

  const unitRejections = [
    ['multi-node graph', `
      import { test } from 'node:test';
      import { compileWorkflow, runWorkflow, StepDefinition } from '@typicalday/owenbound';
      import { contract } from './contract.ts';
      import { entry } from './run.ts';
      const step = new StepDefinition({ ...contract, run: entry });
      const workflow = compileWorkflow({ inputs: contract.inputs, steps: [step, step], outputs: contract.outputs });
      test('two nodes', () => runWorkflow(workflow, { inputs: { request: 1 } }));
    `, /single-node workflow/],
    ['zero-node graph', `
      import { test } from 'node:test';
      import { compileWorkflow, runWorkflow } from '@typicalday/owenbound';
      import { contract } from './contract.ts';
      const workflow = compileWorkflow({ inputs: contract.inputs, steps: [], outputs: contract.outputs });
      test('empty', () => runWorkflow(workflow, { inputs: { request: 1 } }));
    `, /single-node workflow/],
    ['inline stub handler', `
      import { test } from 'node:test';
      import { compileWorkflow, runWorkflow, StepDefinition } from '@typicalday/owenbound';
      import { contract } from './contract.ts';
      const workflow = compileWorkflow({
        inputs: contract.inputs,
        steps: [new StepDefinition({ ...contract, run: () => ({ result: 1 }) })],
        outputs: contract.outputs,
      });
      test('stub', () => runWorkflow(workflow, { inputs: { request: 1 } }));
    `, /owning step handler/],
    ['wrong contract', `
      import { test } from 'node:test';
      import { compileWorkflow, runWorkflow, StepDefinition } from '@typicalday/owenbound';
      import { observerContract } from '../observe/contract.ts';
      import { entry } from './run.ts';
      const workflow = compileWorkflow({
        inputs: observerContract.inputs,
        steps: [new StepDefinition({ ...observerContract, run: entry })],
        outputs: observerContract.outputs,
      });
      test('wrong contract', () => runWorkflow(workflow, { inputs: { result: 1 } }));
    `, /owning step handler/],
    ['compiled and described without running', `
      import { test } from 'node:test';
      import { compileWorkflow, describeWorkflow, StepDefinition } from '@typicalday/owenbound';
      import { contract } from './contract.ts';
      import { entry } from './run.ts';
      const workflow = compileWorkflow({
        inputs: contract.inputs,
        steps: [new StepDefinition({ ...contract, run: entry })],
        outputs: contract.outputs,
      });
      test('describe only', () => { describeWorkflow(workflow); });
    `, /directly call its approved handler/],
    ['running a fake non-compiled graph', `
      import { test } from 'node:test';
      import { runWorkflow } from '@typicalday/owenbound';
      const fake = {};
      test('fake graph', () => runWorkflow(fake, { inputs: { request: 1 } }));
    `, /Run only a single-node workflow/],
    ['aliasing compileWorkflow', `
      import { test } from 'node:test';
      import { compileWorkflow } from '@typicalday/owenbound';
      const build = compileWorkflow;
      test('alias', () => build({}));
    `, /Call compileWorkflow directly/],
    ['runtime ArtifactDefinition in unit', `
      import { test } from 'node:test';
      import { ArtifactDefinition } from '@typicalday/owenbound/artifact';
      import { entry } from './run.ts';
      test('fake artifact', () => [ArtifactDefinition, entry({ inputs: { request: 1 }, signal: new AbortController().signal })]);
    `, /unit: @typicalday\/owenbound\/artifact/],
  ];
  for (const [name, source, evidence] of unitRejections) {
    write(root, 'steps/domain/fixture.ts', files['steps/domain/fixture.ts']);
    write(root, 'steps/domain/run.test.ts', source);
    const findings = lintApplication(root);
    assert.ok(findings.some((finding) => evidence.test(finding)), `unit ${name}: ${findings.join('\n')}`);
  }
});

test('application linter supports Worker and library adapter profiles while rejecting business logic', (t) => {
  const { root } = appFixture(t);
  const approval = structuredClone(manifest);
  approval.isolation.adapters = ['run.ts', 'worker.ts', 'named-worker.ts'];

  write(root, 'run.ts', `
    import { describeWorkflow, runWorkflow } from '@typicalday/owenbound';
    import { graph } from './workflow.ts';

    export const run = async (request: unknown, signal?: AbortSignal) => {
      const { outputs } = await runWorkflow(graph, {
        inputs: { request },
        ...(signal !== undefined ? { signal } : {}),
      });
      return outputs.result;
    };

    const runWithAnd = async (request: unknown, signal?: AbortSignal) => {
      const { outputs } = await runWorkflow(graph, {
        inputs: { request },
        ...(signal && { signal }),
      });
      return { outputs, result: outputs.result };
    };

    export const describe = () => describeWorkflow(graph);
    export default { run, runWithAnd, describe };
  `);

  write(root, 'worker.ts', `
    import { WorkflowRunError } from '@typicalday/owenbound';
    import { run } from './run.ts';

    export default {
      async fetch(request: Request): Promise<Response> {
        const url = new URL(request.url);
        if (request.method !== 'POST' || url.pathname !== '/domain') {
          return Response.json({ error: 'Not found.' }, { status: 404 });
        }
        let body: unknown;
        try {
          body = await request.json();
        } catch {
          return Response.json({ error: 'Invalid JSON.' }, { status: 400 });
        }
        let result;
        try {
          result = await run(body, request.signal);
        } catch (error) {
          if (error instanceof WorkflowRunError && error.phase === 'input') {
            return Response.json({ error: 'Invalid request.' }, { status: 400 });
          }
          if (error instanceof WorkflowRunError && error.phase === 'aborted') {
            return Response.json({ error: 'Request cancelled.' }, { status: 499 });
          }
          throw error;
        }
        return Response.json(result, { status: result ? 200 : 409 });
      },
    };
  `);

  write(root, 'named-worker.ts', `
    import { run } from './run.ts';

    export const worker = {
      fetch: async (request: Request): Promise<Response> => {
        const { pathname } = new URL(request.url);
        if (pathname !== '/text') {
          return new Response(null, { status: 404 });
        }
        const text = await request.text();
        const result = await run(JSON.parse(text), request.signal);
        return new Response(JSON.stringify(result), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    };

    export default worker;
  `);

  assert.deepEqual(lintApplication(root, { inventory: approval }), []);

  const workerRejections = [
    ['business eligibility branch', 'worker.ts', `
      import { run } from './run.ts';
      export default {
        async fetch(request: Request) {
          const body = await request.json();
          if (body.amount > 10) return Response.json({ error: 'too big' }, { status: 400 });
          return Response.json(await run(body));
        },
      };
    `, /Use transport operations/],
    ['rate arithmetic in Worker', 'worker.ts', `
      import { run } from './run.ts';
      export default {
        async fetch(request: Request) {
          const body = await request.json();
          return Response.json(await run(body.amount * 10));
        },
      };
    `, /Use transport operations/],
    ['non-output status ternary', 'worker.ts', `
      import { run } from './run.ts';
      export default {
        async fetch(request: Request) {
          const body = await request.json();
          return Response.json(await run(body), { status: body.vip ? 200 : 403 });
        },
      };
    `, /Use transport operations/],
    ['outbound fetch in Worker', 'worker.ts', `
      export default {
        async fetch(request: Request) {
          return fetch(request.url);
        },
      };
    `, /Use transport operations/],
    ['direct env I/O call in Worker', 'worker.ts', `
      export default {
        async fetch(request: Request, env: { DB: { query: (sql: string) => unknown } }) {
          return Response.json(await env.DB.query(request.url));
        },
      };
    `, /Use transport operations/],
    ['extra helper method on Worker export', 'worker.ts', `
      import { run } from './run.ts';
      export default {
        async fetch(request: Request) { return Response.json(await run(await request.json())); },
        decide(amount: number) { return amount > 10; },
      };
    `, /Use a workflow adapter/],
    ['shadowing Response in Worker', 'worker.ts', `
      import { run } from './run.ts';
      export default {
        async fetch(request: Request) {
          const Response = { json: (v: unknown) => v };
          return Response.json(await run(await request.json()));
        },
      };
    `, /Do not shadow the transport intrinsics/],
    ['fabricated decision field in library adapter', 'run.ts', `
      import { runWorkflow } from '@typicalday/owenbound';
      import { graph } from './workflow.ts';
      export const run = async (request: unknown) => {
        const { outputs } = await runWorkflow(graph, { inputs: { request } });
        return { result: outputs.result, approved: true };
      };
    `, /Use transport operations/],
    ['describeWorkflow on non-workflow', 'run.ts', `
      import { describeWorkflow } from '@typicalday/owenbound';
      export const describe = (other: unknown) => describeWorkflow(other);
    `, /Use transport operations/],
  ];
  for (const [name, path, source, evidence] of workerRejections) {
    const validRun = `
      import { runWorkflow } from '@typicalday/owenbound';
      import { graph } from './workflow.ts';
      export const run = async (request: unknown) => {
        const { outputs } = await runWorkflow(graph, { inputs: { request } });
        return outputs.result;
      };
    `;
    const validWorker = `
      import { run } from './run.ts';
      export default {
        async fetch(request: Request) { return Response.json(await run(await request.json())); },
      };
    `;
    write(root, 'run.ts', validRun);
    write(root, 'worker.ts', validWorker);
    write(root, path, source);
    const findings = lintApplication(root, { inventory: approval });
    assert.ok(findings.some((finding) => evidence.test(finding)), `adapter ${name}: ${findings.join('\n')}`);
  }
});

test('application linter permits Phase E framework subpaths in acceptance/integration/verification and rejects them in isolated roles', (t) => {
  const subpaths = [
    '@typicalday/owenbound/rollout',
    '@typicalday/owenbound/dynamic',
    '@typicalday/owenbound/adapters/dynamic-worker',
    '@typicalday/owenbound/registry',
  ];

  // Positive: acceptance, integration, and verification suites can import Phase E subpaths.
  {
    const { root, files } = appFixture(t);
    const approval = JSON.parse(files['.owenbound-policy.json']);
    approval.isolation.workflows[0].integration = ['tests/phase-e.integration.test.ts'];
    approval.isolation.verification = [...(approval.isolation.verification ?? []), 'verification/phase-e.verify.mjs'];
    write(
      root,
      'workflow.test.ts',
      `import { createRolloutController } from '@typicalday/owenbound/rollout';\n${files['workflow.test.ts']}\nvoid createRolloutController;`,
    );
    write(
      root,
      'tests/phase-e.integration.test.ts',
      `import { test } from 'node:test';\nimport { graph } from '../workflow.ts';\nimport { verifyDynamicModule } from '@typicalday/owenbound/dynamic';\nimport { createDynamicWorkerExecutor } from '@typicalday/owenbound/adapters/dynamic-worker';\ntest('uses phase e', () => { void graph; void verifyDynamicModule; void createDynamicWorkerExecutor; });`,
    );
    write(
      root,
      'verification/phase-e.verify.mjs',
      `import { planRegistryImpact } from '@typicalday/owenbound/registry';\nvoid planRegistryImpact;`,
    );
    assert.deepEqual(lintApplication(root, { inventory: approval }), []);
  }

  // Negative: handler, adapter, workflow, and unit roles must still reject Phase E subpaths fail-closed.
  const restricted = [
    ['handler', 'steps/domain/run.ts'],
    ['adapter', 'run.ts'],
    ['workflow', 'workflow.ts'],
    ['unit', 'steps/domain/run.test.ts'],
  ];
  for (const subpath of subpaths) {
    for (const [role, relPath] of restricted) {
      const { root, files } = appFixture(t);
      write(root, relPath, `import { something } from '${subpath}';\n${files[relPath]}`);
      const findings = lintApplication(root);
      assert.ok(
        findings.some((finding) => finding.includes(`${role}: ${subpath}`)),
        `expected ${role} to reject ${subpath}, got: ${findings.join('\n')}`,
      );
    }
  }
});
