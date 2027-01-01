import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkStepScope, isAppPath, resolveAppScope } from '../tools/step-scope.mjs';

const example = new URL('../examples/normalize-message/', import.meta.url);
const cli = fileURLToPath(new URL('../tools/check.mjs', import.meta.url));
const policyCli = fileURLToPath(new URL('../tools/policy.mjs', import.meta.url));
const handler = 'steps/normalize-message/run.ts';
const helper = 'steps/normalize-message/text.ts';

function checkout(t, { externalImport = false } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'owenbound-dependency-cli-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  cpSync(example, root, { recursive: true });
  const git = (...args) => execFileSync('git', [
    '-c', 'user.name=Fixture Owner', '-c', 'user.email=owner@example.test', '-c', 'commit.gpgSign=false', ...args,
  ], { cwd: root, encoding: 'utf8' }).trim();
  const write = (path, source) => writeFileSync(join(root, path), source);
  const read = (path) => readFileSync(join(root, path), 'utf8');
  const dependencies = { formatter: '1.0.0', tokenizer: '9.0.0' };
  const locked = (name, version) => ({
    version,
    integrity: `sha512-${createHash('sha512').update(`${name}@${version}`).digest('base64')}`,
  });
  const writeLockfile = (version) => write('package-lock.json', JSON.stringify({
    name: 'dependency-cli-fixture',
    lockfileVersion: 3,
    packages: {
      '': { name: 'dependency-cli-fixture', dependencies },
      'node_modules/formatter': { ...locked('formatter', '1.0.0'), dependencies: { tokenizer: '^1.0.0' } },
      'node_modules/formatter/node_modules/tokenizer': locked('tokenizer', version),
      'node_modules/tokenizer': locked('tokenizer', '9.0.0'),
    },
  }));

  write('package.json', JSON.stringify({ name: 'dependency-cli-fixture', private: true, type: 'module', dependencies }));
  if (externalImport) {
    const inventory = JSON.parse(read('.owenbound-policy.json'));
    inventory.isolation.steps[0].private = [helper];
    write('.owenbound-policy.json', JSON.stringify(inventory));
    write(handler, `import { format } from './text.ts';\n${read(handler).replace("words.join(' ')", "format(words.join(' '))")}`);
    write(helper, "import { formatText } from 'formatter';\nexport const format = (text: string) => formatText(text);\n");
  }
  writeLockfile('1.0.0');
  git('init', '--quiet', '--initial-branch=main');
  git('add', '.');
  git('commit', '--quiet', '-m', 'Approve dependency baseline');
  const base = git('rev-parse', 'HEAD');
  const check = (...args) => spawnSync(process.execPath, [cli, '--plan', '--base', base, ...args], {
    cwd: root, encoding: 'utf8',
  });
  return { check, write, writeLockfile };
}

test('lockfile changes report the nested dependency reached through step-private code even when lint rejects the import', (t) => {
  const { check, writeLockfile } = checkout(t, { externalImport: true });
  writeLockfile('1.1.0');

  const chain = `${handler} -> ${helper} -> formatter@1.0.0`;
  const nestedPath = 'node_modules/formatter/node_modules/tokenizer';
  for (const args of [[], ['--full']]) {
    const { status, stdout, stderr } = check(...args);
    assert.equal(status, 1, `${stdout}\n${stderr}`);
    assert.match(stdout, /Step dependency report \(advisory\)/u);
    assert.ok(stdout.includes(`Affected step ${handler}`), stdout);
    assert.ok(stdout.includes(`Before: ${chain} -> tokenizer@1.0.0 (${nestedPath})`), stdout);
    assert.ok(stdout.includes(`After: ${chain} -> tokenizer@1.1.0 (${nestedPath})`), stdout);
    assert.doesNotMatch(stdout, /tokenizer@9\.0\.0/u);
    assert.match(stdout, /Lockfile changes require full verification/u);
    assert.match(stderr, /Import only approved modules for private: formatter/u);
  }
});

test('a lockfile change still selects all suites for a policy-compliant application', (t) => {
  const { check, writeLockfile } = checkout(t);
  writeLockfile('1.1.0');

  for (const args of [[], ['--full']]) {
    const { status, stdout, stderr } = check(...args);
    assert.equal(status, 0, stderr);
    assert.match(stdout, /Owenbound application isolation passed/u);
    assert.match(stdout, /Verification mode: full/u);
    assert.match(stdout, /^Run normalize-message\.test\.ts — full verification$/mu);
    assert.match(stdout, /^Run steps\/normalize-message\/run\.test\.ts — full verification$/mu);
    assert.doesNotMatch(stdout, /^Defer /mu);
  }
});

test('a malformed candidate lockfile reports incomplete coverage while selecting all suites', (t) => {
  const { check, write } = checkout(t);
  write('package-lock.json', '{');
  const { status, stdout, stderr } = check();
  assert.equal(status, 0, stderr);
  assert.match(stdout, /Step dependency report \(advisory\)/u);
  assert.match(stdout, /^Coverage: Current: package-lock\.json: (?:Invalid JSON|Malformed)/imu);
  assert.match(stdout, /Verification mode: full/u);
});

function embeddedWorkspace(t) {
  const root = mkdtempSync(join(tmpdir(), 'owenbound-embedded-policy-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const app = 'apps/orders';
  const sibling = 'apps/other';
  const legacy = 'apps/legacy';
  mkdirSync(join(root, app), { recursive: true });
  mkdirSync(join(root, sibling), { recursive: true });
  cpSync(example, join(root, app), { recursive: true });
  cpSync(example, join(root, sibling), { recursive: true });
  const write = (path, source) => {
    const target = join(root, path);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, source);
  };
  const read = (path) => readFileSync(join(root, path), 'utf8');
  write('README.md', '# Monorepo root\n');
  write('package.json', JSON.stringify({ name: 'embedded-monorepo', private: true, type: 'module' }));
  write(`${legacy}/.owenbound-policy.json`, JSON.stringify({
    steps: [{ path: 'steps/revise.ts', contract: 'contract.ts' }],
  }));
  write(`${legacy}/contract.ts`, 'export type ReviseHandler = (args: { inputs: { text: string } }) => { text: string };\n');
  write(`${legacy}/steps/revise.ts`, 'import type { ReviseHandler } from "../contract.js";\nexport const revise: ReviseHandler = ({ inputs }) => ({ text: inputs.text });\n');
  const git = (...args) => execFileSync('git', [
    '-c', 'user.name=Fixture Owner', '-c', 'user.email=owner@example.test', '-c', 'commit.gpgSign=false', ...args,
  ], { cwd: root, encoding: 'utf8' }).trim();
  git('init', '--quiet', '--initial-branch=main');
  git('add', '.');
  git('commit', '--quiet', '-m', 'Approve embedded workspace baseline');
  const base = git('rev-parse', 'HEAD');
  const runPolicy = (args, cwd = root) => spawnSync(process.execPath, [policyCli, ...args], {
    cwd, encoding: 'utf8',
  });
  return { root, app, sibling, legacy, base, git, write, read, runPolicy };
}

test('owenbound-policy supports trusted --app <root-rel> lint and scope modes while preserving standalone mode', (t) => {
  const { root, app, legacy, base, write, read, runPolicy } = embeddedWorkspace(t);

  const standaloneLint = runPolicy(['lint', join(root, app)]);
  assert.equal(standaloneLint.status, 0, standaloneLint.stderr);
  assert.match(standaloneLint.stdout, /Owenbound application isolation passed/u);

  for (const args of [
    ['lint', '--app', app, root],
    ['lint', root, '--app', app],
    ['--app', app, 'lint'],
  ]) {
    const embeddedLint = runPolicy(args);
    assert.equal(embeddedLint.status, 0, `${args.join(' ')}: ${embeddedLint.stderr}`);
    assert.match(embeddedLint.stdout, /Owenbound application isolation passed/u);
  }

  const nonRootLint = runPolicy(['lint', '--app', 'orders', join(root, 'apps')]);
  assert.equal(nonRootLint.status, 1);
  assert.match(nonRootLint.stderr, /repository checkout root/u);

  const original = read(`${app}/${handler}`);
  write(`${app}/${handler}`, `${original}\n// Approved embedded step edit\n`);
  write('node_modules/pkg/index.js', 'export {};\n');
  write('dist/out.js', 'export {};\n');
  write(`${app}/node_modules/pkg/index.js`, 'export {};\n');
  write(`${app}/dist/out.js`, 'export {};\n');

  for (const stepArg of [handler, `${app}/${handler}`]) {
    const scoped = runPolicy(['--app', app, root, base, stepArg]);
    assert.equal(scoped.status, 0, `${stepArg}: ${scoped.stderr}`);
    assert.match(scoped.stdout, new RegExp(`Owenbound policy passed for ${app}/${handler} against ${base}\\.`, 'u'));
  }

  write(`${app}/${handler}`, original);
  rmSync(join(root, `${app}/node_modules`), { recursive: true, force: true });
  rmSync(join(root, `${app}/dist`), { recursive: true, force: true });
  const legacyStep = 'steps/revise.ts';
  const legacyOriginal = read(`${legacy}/${legacyStep}`);
  write(`${legacy}/${legacyStep}`, legacyOriginal.replace('inputs.text', 'inputs.text.trim()'));
  const legacyOk = runPolicy([root, base, legacyStep, '--app', legacy]);
  assert.equal(legacyOk.status, 0, legacyOk.stderr);

  write(`${legacy}/${legacyStep}`, `import { readFileSync } from 'node:fs';\n${legacyOriginal}`);
  const legacyBlocked = runPolicy([root, base, legacyStep, '--app', legacy]);
  assert.equal(legacyBlocked.status, 1);
  assert.match(legacyBlocked.stderr, /Import only approved modules/u);
});

test('owenbound-policy enforces whole-checkout delta checks with --app so any out-of-scope edit fails', (t) => {
  const { root, app, sibling, base, git, write, read, runPolicy } = embeddedWorkspace(t);
  const original = read(`${app}/${handler}`);
  write(`${app}/${handler}`, `${original}\n// Authorized edit\n`);

  const cases = [
    ['root README edit', () => write('README.md', '# Edited root\n'), () => write('README.md', '# Monorepo root\n'), /README\.md/u],
    ['sibling app edit', () => write(`${sibling}/${handler}`, `${original}\n// Sibling\n`), () => write(`${sibling}/${handler}`, original), /apps\/other\/steps\/normalize-message\/run\.ts/u],
    ['same-app contract edit', () => write(`${app}/steps/normalize-message/contract.ts`, `${read(`${app}/steps/normalize-message/contract.ts`)}\n// edit\n`), () => git('checkout', '--', `${app}/steps/normalize-message/contract.ts`), /contract\.ts/u],
    ['same-app inventory edit', () => write(`${app}/.owenbound-policy.json`, '{}'), () => git('checkout', '--', `${app}/.owenbound-policy.json`), /\.owenbound-policy\.json/u],
  ];
  for (const [label, apply, restore, expected] of cases) {
    apply();
    const denied = runPolicy(['--app', app, root, base, handler]);
    assert.equal(denied.status, 1, `expected failure for ${label}`);
    assert.match(denied.stderr, /Out-of-scope paths:/u);
    assert.match(denied.stderr, expected);
    restore();
  }

  const wrongAppStep = runPolicy(['--app', app, root, base, `${sibling}/${handler}`]);
  assert.equal(wrongAppStep.status, 1);
  assert.match(wrongAppStep.stderr, /not in the approved base inventory/u);

  write('README.md', '# Committed out of scope\n');
  git('add', 'README.md');
  git('commit', '--quiet', '-m', 'Out-of-scope commit');
  write('README.md', '# Monorepo root\n');
  git('add', 'README.md');
  const revertedCommit = runPolicy(['--app', app, root, base, handler]);
  assert.equal(revertedCommit.status, 1);
  assert.match(revertedCommit.stderr, /Out-of-scope paths:[\s\S]*README\.md/u);
});

test('owenbound-policy and step-scope reject symlinks, parent traversal, hidden/untracked files, and missing base', (t) => {
  const { root, app, sibling, base, git, write, read, runPolicy } = embeddedWorkspace(t);
  const original = read(`${app}/${handler}`);

  // Parent traversal & malformed --app paths
  for (const badApp of [
    '../outside', 'apps/../orders', '/abs/orders', '.', './apps/orders',
    'apps/orders/', '.git', '.hidden/orders', 'apps/node_modules', 'apps/dist', '',
  ]) {
    assert.equal(isAppPath(badApp), false);
    assert.throws(() => resolveAppScope(root, badApp), /Invalid --app path/u);
    const lintDenied = runPolicy(['lint', '--app', badApp, root]);
    assert.equal(lintDenied.status, 1);
    const scopeDenied = runPolicy(['--app', badApp, root, base, handler]);
    assert.equal(scopeDenied.status, 1);
  }

  // Duplicate --app and traversal in step path
  const duplicateFlag = runPolicy(['--app', app, '--app', sibling, root, base, handler]);
  assert.equal(duplicateFlag.status, 1);
  assert.match(duplicateFlag.stderr, /at most once/u);
  const stepTraversal = runPolicy(['--app', app, root, base, '../other/steps/normalize-message/run.ts']);
  assert.equal(stepTraversal.status, 1);

  // Subdirectory passed as candidate checkout root
  const subdirCheckout = runPolicy(['--app', app, join(root, app), base, handler]);
  assert.equal(subdirCheckout.status, 1);
  assert.match(subdirCheckout.stderr, /candidate checkout root/u);
  assert.throws(() => checkStepScope(join(root, app), base, handler, { app }), /candidate checkout root/u);

  // Missing base commit / short SHA / branch name
  const missingSha = runPolicy(['--app', app, root, '0'.repeat(40), handler]);
  assert.equal(missingSha.status, 1);
  assert.match(missingSha.stderr, /missing from the candidate checkout/u);
  for (const badBase of ['main', base.slice(0, 12)]) {
    const denied = runPolicy(['--app', app, root, badBase, handler]);
    assert.equal(denied.status, 1);
    assert.match(denied.stderr, /full approved base commit SHA/u);
  }

  // Symlinked --app directory and intermediate symlink
  symlinkSync('orders', join(root, 'apps/linked-orders'));
  const linkedAppLint = runPolicy(['lint', '--app', 'apps/linked-orders', root]);
  assert.equal(linkedAppLint.status, 1);
  assert.match(linkedAppLint.stderr, /Expected a real directory for --app path/u);
  rmSync(join(root, 'apps/linked-orders'));

  symlinkSync('apps', join(root, 'linked-apps'));
  const linkedParentLint = runPolicy(['lint', '--app', 'linked-apps/orders', root]);
  assert.equal(linkedParentLint.status, 1);
  assert.match(linkedParentLint.stderr, /Expected a real directory for --app path/u);
  rmSync(join(root, 'linked-apps'));

  // Symlinked step file and executable step file
  rmSync(join(root, `${app}/${handler}`));
  symlinkSync('contract.ts', join(root, `${app}/${handler}`));
  const linkedStep = runPolicy(['--app', app, root, base, handler]);
  assert.equal(linkedStep.status, 1);
  assert.match(linkedStep.stderr, /regular, non-executable file/u);
  rmSync(join(root, `${app}/${handler}`));
  write(`${app}/${handler}`, original);
  chmodSync(join(root, `${app}/${handler}`), 0o755);
  const execStep = runPolicy(['--app', app, root, base, handler]);
  assert.equal(execStep.status, 1);
  assert.match(execStep.stderr, /regular, non-executable file/u);
  chmodSync(join(root, `${app}/${handler}`), 0o644);

  // Untracked files, hidden dotfiles, gitignored files, sibling node_modules, untracked symlinks
  for (const [label, create, cleanup, expected] of [
    ['root hidden untracked file', () => write('.env', 'SECRET=1\n'), () => rmSync(join(root, '.env')), /\.env/u],
    ['app hidden untracked file', () => write(`${app}/.secret`, 'x\n'), () => rmSync(join(root, `${app}/.secret`)), /\.secret/u],
    ['gitignored untracked file', () => {
      write('.git/info/exclude', 'ignored.ts\n');
      write('ignored.ts', 'export const x = 1;\n');
    }, () => {
      write('.git/info/exclude', '');
      rmSync(join(root, 'ignored.ts'));
    }, /ignored\.ts/u],
    ['sibling node_modules untracked file', () => write(`${sibling}/node_modules/rogue/index.js`, 'export {};\n'), () => rmSync(join(root, `${sibling}/node_modules`), { recursive: true, force: true }), /apps\/other\/node_modules/u],
    ['untracked symlink at root', () => symlinkSync('README.md', join(root, 'link.md')), () => rmSync(join(root, 'link.md')), /link\.md/u],
  ]) {
    create();
    const denied = runPolicy(['--app', app, root, base, handler]);
    assert.equal(denied.status, 1, `expected failure for ${label}`);
    assert.match(denied.stderr, /Out-of-scope paths:/u);
    assert.match(denied.stderr, expected);
    cleanup();
  }

  // Hidden tracked paths (--assume-unchanged and --skip-worktree)
  for (const [flag, target] of [['--assume-unchanged', 'README.md'], ['--skip-worktree', `${sibling}/${handler}`]]) {
    git('update-index', flag, target);
    const hiddenDenied = runPolicy(['--app', app, root, base, handler]);
    assert.equal(hiddenDenied.status, 1, `expected failure for ${flag} on ${target}`);
    assert.match(hiddenDenied.stderr, /Hidden paths:/u);
    git('update-index', flag.replace('--', '--no-'), target);
  }
});
