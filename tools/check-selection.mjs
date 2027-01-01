import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  closeSync, constants, existsSync, fstatSync, globSync, lstatSync, openSync, readFileSync, readlinkSync, realpathSync, statSync,
} from 'node:fs';
import { join, posix } from 'node:path';

const stepScopeUrl = new URL('./step-scope.mjs', import.meta.url);
const stepScopeModule = existsSync(stepScopeUrl) ? await import(stepScopeUrl.href) : null;

export const verificationPlanSchema = 'owenbound.verification-plan.v1';

const policyFilename = '.owenbound-policy.json';
const examplePolicy = /^examples\/.+\/\.owenbound-policy\.json$/u;
const pathPattern = /^(?:[a-zA-Z0-9_.-]+\/)*[a-zA-Z0-9_.-]+$/u;
const entries = (output) => output.split('\0').filter(Boolean);
const isNpmLockfile = (path) => posix.basename(path) === 'package-lock.json';
const isPnpmLockfile = (path) => posix.basename(path) === 'pnpm-lock.yaml';
const isPnpmWorkspace = (path) => posix.basename(path) === 'pnpm-workspace.yaml';
const isDependencyTrigger = (path) => isNpmLockfile(path) || isPnpmLockfile(path) || isPnpmWorkspace(path);
const dependencyTriggerCode = (path) => {
  if (isNpmLockfile(path)) return 'npm-lockfile-changed';
  if (isPnpmLockfile(path)) return 'pnpm-lockfile-changed';
  return 'pnpm-workspace-changed';
};
const gitEnvironment = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('GIT_')));

class PlanFallback extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function git(root, ...args) {
  return execFileSync('git', [
    '--no-replace-objects', '--literal-pathspecs', '-c', 'core.filemode=true',
    '-c', 'core.fsmonitor=false', ...args,
  ], { cwd: root, env: gitEnvironment, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
}

export function checkBaseline(root, requested) {
  if (requested !== undefined) return git(root, 'rev-parse', '--verify', '--end-of-options', `${requested}^{commit}`).trim();
  for (const upstream of ['refs/remotes/origin/main', 'refs/heads/main', '@{upstream}']) {
    let bases;
    try {
      bases = git(root, 'merge-base', '--all', 'HEAD', upstream).trim().split('\n');
    } catch {
      continue;
    }
    if (bases.length === 1) return bases[0];
    throw new Error(`More than one merge base exists for ${upstream}. Supply an approved --base revision.`);
  }
  throw new Error('No verification baseline is available. Supply --base with an approved Git revision.');
}

export function gitCheckout(root) {
  return {
    treeRoot: git(root, 'rev-parse', '--show-toplevel').trimEnd(),
    prefix: git(root, 'rev-parse', '--show-prefix').replace(/\n$/u, ''),
  };
}

function untrackedExcludes(prefix, examples) {
  const excludes = new Set(['node_modules/', 'dist/', `${prefix}node_modules/`, `${prefix}dist/`]);
  if (examples) {
    excludes.add(`${prefix}.dev/workerd/node_modules/`);
    excludes.add(`${prefix}.owenloop/`);
  }
  return [...excludes];
}

function untrackedPaths(treeRoot, prefix, examples) {
  return entries(git(treeRoot, 'ls-files', '--others', '-z', '--exclude=*.tgz', '--exclude=.DS_Store',
    ...untrackedExcludes(prefix, examples).map((path) => `--exclude=/${path}`))).sort();
}

export function changedPaths(root, baseline, { examples = false } = {}) {
  const { treeRoot, prefix } = gitCheckout(root);
  const diff = [
    'diff', '--no-relative', '--no-renames', '--no-ext-diff', '--no-textconv', '--ignore-submodules=none', '--name-only', '-z',
  ];
  const paths = [
    ...entries(git(treeRoot, ...diff, baseline, 'HEAD', '--')),
    ...entries(git(treeRoot, ...diff, '--cached', baseline, '--')),
    ...entries(git(treeRoot, ...diff, baseline, '--')),
    ...untrackedPaths(treeRoot, prefix, examples),
  ];
  return [...new Set(paths.map((path) => posix.relative(prefix || '.', path)))].sort();
}

function rawDiffPairs(output) {
  const tokens = output.split('\0');
  if (tokens.at(-1) === '') tokens.pop();
  const pairs = [];
  for (let index = 0; index + 1 < tokens.length; index += 2) {
    pairs.push({ meta: tokens[index], path: tokens[index + 1] });
  }
  return pairs.sort((left, right) => left.path.localeCompare(right.path));
}

function readRegularBytesNoFollow(absolute, expectedStat) {
  const fd = openSync(absolute, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.dev !== expectedStat.dev || opened.ino !== expectedStat.ino) {
      return undefined;
    }
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

function hashWorkingTreePath(hash, treeRoot, relativePath) {
  hash.update(`path:${relativePath}\0`);
  const parts = relativePath.split('/');
  let current = treeRoot;
  for (let index = 0; index < parts.length - 1; index += 1) {
    current = join(current, parts[index]);
    const dirStat = lstatSync(current, { throwIfNoEntry: false });
    if (!dirStat) {
      hash.update('missing-ancestor\0');
      return;
    }
    if (dirStat.isSymbolicLink()) {
      hash.update(`symlink-ancestor:${parts.slice(0, index + 1).join('/')}:`);
      hash.update(readlinkSync(current));
      hash.update('\0');
      return;
    }
    if (!dirStat.isDirectory()) {
      hash.update(`non-directory-ancestor:${parts.slice(0, index + 1).join('/')}\0`);
      return;
    }
  }
  const absolute = join(current, parts[parts.length - 1]);
  const stat = lstatSync(absolute, { throwIfNoEntry: false });
  if (!stat) {
    hash.update('missing\0');
    return;
  }
  hash.update(`mode:${stat.mode.toString(8)}\0`);
  if (stat.isSymbolicLink()) {
    hash.update('symlink:');
    hash.update(readlinkSync(absolute));
    hash.update('\0');
  } else if (stat.isFile()) {
    const content = readRegularBytesNoFollow(absolute, stat);
    if (content === undefined) {
      hash.update('changed-during-read\0');
      return;
    }
    hash.update(`file:${content.length}:`);
    hash.update(content);
    hash.update('\0');
  } else if (stat.isDirectory()) {
    hash.update('directory\0');
  } else {
    hash.update('special\0');
  }
}

export function candidateStatus(root, { examples = false } = {}) {
  let treeRoot;
  let prefix;
  try {
    ({ treeRoot, prefix } = gitCheckout(root));
  } catch {
    return { head: null, dirty: null, statusDigest: null, untrackedCount: null };
  }
  let head = null;
  try {
    head = git(treeRoot, 'rev-parse', '--verify', 'HEAD^{commit}').trim();
  } catch {
    head = null;
  }
  const diffRaw = [
    'diff', '--raw', '--no-abbrev', '--no-relative', '--no-renames', '--no-ext-diff', '--no-textconv',
    '--ignore-submodules=none', '-z',
  ];
  const staged = rawDiffPairs(git(treeRoot, ...diffRaw, '--cached', '--'));
  const unstaged = rawDiffPairs(git(treeRoot, ...diffRaw, '--'));
  const unmerged = entries(git(treeRoot, 'ls-files', '--unmerged', '-z')).sort();
  const hidden = entries(git(treeRoot, 'ls-files', '-v', '-z')).filter((entry) => /^[a-zS] /u.test(entry)).sort();
  const untracked = untrackedPaths(treeRoot, prefix, examples);
  const dirty = staged.length > 0 || unstaged.length > 0 || unmerged.length > 0 || hidden.length > 0 || untracked.length > 0;

  const hash = createHash('sha256');
  hash.update(`head:${head ?? ''}\0`);
  hash.update('staged\0');
  for (const { meta, path } of staged) hash.update(`${meta}\0${path}\0`);
  hash.update('unstaged\0');
  for (const { meta, path } of unstaged) {
    hash.update(`${meta}\0`);
    hashWorkingTreePath(hash, treeRoot, path);
  }
  hash.update('unmerged\0');
  for (const entry of unmerged) hash.update(`${entry}\0`);
  hash.update('hidden\0');
  for (const entry of hidden) {
    hash.update(`${entry}\0`);
    hashWorkingTreePath(hash, treeRoot, entry.slice(2));
  }
  hash.update('untracked\0');
  for (const path of untracked) hashWorkingTreePath(hash, treeRoot, path);

  return {
    head,
    dirty,
    statusDigest: `sha256:${hash.digest('hex')}`,
    untrackedCount: untracked.length,
  };
}

function need(condition, message, code = 'invalid-baseline-inventory') {
  if (!condition) throw new PlanFallback(code, message);
}

function ownedPath(app, path) {
  need(typeof path === 'string' && pathPattern.test(path) &&
    !path.split('/').some((component) => component === '.' || component === '..'),
  `Invalid verification path in ${app}: ${JSON.stringify(path)}`);
  return posix.join(app, path);
}

function paths(app, value, label, { optional = false } = {}) {
  if (optional && value === undefined) return [];
  need(Array.isArray(value) && (optional || value.length > 0), `Missing ${label} in ${app}`);
  const paths = value.map((path) => ownedPath(app, path));
  need(new Set(paths).size === paths.length, `Duplicate ${label} in ${app}`);
  return paths;
}

function registeredWorkflowSuites(app, { path, acceptance, integration }) {
  return [
    ...paths(app, acceptance, `whole-workflow acceptance for ${path}`),
    ...paths(app, integration, `integration suites for ${path}`, { optional: true }),
  ];
}

function baselineInventory(root, baseline, examples) {
  const { treeRoot, prefix } = gitCheckout(root);
  const scope = examples ? `${prefix}examples` : prefix.replace(/\/$/u, '');
  const tree = new Map(entries(git(treeRoot, 'ls-tree', '-r', '-z', baseline, '--', ...(scope ? [scope] : []))).map((entry) => {
    const tab = entry.indexOf('\t');
    return [entry.slice(tab + 1 + prefix.length), entry.slice(0, tab)];
  }));
  const regular = (file) => /^100644 blob [0-9a-f]+$/u.test(tree.get(file) ?? '');
  const manifests = examples ? [...tree.keys()].filter((path) => examplePolicy.test(path)) : [policyFilename];
  need(manifests.length > 0, 'The baseline has no enrolled workflow ownership inventories');

  const sources = new Map();
  const units = new Map();
  const workflows = new Map();
  for (const manifest of manifests) {
    const app = posix.dirname(manifest);
    need(regular(manifest), `Baseline inventory is not a regular file: ${manifest}`);
    const { isolation } = JSON.parse(git(treeRoot, 'show', `${baseline}:${prefix}${manifest}`));
    need(Array.isArray(isolation?.steps) && isolation.steps.length > 0 &&
      Array.isArray(isolation.workflows) && isolation.workflows.length > 0,
    `Baseline verification enrollment is incomplete: ${manifest}`);

    for (const step of isolation.steps) {
      const handler = ownedPath(app, step.path);
      const suites = paths(app, step.unit, `unit suites for ${handler}`);
      need(!units.has(handler), `Duplicate step enrollment: ${handler}`);
      units.set(handler, suites);
      for (const file of [handler, ...(step.private ?? []).map((path) => ownedPath(app, path))]) {
        need(regular(file) && !sources.has(file), `Missing or multiply owned baseline implementation: ${file}`);
        sources.set(file, handler);
      }
    }

    for (const workflow of isolation.workflows) {
      const file = ownedPath(app, workflow.path);
      need(regular(file) && !workflows.has(file), `Missing or duplicate baseline workflow: ${file}`);
      workflows.set(file, {
        handlers: paths(app, workflow.steps, `step enrollment for ${file}`),
        suites: registeredWorkflowSuites(app, workflow),
      });
    }
  }

  const acceptance = new Map([...units.keys()].map((handler) => [handler, []]));
  const registered = new Set([...units.values()].flat());
  need(registered.size === [...units.values()].flat().length, 'A unit suite has more than one owner');
  const workflowSuites = new Set();
  for (const [file, workflow] of workflows) {
    for (const handler of workflow.handlers) {
      need(units.has(handler), `Missing unit enrollment for ${handler} in ${file}`);
      acceptance.get(handler).push(...workflow.suites);
    }
    for (const suite of workflow.suites) {
      need(!registered.has(suite), `A suite has both unit and whole-workflow claims: ${suite}`);
      workflowSuites.add(suite);
    }
  }
  for (const [handler, suites] of acceptance) {
    need(suites.length > 0, `No consuming workflow is enrolled for ${handler}`);
  }
  for (const file of [...registered, ...workflowSuites]) {
    need(regular(file), `Missing baseline verification suite: ${file}`);
  }
  return { sources, units, workflows, acceptance, suites: [...registered, ...workflowSuites].sort() };
}

function isRegularCandidate(root, file) {
  const parts = file.split('/');
  const source = parts.pop();
  let directory = root;
  for (const part of parts) {
    directory = join(directory, part);
    if (!lstatSync(directory, { throwIfNoEntry: false })?.isDirectory()) return false;
  }
  const stat = lstatSync(join(directory, source), { throwIfNoEntry: false });
  return stat?.isFile() && (stat.mode & 0o111) === 0;
}

function isSafeDocCandidate(root, file) {
  const parts = file.split('/');
  const source = parts.pop();
  let directory = root;
  for (const part of parts) {
    directory = join(directory, part);
    const stat = lstatSync(directory, { throwIfNoEntry: false });
    if (!stat) return true;
    if (!stat.isDirectory()) return false;
  }
  const stat = lstatSync(join(directory, source), { throwIfNoEntry: false });
  if (!stat) return true;
  return stat.isFile() && (stat.mode & 0o111) === 0;
}

export function resolveCheckScope(root, app) {
  if (app === undefined) {
    if (stepScopeModule) {
      const scope = stepScopeModule.resolveAppScope(root, undefined);
      return { ...scope, app: null };
    }
    const rootStat = statSync(root, { throwIfNoEntry: false });
    if (!rootStat?.isDirectory()) {
      throw new Error('Provide an existing checkout root directory.');
    }
    const realRoot = realpathSync(root);
    return {
      checkoutRoot: realRoot,
      appRoot: realRoot,
      appPrefix: '',
      toRepoPath: (path) => path,
      extraOutputs: [],
      app: null,
    };
  }
  if (!stepScopeModule) {
    throw new Error('Missing tools/step-scope.mjs required for --app scope resolution.');
  }
  const toplevel = stepScopeModule.gitToplevel(root);
  if (toplevel && realpathSync(root) !== realpathSync(toplevel)) {
    throw new Error('Provide the repository checkout root when using --app <root-rel>.');
  }
  const scope = stepScopeModule.resolveAppScope(root, app);
  return { ...scope, app };
}

function planChecksDetailed(root, { base, full = false, examples = false, app } = {}) {
  if (app !== undefined && examples) {
    throw new Error('--app cannot be combined with examples mode.');
  }
  const scope = resolveCheckScope(root, app);
  const targetRoot = scope.appRoot;
  let baseline;
  let changed;
  const all = (fallbackReasons) => ({
    mode: 'full',
    baseline,
    changed,
    fallbackReasons,
    selected: [],
    deferred: [],
    enrolledSuites: null,
  });
  const singleFallback = (code, message) => all([{ code, message }]);
  try {
    baseline = checkBaseline(targetRoot, base);
    changed = changedPaths(targetRoot, baseline, { examples });
  } catch (error) {
    return full
      ? singleFallback('explicit-full', 'Full verification explicitly requested')
      : singleFallback('baseline-unavailable', `Cannot compare with the baseline: ${error.message}`);
  }
  if (full) return singleFallback('explicit-full', 'Full verification explicitly requested');
  const changedTriggers = changed.filter(isDependencyTrigger);
  if (changedTriggers.length > 0) {
    return all(changedTriggers.map((trigger) => ({
      code: dependencyTriggerCode(trigger),
      message: `Changed path requires the full suite: ${trigger}`,
    })));
  }

  try {
    const { treeRoot } = gitCheckout(targetRoot);
    need(!entries(git(treeRoot, 'ls-files', '-v', '-z')).some((entry) => /^[a-zS] /u.test(entry)),
      'The checkout has hidden tracked paths', 'hidden-tracked-paths');
    need(git(treeRoot, 'ls-files', '--unmerged', '-z') === '',
      'The checkout has unresolved merge paths', 'unmerged-paths');
    let inventory;
    try {
      inventory = baselineInventory(targetRoot, baseline, examples);
    } catch (error) {
      throw error instanceof PlanFallback ? error : new PlanFallback('invalid-baseline-inventory', error.message);
    }
    const enrolled = new Set(inventory.suites);
    const unenrolled = discoverTests(targetRoot, examples ? 'examples' : '.').filter((file) => !enrolled.has(file));
    need(unenrolled.length === 0,
      `Unenrolled suites require full verification: ${unenrolled.join(', ')}`, 'unenrolled-suites');
    const selected = new Map();
    const select = (suite, code, reason) => {
      if (!selected.has(suite)) selected.set(suite, { reasons: new Set(), reasonCodes: new Set() });
      selected.get(suite).reasons.add(reason);
      selected.get(suite).reasonCodes.add(code);
    };
    for (const file of changed) {
      if (/^(?:README\.md|docs\/(?:[a-zA-Z0-9_.-]+\/)*[a-zA-Z0-9_.-]+\.md)$/u.test(file) ||
        examples && /^examples\/(?:[a-zA-Z0-9_.-]+\/)+README\.md$/u.test(file)) {
        if (!isSafeDocCandidate(targetRoot, file)) {
          return singleFallback('doc-file-changed-type', `Documentation path has unsupported file type: ${file}`);
        }
        continue;
      }
      const handler = inventory.sources.get(file);
      const workflow = inventory.workflows.get(file);
      if (!handler && !workflow && !enrolled.has(file)) {
        return singleFallback('unclassified-path-changed', `Changed path requires the full suite: ${file}`);
      }
      if (!isRegularCandidate(targetRoot, file)) {
        return singleFallback('enrolled-file-changed-type', `Enrolled file was removed or changed file type: ${file}`);
      }
      if (enrolled.has(file)) select(file, 'registered-test-changed', `Registered test changed: ${file}`);
      if (handler) {
        for (const suite of inventory.units.get(handler)) {
          select(suite, 'step-implementation-changed', `Changes to step implementation ${handler}`);
        }
        for (const suite of inventory.acceptance.get(handler)) {
          select(suite, 'workflow-schedules-changed-step', `Workflow schedules changed step ${handler}`);
        }
      }
      if (workflow) {
        for (const suite of workflow.suites) {
          select(suite, 'workflow-source-changed', `Workflow source changed: ${file}`);
        }
      }
    }
    for (const suite of inventory.suites) {
      need(isRegularCandidate(targetRoot, suite),
        `Enrolled candidate suite is missing or has changed file type: ${suite}`, 'enrolled-suite-changed-type');
    }
    return {
      mode: 'selective',
      baseline,
      changed,
      fallbackReasons: [],
      selected: inventory.suites.filter((suite) => selected.has(suite)).map((file) => ({
        file,
        reasons: [...selected.get(file).reasons],
        reasonCodes: [...selected.get(file).reasonCodes],
      })),
      deferred: inventory.suites.filter((suite) => !selected.has(suite)),
      enrolledSuites: inventory.suites.length,
    };
  } catch (error) {
    return singleFallback(error instanceof PlanFallback ? error.code : 'selection-error', error.message);
  }
}

export function planChecks(root, options = {}) {
  const detailed = planChecksDetailed(root, options);
  return {
    mode: detailed.mode,
    baseline: detailed.baseline,
    changed: detailed.changed,
    reasons: detailed.fallbackReasons.map(({ message }) => message),
    selected: detailed.selected.map(({ file, reasons }) => ({ file, reasons })),
    deferred: detailed.deferred,
  };
}

export function discoverTests(root, directory = '.') {
  const extensions = ['js', 'mjs', 'cjs', 'ts', 'mts', 'cts'];
  return globSync(extensions.map((extension) => posix.join(directory, `**/*.test.${extension}`)), {
    cwd: root,
    exclude: ['**/node_modules', '**/.git', '**/dist'],
  }).map((path) => path.split('\\').join('/')).sort();
}

export function fullSuites(root, manifest = policyFilename) {
  const app = posix.dirname(manifest);
  need(isRegularCandidate(root, manifest), `Owner inventory is missing or is not a regular file: ${manifest}`);
  const { isolation } = JSON.parse(readFileSync(join(root, manifest), 'utf8'));
  const suites = [
    ...isolation.steps.flatMap((step) => paths(app, step.unit, `unit suites for ${step.path}`)),
    ...isolation.workflows.flatMap((workflow) => registeredWorkflowSuites(app, workflow)),
  ];
  return [...new Set([...suites, ...discoverTests(root, app)])].sort();
}

const REMOTE_AUTH_ENV_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/u;
const REMOTE_LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

function sanitizeRemoteUrlSync(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('--remote-receipt-store must be a valid https:// or http://localhost URL');
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('--remote-receipt-store URL must not contain embedded credentials');
  }
  if (parsed.search !== '' || parsed.hash !== '') {
    throw new Error('--remote-receipt-store URL must not contain query parameters or fragments');
  }
  const protocol = parsed.protocol.toLowerCase();
  const hostname = parsed.hostname.toLowerCase();
  if (protocol === 'http:') {
    if (!REMOTE_LOOPBACK_HOSTS.has(hostname)) {
      throw new Error(`--remote-receipt-store refuses non-HTTPS remote URL (${parsed.origin}); use https:// or a localhost URL`);
    }
  } else if (protocol !== 'https:') {
    throw new Error(`--remote-receipt-store requires https:// or http://localhost URL (got ${protocol})`);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/u, '')}`;
}

export function normalizeReceiptOptions(options = {}) {
  const receiptStore = options.receiptStore ?? options['receipt-store'];
  const remoteReceiptStoreRaw = options.remoteReceiptStore ?? options['remote-receipt-store'];
  const remoteReceiptAuthEnv = options.remoteReceiptAuthEnv ?? options['remote-receipt-auth-env'];
  const allowUnsignedRemote = Boolean(options.allowUnsignedRemote ?? options['allow-unsigned-remote']);
  const useReceipts = Boolean(options.useReceipts ?? options['use-receipts']);
  const writeReceipts = Boolean(options.writeReceipts ?? options['write-receipts']);
  const verifyKey = options.verifyKey ?? options['verify-key'];
  const signKey = options.signKey ?? options['sign-key'];

  if (receiptStore !== undefined && (typeof receiptStore !== 'string' || receiptStore.trim().length === 0)) {
    throw new Error('--receipt-store requires a non-empty directory path');
  }
  if (remoteReceiptStoreRaw !== undefined && (typeof remoteReceiptStoreRaw !== 'string' || remoteReceiptStoreRaw.trim().length === 0)) {
    throw new Error('--remote-receipt-store requires a non-empty https:// or http://localhost URL');
  }

  const remoteReceiptStore = remoteReceiptStoreRaw !== undefined ? sanitizeRemoteUrlSync(remoteReceiptStoreRaw) : null;
  const hasStore = Boolean(receiptStore || remoteReceiptStore);

  if (useReceipts && !hasStore) {
    throw new Error('--use-receipts requires --receipt-store <dir> or --remote-receipt-store <url>');
  }
  if (writeReceipts && !hasStore) {
    throw new Error('--write-receipts requires --receipt-store <dir> or --remote-receipt-store <url>');
  }
  if (verifyKey && (!hasStore || !useReceipts)) {
    throw new Error('--verify-key requires --use-receipts and --receipt-store <dir> or --remote-receipt-store <url>');
  }
  if (signKey && (!hasStore || !writeReceipts)) {
    throw new Error('--sign-key requires --write-receipts and --receipt-store <dir> or --remote-receipt-store <url>');
  }
  if (remoteReceiptAuthEnv !== undefined) {
    if (!remoteReceiptStore) {
      throw new Error('--remote-receipt-auth-env requires --remote-receipt-store <url>');
    }
    if (typeof remoteReceiptAuthEnv !== 'string' || !REMOTE_AUTH_ENV_PATTERN.test(remoteReceiptAuthEnv)) {
      throw new Error('--remote-receipt-auth-env must be a valid environment variable name');
    }
  }
  if (allowUnsignedRemote && !remoteReceiptStore) {
    throw new Error('--allow-unsigned-remote requires --remote-receipt-store <url>');
  }
  if (allowUnsignedRemote && verifyKey) {
    throw new Error('--allow-unsigned-remote cannot be combined with --verify-key');
  }
  if (remoteReceiptStore) {
    if (useReceipts && !verifyKey && !allowUnsignedRemote) {
      throw new Error('--remote-receipt-store with --use-receipts requires --verify-key <pub.pem> or explicit --allow-unsigned-remote');
    }
    if (!useReceipts && writeReceipts && !signKey && !allowUnsignedRemote) {
      throw new Error('--remote-receipt-store with --write-receipts requires --sign-key <priv.pem> or explicit --allow-unsigned-remote');
    }
    if (!useReceipts && !writeReceipts && !allowUnsignedRemote) {
      throw new Error(
        '--remote-receipt-store requires --verify-key <pub.pem> (with --use-receipts), --sign-key <priv.pem> (with --write-receipts), or explicit --allow-unsigned-remote',
      );
    }
  }

  const storeKind = receiptStore && remoteReceiptStore
    ? 'composite'
    : remoteReceiptStore
      ? 'remote'
      : receiptStore
        ? 'local'
        : null;

  const enabled = Boolean(
    receiptStore ||
    remoteReceiptStore ||
    remoteReceiptAuthEnv ||
    allowUnsignedRemote ||
    useReceipts ||
    writeReceipts ||
    verifyKey ||
    signKey,
  );
  return {
    enabled,
    storeKind,
    receiptStore: receiptStore ?? null,
    remoteReceiptStore,
    remoteReceiptAuthEnv: remoteReceiptAuthEnv ?? null,
    allowUnsignedRemote,
    useReceipts,
    writeReceipts,
    verifyKey: verifyKey ?? null,
    signKey: signKey ?? null,
  };
}

export async function evaluateVerificationReceipts(root, files, options = {}) {
  const config = normalizeReceiptOptions(options);
  if (!config.enabled) return null;
  const scope = resolveCheckScope(root, options.app);

  const { createConfiguredReceiptStore, nodeReceiptCrypto } = await import('./receipt-store.mjs');
  const { computeSubjectClosures } = await import('./receipt-closure.mjs');

  const {
    store,
    storeKind,
    localStore,
    remoteStore,
    verifyKey: loadedVerifyKey,
    signKey: loadedSignKey,
  } = createConfiguredReceiptStore(config, {
    root: scope.checkoutRoot,
    app: options.app,
    crypto: nodeReceiptCrypto,
    ...(options.env !== undefined ? { env: options.env } : {}),
    ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
    ...(options.remoteTimeoutMs !== undefined ? { timeoutMs: options.remoteTimeoutMs } : {}),
    ...(options.remoteMaxBytes !== undefined ? { maxBytes: options.remoteMaxBytes } : {}),
  });

  const closureBatch = await computeSubjectClosures(root, files, {
    examples: Boolean(options.examples),
    crypto: nodeReceiptCrypto,
    app: options.app,
  });

  const lintFailed = options.lintStatus !== undefined && options.lintStatus !== 'passed';
  const reused = [];
  const misses = [];
  const filesToRun = [];
  let ineligible = 0;

  for (const file of files) {
    const closure = closureBatch.closures.get(file);
    if (!closure || !closure.eligible) {
      ineligible += 1;
      filesToRun.push(file);
      misses.push({
        file,
        subjectKind: closure?.subjectKind ?? null,
        identityDigest: null,
        reason: closure?.reason ?? 'closure-unavailable',
        message: closure?.message ?? `Receipt closure unavailable for ${file}`,
      });
      continue;
    }

    if (lintFailed) {
      filesToRun.push(file);
      misses.push({
        file,
        subjectKind: closure.subjectKind,
        identityDigest: closure.identityDigest,
        reason: 'lint-failed',
        message: 'Application isolation lint failed; receipts cannot be reused',
      });
      continue;
    }

    if (closure.dirty) {
      filesToRun.push(file);
      misses.push({
        file,
        subjectKind: closure.subjectKind,
        identityDigest: closure.identityDigest,
        reason: closure.reason ?? 'dirty-subject',
        message: closure.message ?? `Dirty checkout affects ${file}`,
      });
      continue;
    }

    if (!config.useReceipts) {
      filesToRun.push(file);
      misses.push({
        file,
        subjectKind: closure.subjectKind,
        identityDigest: closure.identityDigest,
        reason: 'reuse-disabled',
        message: 'Receipt reuse is disabled (--use-receipts not set)',
      });
      continue;
    }

    const lookup = await store.lookup(closure.identityDigest, {
      ...(loadedVerifyKey ? { publicKey: loadedVerifyKey.publicKey, requireSignature: true } : {}),
    });
    if (lookup.status === 'hit') {
      reused.push({
        file,
        subjectKind: closure.subjectKind,
        identityDigest: closure.identityDigest,
        receiptDigest: lookup.receipt.integrity.digest,
        signed: lookup.signed,
        signatureVerified: lookup.signatureVerified,
        ...(lookup.keyId !== undefined ? { keyId: lookup.keyId } : {}),
        recordedAt: lookup.receipt.provenance.recordedAt,
      });
    } else {
      filesToRun.push(file);
      misses.push({
        file,
        subjectKind: closure.subjectKind,
        identityDigest: closure.identityDigest,
        reason: lookup.reason,
        message: lookup.message,
      });
    }
  }

  return {
    plan: {
      enabled: true,
      storeKind,
      store: localStore ? localStore.rootDir : null,
      remote: remoteStore ? remoteStore.baseUrl : null,
      allowUnsignedRemote: config.allowUnsignedRemote,
      useReceipts: config.useReceipts,
      writeReceipts: config.writeReceipts,
      requireSignature: Boolean(loadedVerifyKey),
      verifyKeyId: loadedVerifyKey?.keyId ?? null,
      summary: {
        checked: files.length,
        reused: reused.length,
        toRun: filesToRun.length,
        ineligible,
      },
      reused,
      misses,
    },
    store,
    signKey: loadedSignKey,
    filesToRun,
    closureBatch,
  };
}

export function reportPlan(plan, files, receiptEvaluation = null) {
  console.log(`Verification mode: ${plan.mode}`);
  if (plan.baseline) console.log(`Baseline: ${plan.baseline}`);
  if (!plan.changed) console.log('Changed paths: baseline comparison unavailable');
  else if (plan.changed.length === 0) console.log('Changed paths: none detected');
  for (const path of plan.changed ?? []) console.log(`Changed ${JSON.stringify(path)}`);
  for (const reason of plan.reasons) console.log(`Full verification: ${reason}`);
  const reusedByFile = new Map((receiptEvaluation?.plan.reused ?? []).map((entry) => [entry.file, entry]));
  for (const { file, reasons } of plan.selected) {
    const reused = reusedByFile.get(file);
    if (reused) console.log(`Reuse ${file} — verified receipt ${reused.identityDigest}`);
    else console.log(`Run ${file} — ${reasons.join('; ')}`);
  }
  if (plan.mode === 'full') {
    for (const file of files) {
      const reused = reusedByFile.get(file);
      if (reused) console.log(`Reuse ${file} — verified receipt ${reused.identityDigest}`);
      else console.log(`Run ${file} — full verification`);
    }
  }
  for (const file of plan.deferred) console.log(`Defer ${file}`);
}

export async function collectStepDependencyReport(root, plan, { examples = false, app } = {}) {
  const scope = resolveCheckScope(root, app);
  const triggers = (plan.changed ?? []).filter(isDependencyTrigger).sort();
  if (triggers.length === 0) {
    return { triggered: false, triggers: [], available: false, affectedSteps: [], limitations: [] };
  }
  const pnpmLimitations = [];
  for (const path of triggers) {
    if (isPnpmLockfile(path)) {
      pnpmLimitations.push(`${path}: pnpm lockfile changes cannot be statically attributed; full verification is required`);
    } else if (isPnpmWorkspace(path)) {
      pnpmLimitations.push(`${path}: pnpm workspace configuration changes cannot be statically attributed; full verification is required`);
    }
  }
  if (!triggers.some(isNpmLockfile)) {
    return {
      triggered: true,
      triggers,
      available: false,
      affectedSteps: [],
      limitations: [...new Set(pnpmLimitations)].sort(),
    };
  }
  try {
    const { buildStepDependencyReport } = await import('./step-dependency-report.mjs');
    const report = buildStepDependencyReport(scope.appRoot, { baseline: plan.baseline, changed: plan.changed, examples });
    return {
      triggered: true,
      triggers,
      available: report.available && pnpmLimitations.length === 0,
      affectedSteps: report.affectedSteps,
      limitations: [...new Set([...report.limitations, ...pnpmLimitations])].sort(),
    };
  } catch (error) {
    return {
      triggered: true,
      triggers,
      available: false,
      affectedSteps: [],
      limitations: [...new Set([`Dependency comparison unavailable: ${error.message}`, ...pnpmLimitations])].sort(),
    };
  }
}

// This diagnostic runs before lint so rejected changes can still be explained.
// It never supplies suites to the test selector or authorizes an import.
export async function reportStepDependencies(root, plan, { examples = false, app } = {}) {
  const report = await collectStepDependencyReport(root, plan, { examples, app });
  if (!report.triggered) return;
  const line = (value) => JSON.stringify(String(value)).slice(1, -1);
  console.log('Step dependency report (advisory)');
  for (const step of report.affectedSteps) {
    console.log(`Affected step ${line(step.path)}`);
    for (const reason of step.reasons) console.log(`  ${line(reason)}`);
    for (const chain of step.before) console.log(`  Before: ${chain.map(line).join(' -> ')}`);
    for (const chain of step.after) console.log(`  After: ${chain.map(line).join(' -> ')}`);
  }
  if (report.available && report.affectedSteps.length === 0) console.log('No confirmed step dependency changes.');
  for (const limitation of report.limitations) console.log(`Coverage: ${line(limitation)}`);
  const hasLockfile = report.triggers.some((path) => isNpmLockfile(path) || isPnpmLockfile(path));
  console.log(hasLockfile ? 'Lockfile changes require full verification.' : 'Workspace changes require full verification.');
}

async function runApplicationLint(root) {
  try {
    const { lintApplication } = await import('./application-isolation.mjs');
    const findings = lintApplication(root);
    return { status: findings.length === 0 ? 'passed' : 'failed', findings };
  } catch (error) {
    return { status: 'failed', findings: [error instanceof Error ? error.message : String(error)] };
  }
}

export async function buildVerificationPlan(root, options = {}) {
  const { base, full = false, examples = false, app } = options;
  const scope = resolveCheckScope(root, app);
  const receiptConfig = normalizeReceiptOptions(options);
  const detailed = planChecksDetailed(root, { base, full, examples, app });
  const candidate = candidateStatus(scope.appRoot, { examples });
  const dependencyReport = await collectStepDependencyReport(root, detailed, { examples, app });
  const lint = await runApplicationLint(scope.appRoot);

  const coverageLimitations = new Set();
  if (!detailed.baseline) coverageLimitations.add('Baseline comparison is unavailable');
  if (candidate.statusDigest === null) coverageLimitations.add('Candidate checkout status is unavailable');
  if (lint.status !== 'passed') coverageLimitations.add('Application isolation lint failed');
  if (dependencyReport.triggered) {
    if (!dependencyReport.available && dependencyReport.limitations.length === 0) {
      coverageLimitations.add('Step dependency attribution is unavailable');
    }
    for (const limitation of dependencyReport.limitations) coverageLimitations.add(limitation);
  }

  let selected = detailed.selected;
  let deferred = detailed.deferred;
  let enrolledSuites = detailed.enrolledSuites;
  const fallbackReasons = [...detailed.fallbackReasons];
  if (detailed.mode === 'full') {
    let files;
    try {
      files = fullSuites(scope.appRoot);
      enrolledSuites = files.length;
    } catch (error) {
      coverageLimitations.add(`Full suite inventory unavailable: ${error instanceof Error ? error.message : String(error)}`);
      enrolledSuites = null;
      try {
        files = discoverTests(scope.appRoot);
      } catch {
        files = [];
      }
    }
    const reasonMessages = fallbackReasons.length > 0 ? fallbackReasons.map(({ message }) => message) : ['Full verification'];
    const reasonCodes = [...new Set(['full-verification', ...fallbackReasons.map(({ code }) => code)])];
    selected = files.map((file) => ({ file, reasons: [...reasonMessages], reasonCodes: [...reasonCodes] }));
    deferred = [];
  }

  let receiptsSection;
  if (receiptConfig.enabled) {
    const evaluated = await evaluateVerificationReceipts(
      root,
      selected.map(({ file }) => file),
      { ...options, app, lintStatus: lint.status },
    );
    receiptsSection = evaluated.plan;
  }

  const limitations = [...coverageLimitations].sort();
  return {
    schema: verificationPlanSchema,
    mode: detailed.mode,
    baseline: {
      requested: base ?? null,
      commit: detailed.baseline ?? null,
    },
    candidate,
    coverage: {
      scope: detailed.mode,
      complete: limitations.length === 0,
      enrolledSuites,
      selectedSuites: selected.length,
      deferredSuites: deferred.length,
      limitations,
    },
    lint,
    dependencyReport,
    changed: detailed.changed ?? null,
    selected,
    deferred,
    fallbackReasons,
    ...(receiptsSection !== undefined ? { receipts: receiptsSection } : {}),
  };
}

export function runTests(root, files) {
  if (files.length === 0) return;
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  execFileSync(process.execPath, [
    '--disable-warning=ExperimentalWarning', '--experimental-strip-types', '--test', '--', ...files,
  ], { cwd: root, env, stdio: 'inherit' });
}

export async function runTestsWithReceipts(root, receiptEvaluation, options = {}) {
  const scope = resolveCheckScope(root, options.app);
  const { filesToRun, store, signKey, closureBatch, plan } = receiptEvaluation;
  if (filesToRun.length === 0) return { executed: [], written: [], skippedWrite: [] };

  if (!plan.writeReceipts) {
    runTests(scope.appRoot, filesToRun);
    return { executed: [...filesToRun], written: [], skippedWrite: [] };
  }

  const { ReceiptConflictError, createVerificationReceipt, nodeReceiptCrypto } = await import('./receipt-store.mjs');
  const { computeSubjectClosures } = await import('./receipt-closure.mjs');

  const executed = [];
  const written = [];
  const skippedWrite = [];

  for (const file of filesToRun) {
    const started = performance.now();
    runTests(scope.appRoot, [file]);
    const durationMs = Math.max(0, Math.round((performance.now() - started) * 100) / 100);
    executed.push(file);

    const preClosure = closureBatch.closures.get(file);
    if (!preClosure || !preClosure.eligible || preClosure.dirty) {
      skippedWrite.push({
        file,
        reason: preClosure?.reason ?? 'ineligible',
        message: preClosure?.message ?? 'Subject is ineligible or dirty; receipt not written',
      });
      continue;
    }

    // Re-verify post-run cleanliness and identity immutability before writing receipt.
    const postBatch = await computeSubjectClosures(root, [file], {
      examples: Boolean(options.examples),
      crypto: nodeReceiptCrypto,
      app: options.app,
    });
    const postClosure = postBatch.closures.get(file);
    if (
      !postClosure ||
      !postClosure.eligible ||
      postClosure.dirty ||
      postClosure.identityDigest !== preClosure.identityDigest
    ) {
      skippedWrite.push({
        file,
        reason: 'mutated-during-run',
        message: `Subject ${file} changed or became dirty during test execution; receipt not written`,
      });
      continue;
    }

    const receipt = await createVerificationReceipt({
      identity: postClosure.identity,
      verdict: {
        status: 'passed',
        exitCode: 0,
        durationMs,
      },
      provenance: {
        recordedAt: new Date().toISOString(),
        commit: postBatch.git.head,
        tool: 'owenbound-check',
        toolVersion: postBatch.toolVersion,
      },
      crypto: nodeReceiptCrypto,
      ...(signKey ? { signing: { keyId: signKey.keyId, privateKey: signKey.privateKey } } : {}),
    });
    let putResult;
    try {
      putResult = await store.put(receipt);
    } catch (error) {
      if (error instanceof ReceiptConflictError) {
        const existing = await store.lookup(receipt.identityDigest, signKey
          ? { publicKey: signKey.publicKey, expectedKeyId: signKey.keyId, requireSignature: true }
          : {});
        if (existing.status === 'hit' && existing.signed === Boolean(signKey)) {
          putResult = {
            status: 'existing',
            identityDigest: receipt.identityDigest,
            receiptDigest: existing.receipt.integrity.digest,
          };
        } else {
          throw error;
        }
      } else {
        throw error;
      }
    }
    written.push({
      file,
      status: putResult.status,
      identityDigest: putResult.identityDigest,
      receiptDigest: putResult.receiptDigest,
    });
  }

  return { executed, written, skippedWrite };
}
