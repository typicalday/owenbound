import { execFileSync } from 'node:child_process';
import { lstatSync, realpathSync, statSync } from 'node:fs';
import { join, posix, relative, sep } from 'node:path';

export const inventoryPath = '.owenbound-policy.json';
const appPathPattern = /^(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*\/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*$/u;
const reservedAppSegments = new Set(['node_modules', 'dist']);

function git(args, cwd) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('GIT_')));
  return execFileSync('git', [
    '--no-replace-objects', '--literal-pathspecs', '-c', 'core.filemode=true',
    '-c', 'core.fsmonitor=false', ...args,
  ], { cwd, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

export function isAppPath(path) {
  return typeof path === 'string' && appPathPattern.test(path) && !path.endsWith('\n') &&
    !path.split('/').some((part) => reservedAppSegments.has(part));
}

export function resolveAppScope(checkoutRoot, app) {
  const rootStat = statSync(checkoutRoot, { throwIfNoEntry: false });
  if (!rootStat?.isDirectory()) {
    throw new Error('Provide an existing checkout root directory.');
  }
  const realRoot = realpathSync(checkoutRoot);
  if (app === undefined) {
    return {
      checkoutRoot: realRoot,
      appRoot: realRoot,
      appPrefix: '',
      toRepoPath: (path) => path,
      extraOutputs: [],
    };
  }
  if (!isAppPath(app)) {
    throw new Error(`Invalid --app path ${JSON.stringify(app)}. Provide a root-relative application directory without traversal or hidden segments.`);
  }
  let current = realRoot;
  for (const part of app.split('/')) {
    current = join(current, part);
    const entry = lstatSync(current, { throwIfNoEntry: false });
    if (!entry?.isDirectory()) {
      throw new Error(`Expected a real directory for --app path ${app}.`);
    }
  }
  const realAppRoot = realpathSync(current);
  if (realAppRoot !== current || relative(realRoot, realAppRoot) !== app.split('/').join(sep)) {
    throw new Error(`Application directory --app ${app} must stay inside the checkout root.`);
  }
  return {
    checkoutRoot: realRoot,
    appRoot: realAppRoot,
    appPrefix: `${app}/`,
    toRepoPath: (path) => posix.join(app, path),
    extraOutputs: [`${app}/node_modules`, `${app}/dist`],
  };
}

export function gitToplevel(directory) {
  try {
    return git(['rev-parse', '--show-toplevel'], directory).trimEnd();
  } catch {
    return undefined;
  }
}

export function approvedCheckout(candidate, base) {
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u.test(base ?? '')) {
    throw new Error('Provide the full approved base commit SHA.');
  }
  const root = gitToplevel(candidate);
  if (!root || realpathSync(candidate) !== realpathSync(root)) {
    throw new Error('Provide the candidate checkout root and its full approved base commit SHA.');
  }
  let resolvedBase;
  try {
    resolvedBase = git(['rev-parse', '--verify', '--end-of-options', `${base}^{commit}`], root).trim();
  } catch {
    throw new Error(`Approved base commit ${base} is missing from the candidate checkout.`);
  }
  if (resolvedBase !== base) {
    throw new Error('Provide the candidate checkout root and its full approved base commit SHA.');
  }
  return root;
}

export function isSourcePath(path) {
  return typeof path === 'string' && /^(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*\/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ts$/u.test(path) &&
    !path.endsWith('.d.ts') && !path.endsWith('\n');
}

export function requireBaselineFile(root, base, path) {
  const entry = git(['ls-tree', '-z', base, '--', path], root);
  if (!/^100644 blob [a-f0-9]+\t/u.test(entry)) {
    throw new Error(`The approved base must contain a regular, non-executable file at ${path}.`);
  }
}

export function readBaselineFile(root, base, path) {
  requireBaselineFile(root, base, path);
  return git(['show', `${base}:${path}`], root);
}

function requireCandidateFile(root, path) {
  const parts = path.split('/');
  for (let length = 1; length < parts.length; length += 1) {
    const directory = join(root, ...parts.slice(0, length));
    if (!lstatSync(directory, { throwIfNoEntry: false })?.isDirectory()) {
      throw new Error(`Retain the real directories leading to ${path}.`);
    }
  }
  const file = lstatSync(join(root, path), { throwIfNoEntry: false });
  if (!file?.isFile() || (file.mode & 0o111) !== 0) {
    throw new Error(`Retain ${path} as a regular, non-executable file.`);
  }
}

export function checkStepScope(root, base, step, extraOutputsOrOptions = []) {
  const checkoutRoot = approvedCheckout(root, base);
  const options = Array.isArray(extraOutputsOrOptions)
    ? { extraOutputs: extraOutputsOrOptions }
    : (extraOutputsOrOptions ?? {});
  const { app, extraOutputs = [] } = options;
  const scope = app === undefined ? undefined : resolveAppScope(checkoutRoot, app);
  if (!isSourcePath(step)) throw new Error('Provide the exact approved TypeScript step path.');
  const repoStep = scope
    ? (step.startsWith(scope.appPrefix) ? step : scope.toRepoPath(step))
    : step;
  if (!isSourcePath(repoStep)) throw new Error('Provide the exact approved TypeScript step path.');
  requireBaselineFile(checkoutRoot, base, repoStep);
  requireCandidateFile(checkoutRoot, repoStep);

  const excludedOutputs = [...new Set([
    'node_modules',
    'dist',
    ...(scope ? scope.extraOutputs : []),
    ...extraOutputs,
  ])];
  const diff = [
    'diff', '--no-relative', '--no-ext-diff', '--no-textconv', '--no-renames',
    '--ignore-submodules=none', '--name-only', '-z',
  ];
  const changed = new Set([
    ...git([...diff, base, 'HEAD', '--'], checkoutRoot).split('\0'),
    ...git([...diff, base, '--'], checkoutRoot).split('\0'),
    ...git([...diff, '--cached', base, '--'], checkoutRoot).split('\0'),
    ...git([
      'ls-files', '-z', '--others',
      ...excludedOutputs.map((directory) => `--exclude=/${directory}/`),
    ], checkoutRoot).split('\0'),
  ]);
  changed.delete('');
  changed.delete(repoStep);
  if (changed.size > 0) {
    const paths = [...changed].sort().map((path) => `- ${JSON.stringify(path)}`).join('\n');
    throw new Error(`Only ${repoStep} may change. Out-of-scope paths:\n${paths}`);
  }
  if (git(['ls-files', '--unmerged', '-z'], checkoutRoot) !== '') {
    throw new Error('Use a full checkout without unresolved merge paths.');
  }
  const hiddenTrackedPaths = git(['ls-files', '-v', '-z'], checkoutRoot).split('\0')
    .filter((entry) => /^[a-zS] /u.test(entry)).map((entry) => JSON.stringify(entry.slice(2)));
  if (hiddenTrackedPaths.length > 0) {
    throw new Error(`Use a full checkout with visible tracked paths. Hidden paths: ${hiddenTrackedPaths.join(', ')}`);
  }
}
