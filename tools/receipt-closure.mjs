import { createHash } from 'node:crypto';
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
} from 'node:fs';
import { isBuiltin } from 'node:module';
import { join, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { git, gitCheckout, resolveCheckScope } from './check-selection.mjs';
import {
  computeIdentityDigest,
  createVerificationIdentity,
  nodeReceiptCrypto,
} from './receipt-store.mjs';
import { ts } from './step-boundaries.mjs';

const POLICY_FILENAME = '.owenbound-policy.json';
const RUNNER_ARGS = Object.freeze([
  '--disable-warning=ExperimentalWarning',
  '--experimental-strip-types',
  '--test',
]);
const IGNORED_DIRS = new Set(['.git', 'node_modules', 'dist']);
const CONFIG_FILENAMES = new Set(['tsconfig.json', 'tsconfig.build.json', 'jsconfig.json']);
const LOCKFILE_FILENAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'pnpm-workspace.yaml',
  'npm-shrinkwrap.json',
  '.npmrc',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  '.pnpmfile.cjs',
  'pnpmfile.cjs',
]);
const OPAQUE_CONFIG_PATTERN = /^(?:rollup|vite|webpack|esbuild|babel|next|swc)\.config\.[^/]+$/u;
const JS_TS_EXTENSION = /\.(?:ts|mts|cts|js|mjs|cjs)$/u;
const OWENBOUND_PACKAGE_ROOT = fileURLToPath(new URL('../', import.meta.url));
const TOOL_PACKAGE_JSON = JSON.parse(readFileSync(join(OWENBOUND_PACKAGE_ROOT, 'package.json'), 'utf8'));
const TOOL_VERSION = typeof TOOL_PACKAGE_JSON.version === 'string' ? TOOL_PACKAGE_JSON.version : '0.0.0';

const entries = (output) => output.split('\0').filter(Boolean);

function sha256Buffer(bytes) {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

function compareCodeUnits(left, right) {
  const limit = Math.min(left.length, right.length);
  for (let index = 0; index < limit; index++) {
    const diff = left.charCodeAt(index) - right.charCodeAt(index);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
}

function assertCleanRelativePath(repoPath) {
  if (typeof repoPath !== 'string' || repoPath.length === 0 || repoPath.startsWith('/') || /[\\\u0000]/u.test(repoPath)) {
    throw new Error(`Invalid repository-relative path: ${JSON.stringify(repoPath)}`);
  }
  const normalized = posix.normalize(repoPath);
  if (normalized === '.' || normalized === '..' || normalized.startsWith('../') || normalized.startsWith('/')) {
    throw new Error(`Path escapes checkout root: ${JSON.stringify(repoPath)}`);
  }
  return normalized;
}

function verifyAncestorDirectoriesNoSymlink(treeRoot, repoPath) {
  const parts = repoPath.split('/');
  let current = treeRoot;
  for (let index = 0; index < parts.length - 1; index++) {
    current = join(current, parts[index]);
    const stat = lstatSync(current, { throwIfNoEntry: false });
    if (!stat) return null;
    if (stat.isSymbolicLink()) {
      throw new Error(`Symbolic link in closure directory path: ${parts.slice(0, index + 1).join('/')}`);
    }
    if (!stat.isDirectory()) {
      throw new Error(`Non-directory ancestor in closure path: ${parts.slice(0, index + 1).join('/')}`);
    }
  }
  return join(current, parts[parts.length - 1]);
}

function readRepoFileBytesNoFollow(treeRoot, repoPath) {
  const clean = assertCleanRelativePath(repoPath);
  const absolute = verifyAncestorDirectoriesNoSymlink(treeRoot, clean);
  if (!absolute) return null;
  const stat = lstatSync(absolute, { throwIfNoEntry: false });
  if (!stat) return null;
  if (stat.isSymbolicLink()) {
    throw new Error(`Symbolic link in closure file: ${clean}`);
  }
  if (!stat.isFile()) {
    throw new Error(`Non-regular file in closure: ${clean}`);
  }
  const fd = openSync(absolute, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino) {
      throw new Error(`File changed while reading closure input: ${clean}`);
    }
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

function listDirectoryFilesNoSymlink(treeRoot, repoDirPath) {
  const cleanDir = repoDirPath === '.' ? '.' : assertCleanRelativePath(repoDirPath);
  const absDir = cleanDir === '.' ? treeRoot : verifyAncestorDirectoriesNoSymlink(treeRoot, cleanDir);
  if (!absDir) return null;
  const stat = lstatSync(absDir, { throwIfNoEntry: false });
  if (!stat) return null;
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(`Expected regular directory for closure scan: ${cleanDir}`);
  }
  const results = [];
  function walk(absCurrent, relCurrent) {
    for (const entry of readdirSync(absCurrent, { withFileTypes: true }).sort((a, b) => compareCodeUnits(a.name, b.name))) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const childRel = relCurrent === '.' ? entry.name : `${relCurrent}/${entry.name}`;
      const childAbs = join(absCurrent, entry.name);
      if (entry.isSymbolicLink()) {
        throw new Error(`Symbolic link inside scanned closure directory: ${childRel}`);
      }
      if (entry.isDirectory()) {
        walk(childAbs, childRel);
      } else if (entry.isFile()) {
        results.push(childRel);
      } else {
        throw new Error(`Non-regular file inside scanned closure directory: ${childRel}`);
      }
    }
  }
  walk(absDir, cleanDir);
  return results;
}

function* ancestorDirs(dirPath) {
  let current = dirPath === '' ? '.' : dirPath;
  while (true) {
    yield current;
    if (current === '.') return;
    const parent = posix.dirname(current);
    current = parent === '' ? '.' : parent;
  }
}

function collectRuntimeDigest(packageRoot) {
  const hash = createHash('sha256');
  const pkgPath = join(packageRoot, 'package.json');
  const pkgText = readFileSync(pkgPath, 'utf8');
  const pkg = JSON.parse(pkgText);
  const version = typeof pkg.version === 'string' ? pkg.version : TOOL_VERSION;
  hash.update(`package.json\0${sha256Buffer(Buffer.from(pkgText, 'utf8'))}\0`);

  const distSrc = join(packageRoot, 'dist/src');
  const rawSrc = join(packageRoot, 'src');
  const scanRoot = existsSync(distSrc) ? distSrc : (existsSync(rawSrc) ? rawSrc : null);
  if (scanRoot) {
    const label = scanRoot === distSrc ? 'dist/src' : 'src';
    const files = [];
    function walk(dir, rel) {
      for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => compareCodeUnits(a.name, b.name))) {
        const nextAbs = join(dir, entry.name);
        const nextRel = rel ? `${rel}/${entry.name}` : entry.name;
        if (entry.isDirectory()) walk(nextAbs, nextRel);
        else if (entry.isFile()) files.push({ abs: nextAbs, rel: `${label}/${nextRel}` });
      }
    }
    walk(scanRoot, '');
    for (const file of files) {
      hash.update(`${file.rel}\0${sha256Buffer(readFileSync(file.abs))}\0`);
    }
  }
  return {
    owenboundVersion: version,
    owenboundDigest: `sha256:${hash.digest('hex')}`,
  };
}

function resolveRuntimeIdentity(appRoot, treeRoot) {
  let cursor = resolve(appRoot);
  const limit = resolve(treeRoot);
  while (true) {
    const installedPkg = join(cursor, 'node_modules/@typicalday/owenbound/package.json');
    if (existsSync(installedPkg)) {
      const { owenboundVersion, owenboundDigest } = collectRuntimeDigest(join(cursor, 'node_modules/@typicalday/owenbound'));
      return {
        node: process.version,
        platform: process.platform,
        arch: process.arch,
        owenboundVersion,
        owenboundDigest,
        runnerArgs: [...RUNNER_ARGS],
      };
    }
    if (cursor === limit) break;
    const parent = resolve(cursor, '..');
    if (parent === cursor) break;
    cursor = parent;
  }
  const { owenboundVersion, owenboundDigest } = collectRuntimeDigest(OWENBOUND_PACKAGE_ROOT);
  return {
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    owenboundVersion,
    owenboundDigest,
    runnerArgs: [...RUNNER_ARGS],
  };
}

function isImportMetaUrl(node) {
  return (
    ts.isPropertyAccessExpression(node) &&
    node.name.text === 'url' &&
    ts.isMetaProperty(node.expression) &&
    node.expression.keywordToken === ts.SyntaxKind.ImportKeyword
  );
}

function extractAstReferences(repoPath, text) {
  const source = ts.createSourceFile(repoPath, text, ts.ScriptTarget.Latest, true);
  if (source.parseDiagnostics.length > 0) {
    throw new Error(`TypeScript parse error in ${repoPath}`);
  }
  if (
    source.referencedFiles.length > 0 ||
    source.typeReferenceDirectives.length > 0 ||
    source.libReferenceDirectives.length > 0
  ) {
    throw new Error(`Unsupported triple-slash reference in ${repoPath}`);
  }

  const moduleSpecifiers = new Set();
  const urlFiles = new Set();
  const urlDirs = new Set();

  function visit(node) {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      if (node.moduleSpecifier) {
        if (!ts.isStringLiteral(node.moduleSpecifier)) {
          throw new Error(`Unsupported non-literal module specifier in ${repoPath}`);
        }
        moduleSpecifiers.add(node.moduleSpecifier.text);
      }
    } else if (ts.isImportTypeNode(node)) {
      if (ts.isLiteralTypeNode(node.argument) && ts.isStringLiteral(node.argument.literal)) {
        moduleSpecifiers.add(node.argument.literal.text);
      } else {
        throw new Error(`Unsupported import type argument in ${repoPath}`);
      }
    } else if (ts.isImportEqualsDeclaration(node)) {
      if (ts.isExternalModuleReference(node.moduleReference) && ts.isStringLiteral(node.moduleReference.expression)) {
        moduleSpecifiers.add(node.moduleReference.expression.text);
      } else {
        throw new Error(`Unsupported import= declaration in ${repoPath}`);
      }
    } else if (ts.isCallExpression(node)) {
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        if (node.arguments.length === 1 && ts.isStringLiteral(node.arguments[0])) {
          moduleSpecifiers.add(node.arguments[0].text);
        } else {
          throw new Error(`Dynamic import() with non-literal specifier in ${repoPath}`);
        }
      } else if (ts.isIdentifier(node.expression) && node.expression.text === 'require') {
        if (node.arguments.length === 1 && ts.isStringLiteral(node.arguments[0])) {
          moduleSpecifiers.add(node.arguments[0].text);
        } else {
          throw new Error(`Dynamic require() with non-literal specifier in ${repoPath}`);
        }
      }
    } else if (ts.isNewExpression(node)) {
      if (
        ts.isIdentifier(node.expression) &&
        node.expression.text === 'URL' &&
        node.arguments &&
        node.arguments.length === 2 &&
        isImportMetaUrl(node.arguments[1])
      ) {
        const arg0 = node.arguments[0];
        if (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0)) {
          if (arg0.text.startsWith('./') || arg0.text.startsWith('../')) {
            urlFiles.add(arg0.text);
          }
        } else if (ts.isTemplateExpression(arg0)) {
          const head = arg0.head.text;
          if (head.startsWith('./') || head.startsWith('../')) {
            const slash = head.lastIndexOf('/');
            if (slash > 0) {
              urlDirs.add(head.slice(0, slash));
            } else {
              throw new Error(`Dynamic new URL(..., import.meta.url) without static directory prefix in ${repoPath}`);
            }
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  }

  visit(source);
  return {
    moduleSpecifiers: [...moduleSpecifiers].sort(compareCodeUnits),
    urlFiles: [...urlFiles].sort(compareCodeUnits),
    urlDirs: [...urlDirs].sort(compareCodeUnits),
  };
}

function resolveRelativeTarget(treeRoot, fromRepoPath, specifier) {
  const baseDir = posix.dirname(fromRepoPath);
  const rawJoined = posix.join(baseDir === '.' ? '' : baseDir, specifier);
  const candidate = assertCleanRelativePath(rawJoined);

  const tryPaths = [candidate];
  if (candidate.endsWith('.js')) tryPaths.push(`${candidate.slice(0, -3)}.ts`);
  else if (candidate.endsWith('.mjs')) tryPaths.push(`${candidate.slice(0, -4)}.mts`);
  else if (candidate.endsWith('.cjs')) tryPaths.push(`${candidate.slice(0, -4)}.cts`);
  else if (!/\.[A-Za-z0-9]+$/u.test(posix.basename(candidate))) {
    tryPaths.push(
      `${candidate}.ts`,
      `${candidate}.mts`,
      `${candidate}.js`,
      `${candidate}.mjs`,
      `${candidate}.json`,
    );
  }

  for (const pathOption of tryPaths) {
    const abs = verifyAncestorDirectoriesNoSymlink(treeRoot, pathOption);
    if (!abs) continue;
    const stat = lstatSync(abs, { throwIfNoEntry: false });
    if (!stat) continue;
    if (stat.isSymbolicLink()) {
      throw new Error(`Symbolic link target for import ${specifier} from ${fromRepoPath}: ${pathOption}`);
    }
    if (stat.isFile()) return { kind: 'file', path: pathOption };
    if (stat.isDirectory()) return { kind: 'directory', path: pathOption };
  }
  throw new Error(`Unresolved local reference ${JSON.stringify(specifier)} from ${fromRepoPath}`);
}

function inspectGitState(root, { examples = false } = {}) {
  let treeRoot;
  let prefix;
  try {
    ({ treeRoot, prefix } = gitCheckout(root));
  } catch (error) {
    return {
      available: false,
      reason: `Git checkout unavailable: ${error instanceof Error ? error.message : String(error)}`,
      treeRoot: resolve(root),
      prefix: '',
      head: null,
      staged: new Set(),
      unstaged: new Set(),
      untracked: new Set(),
      unmerged: [],
      hidden: [],
    };
  }

  let head = null;
  try {
    head = git(treeRoot, 'rev-parse', '--verify', 'HEAD^{commit}').trim();
  } catch {
    return {
      available: false,
      reason: 'Git HEAD commit is unavailable',
      treeRoot,
      prefix,
      head: null,
      staged: new Set(),
      unstaged: new Set(),
      untracked: new Set(),
      unmerged: [],
      hidden: [],
    };
  }

  const diffArgs = [
    'diff', '--name-only', '--no-relative', '--no-renames', '--no-ext-diff',
    '--no-textconv', '--ignore-submodules=none', '-z',
  ];
  const staged = new Set(entries(git(treeRoot, ...diffArgs, '--cached', '--')));
  const unstaged = new Set(entries(git(treeRoot, ...diffArgs, '--')));
  const unmerged = entries(git(treeRoot, 'ls-files', '--unmerged', '-z')).sort(compareCodeUnits);
  const hidden = entries(git(treeRoot, 'ls-files', '-v', '-z'))
    .filter((entry) => /^[a-zS] /u.test(entry))
    .sort(compareCodeUnits);
  const excludes = new Set(['node_modules/', 'dist/', `${prefix}node_modules/`, `${prefix}dist/`]);
  if (examples) {
    excludes.add(`${prefix}.dev/workerd/node_modules/`);
  }
  const untracked = new Set(
    entries(
      git(
        treeRoot,
        'ls-files',
        '--others',
        '-z',
        '--exclude=*.tgz',
        '--exclude=.DS_Store',
        ...[...excludes].map((item) => `--exclude=/${item}`),
      ),
    ),
  );

  return {
    available: true,
    reason: null,
    treeRoot,
    prefix,
    head,
    staged,
    unstaged,
    untracked,
    unmerged,
    hidden,
  };
}

function isConfigOrLockfileBasename(name) {
  return (
    name === POLICY_FILENAME ||
    name === 'package.json' ||
    CONFIG_FILENAMES.has(name) ||
    LOCKFILE_FILENAMES.has(name) ||
    OPAQUE_CONFIG_PATTERN.test(name)
  );
}

function collectSharedConfigFiles(treeRoot, appDirRepo) {
  const found = [];
  const ancestorSet = new Set();
  for (const dir of ancestorDirs(appDirRepo)) {
    ancestorSet.add(dir);
    const absDir = dir === '.' ? treeRoot : verifyAncestorDirectoriesNoSymlink(treeRoot, dir);
    if (!absDir) continue;
    const stat = lstatSync(absDir, { throwIfNoEntry: false });
    if (!stat || stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error(`Expected regular ancestor directory at ${dir}`);
    }
    const dirEntries = readdirSync(absDir, { withFileTypes: true }).sort((a, b) => compareCodeUnits(a.name, b.name));
    for (const entry of dirEntries) {
      const name = entry.name;
      if (!isConfigOrLockfileBasename(name)) continue;
      if (name === POLICY_FILENAME && dir !== appDirRepo) continue;
      const repoPath = dir === '.' ? name : `${dir}/${name}`;
      if (entry.isSymbolicLink() || !entry.isFile()) {
        throw new Error(`Expected regular config or lockfile at ${repoPath}`);
      }
      const role = name === POLICY_FILENAME
        ? 'policy'
        : name === 'package.json'
          ? 'manifest'
          : LOCKFILE_FILENAMES.has(name)
            ? 'lockfile'
            : 'config';
      found.push({ repoPath, role });
    }
  }
  return { sharedFiles: found, ancestorConfigDirs: ancestorSet };
}

function buildSubjectEnrollment(inventory) {
  const isolation = inventory?.isolation;
  if (!isolation || !Array.isArray(isolation.steps) || !Array.isArray(isolation.workflows)) {
    throw new Error(`${POLICY_FILENAME}: missing isolation.steps or isolation.workflows`);
  }

  const contractByHandler = new Map();
  for (const entry of inventory.steps ?? []) {
    if (typeof entry?.path === 'string' && typeof entry?.contract === 'string') {
      contractByHandler.set(entry.path, entry.contract);
    }
  }

  const roleByAppPath = new Map();
  const stepMetaByHandler = new Map();
  const subjectsBySuite = new Map();

  for (const step of isolation.steps) {
    const handler = step.path;
    const contract = contractByHandler.get(handler) ?? `${posix.dirname(handler)}/contract.ts`;
    const privateFiles = [...(step.private ?? [])];
    const unitSupport = [...(step.unitSupport ?? [])];
    roleByAppPath.set(handler, 'handler');
    roleByAppPath.set(contract, 'contract');
    for (const file of privateFiles) roleByAppPath.set(file, 'private');
    for (const file of unitSupport) roleByAppPath.set(file, 'unit-support');
    stepMetaByHandler.set(handler, { handler, contract, privateFiles, unitSupport, folder: posix.dirname(handler) });

    for (const suite of step.unit ?? []) {
      roleByAppPath.set(suite, 'unit');
      subjectsBySuite.set(suite, {
        kind: 'unit',
        suite,
        owner: handler,
        ownerFolder: posix.dirname(handler),
        workflows: [],
        seedAppPaths: new Set([suite, ...unitSupport, handler, ...privateFiles, contract]),
      });
    }
  }

  for (const declaration of isolation.declarations ?? []) {
    if (!roleByAppPath.has(declaration)) roleByAppPath.set(declaration, 'declaration');
  }
  for (const adapter of isolation.adapters ?? []) roleByAppPath.set(adapter, 'adapter');
  for (const host of isolation.hosts ?? []) {
    if (typeof host?.path === 'string') roleByAppPath.set(host.path, 'host');
  }
  for (const verification of isolation.verification ?? []) roleByAppPath.set(verification, 'verification');

  for (const workflow of isolation.workflows) {
    roleByAppPath.set(workflow.path, 'workflow');
    const stepSeeds = [];
    for (const handler of workflow.steps ?? []) {
      const meta = stepMetaByHandler.get(handler);
      if (meta) {
        stepSeeds.push(meta.handler, ...meta.privateFiles, meta.contract);
      } else {
        stepSeeds.push(handler);
      }
    }

    for (const [kind, list] of [['acceptance', workflow.acceptance ?? []], ['integration', workflow.integration ?? []]]) {
      for (const suite of list) {
        roleByAppPath.set(suite, kind);
        let entry = subjectsBySuite.get(suite);
        if (!entry) {
          entry = {
            kind,
            suite,
            owner: undefined,
            ownerFolder: undefined,
            workflows: [],
            seedAppPaths: new Set([suite]),
            scheduledStepFolders: new Set(),
          };
          subjectsBySuite.set(suite, entry);
        }
        if (!entry.workflows.includes(workflow.path)) entry.workflows.push(workflow.path);
        entry.seedAppPaths.add(workflow.path);
        for (const seed of stepSeeds) entry.seedAppPaths.add(seed);
        for (const handler of workflow.steps ?? []) {
          entry.scheduledStepFolders.add(posix.dirname(handler));
        }
      }
    }
  }

  for (const entry of subjectsBySuite.values()) {
    entry.workflows.sort(compareCodeUnits);
  }

  const allStepFolders = new Set([...stepMetaByHandler.values()].map((meta) => meta.folder));
  return { subjectsBySuite, roleByAppPath, allStepFolders };
}

function evaluateSubjectDirtyState({
  gitState,
  appPrefix,
  subjectEntry,
  closureRepoPaths,
  closureDirs,
  scannedDirs,
  ancestorConfigDirs,
  allStepFolders,
}) {
  if (!gitState.available) {
    return { dirty: true, reasons: ['git-unavailable'], dirtyPaths: [], message: gitState.reason };
  }
  const reasons = [];
  const dirtyPaths = new Set();

  if (gitState.unmerged.length > 0) {
    reasons.push('unmerged-paths');
    for (const path of gitState.unmerged) dirtyPaths.add(path);
  }
  if (gitState.hidden.length > 0) {
    reasons.push('hidden-tracked-paths');
    for (const entry of gitState.hidden) dirtyPaths.add(entry.slice(2));
  }

  const checkModified = (repoPath) => {
    if (closureRepoPaths.has(repoPath)) {
      dirtyPaths.add(repoPath);
      return;
    }
    const dir = posix.dirname(repoPath);
    if (ancestorConfigDirs.has(dir) && isConfigOrLockfileBasename(posix.basename(repoPath))) {
      dirtyPaths.add(repoPath);
    }
  };

  for (const repoPath of gitState.staged) checkModified(repoPath);
  for (const repoPath of gitState.unstaged) checkModified(repoPath);

  const ownerRepoFolder = subjectEntry.ownerFolder !== undefined
    ? posix.join(appPrefix, subjectEntry.ownerFolder)
    : null;
  const appRepoPrefix = appPrefix;
  const scheduledRepoFolders = subjectEntry.scheduledStepFolders
    ? new Set([...subjectEntry.scheduledStepFolders].map((folder) => posix.join(appPrefix, folder)))
    : new Set();
  const allRepoStepFolders = [...allStepFolders].map((folder) => posix.join(appPrefix, folder));

  for (const repoPath of gitState.untracked) {
    const dir = posix.dirname(repoPath);
    if (closureRepoPaths.has(repoPath) || closureDirs.has(dir)) {
      dirtyPaths.add(repoPath);
      continue;
    }
    if (ancestorConfigDirs.has(dir) && isConfigOrLockfileBasename(posix.basename(repoPath))) {
      dirtyPaths.add(repoPath);
      continue;
    }
    if ([...scannedDirs].some((scanned) => scanned === '.' || repoPath.startsWith(`${scanned}/`))) {
      dirtyPaths.add(repoPath);
      continue;
    }
    if (subjectEntry.kind === 'unit' && ownerRepoFolder !== null) {
      if (repoPath === ownerRepoFolder || repoPath.startsWith(`${ownerRepoFolder}/`)) {
        dirtyPaths.add(repoPath);
      }
      continue;
    }
    if (subjectEntry.kind !== 'unit') {
      const inApp = appRepoPrefix === '' || repoPath.startsWith(appRepoPrefix);
      if (!inApp) continue;
      const inScheduledStep = [...scheduledRepoFolders].some((folder) => repoPath.startsWith(`${folder}/`));
      if (inScheduledStep) {
        dirtyPaths.add(repoPath);
        continue;
      }
      const inUnrelatedStep = allRepoStepFolders.some(
        (folder) => !scheduledRepoFolders.has(folder) && repoPath.startsWith(`${folder}/`),
      );
      if (!inUnrelatedStep) {
        dirtyPaths.add(repoPath);
      }
    }
  }

  if (dirtyPaths.size > 0 && reasons.length === 0) {
    reasons.push('dirty-subject');
  }
  const sortedPaths = [...dirtyPaths].sort(compareCodeUnits);
  const dirty = reasons.length > 0;
  return {
    dirty,
    reasons,
    dirtyPaths: sortedPaths,
    message: dirty
      ? `Subject ${subjectEntry.suite} is affected by dirty or untracked checkout state (${sortedPaths.slice(0, 5).join(', ') || reasons.join(', ')})`
      : null,
  };
}

/**
 * Compute per-subject AST closure, content hashes, identity documents, identity digests,
 * and fail-closed dirty/untracked status for a set of suites under an Owenbound application root.
 */
export async function computeSubjectClosures(root, suiteFiles, { examples = false, crypto = nodeReceiptCrypto, app } = {}) {
  const scope = resolveCheckScope(root, app);
  const appRoot = scope.appRoot;
  const gitState = inspectGitState(appRoot, { examples });
  const treeRoot = gitState.treeRoot;
  const appPrefix = gitState.prefix;
  const appDirRepo = appPrefix === '' ? '.' : appPrefix.replace(/\/$/u, '');
  const toRepoPath = (appRelPath) => (appPrefix === '' ? appRelPath : posix.join(appPrefix, appRelPath));

  const policyRepoPath = toRepoPath(POLICY_FILENAME);
  let policyBytes;
  let inventory;
  try {
    policyBytes = readRepoFileBytesNoFollow(treeRoot, policyRepoPath);
    if (!policyBytes) {
      throw new Error(`Missing ${POLICY_FILENAME}`);
    }
    inventory = JSON.parse(policyBytes.toString('utf8'));
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      git: gitState,
      toolVersion: TOOL_VERSION,
      closures: new Map(
        suiteFiles.map((file) => [
          file,
          {
            file,
            eligible: false,
            dirty: true,
            reason: 'invalid-policy',
            message,
            identity: null,
            identityDigest: null,
            dirtyPaths: [],
          },
        ]),
      ),
    };
  }

  let enrollment;
  let sharedConfig;
  let runtime;
  try {
    enrollment = buildSubjectEnrollment(inventory);
    sharedConfig = collectSharedConfigFiles(treeRoot, appDirRepo);
    runtime = resolveRuntimeIdentity(appRoot, treeRoot);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      git: gitState,
      toolVersion: TOOL_VERSION,
      closures: new Map(
        suiteFiles.map((file) => [
          file,
          {
            file,
            eligible: false,
            dirty: true,
            reason: 'closure-error',
            message,
            identity: null,
            identityDigest: null,
            dirtyPaths: [],
          },
        ]),
      ),
    };
  }

  const policyDigest = sha256Buffer(policyBytes);
  const fileBytesCache = new Map();
  const fileDigestCache = new Map();
  const astRefsCache = new Map();

  function readCachedBytes(repoPath) {
    if (!fileBytesCache.has(repoPath)) {
      const bytes = readRepoFileBytesNoFollow(treeRoot, repoPath);
      if (bytes === null) {
        throw new Error(`Missing closure input file: ${repoPath}`);
      }
      fileBytesCache.set(repoPath, bytes);
      fileDigestCache.set(repoPath, sha256Buffer(bytes));
    }
    return {
      bytes: fileBytesCache.get(repoPath),
      digest: fileDigestCache.get(repoPath),
    };
  }

  function getCachedAstRefs(repoPath, bytes) {
    if (!astRefsCache.has(repoPath)) {
      astRefsCache.set(repoPath, extractAstReferences(repoPath, bytes.toString('utf8')));
    }
    return astRefsCache.get(repoPath);
  }

  const closures = new Map();
  for (const suiteFile of suiteFiles) {
    const subjectEntry = enrollment.subjectsBySuite.get(suiteFile);
    if (!subjectEntry) {
      closures.set(suiteFile, {
        file: suiteFile,
        eligible: false,
        dirty: false,
        reason: 'unenrolled-suite',
        message: `Suite ${suiteFile} is not enrolled in ${POLICY_FILENAME}`,
        identity: null,
        identityDigest: null,
        dirtyPaths: [],
      });
      continue;
    }

    try {
      const fileEntries = new Map(); // repoPath -> { role, digest }
      const scannedDirs = new Set();
      const queue = [];
      const visitedJs = new Set();

      const addFile = (repoPath, role) => {
        const clean = assertCleanRelativePath(repoPath);
        const { bytes, digest } = readCachedBytes(clean);
        if (!fileEntries.has(clean)) {
          fileEntries.set(clean, { path: clean, role, digest });
        }
        if (JS_TS_EXTENSION.test(clean) && !visitedJs.has(clean)) {
          visitedJs.add(clean);
          queue.push({ repoPath: clean, bytes });
        }
      };

      const roleForRepoPath = (repoPath, fallback = 'support') => {
        if (appPrefix === '') return enrollment.roleByAppPath.get(repoPath) ?? fallback;
        if (repoPath.startsWith(appPrefix)) {
          return enrollment.roleByAppPath.get(repoPath.slice(appPrefix.length)) ?? fallback;
        }
        return fallback;
      };

      for (const shared of sharedConfig.sharedFiles) {
        addFile(shared.repoPath, shared.role);
      }
      for (const appRel of subjectEntry.seedAppPaths) {
        const repoPath = toRepoPath(appRel);
        addFile(repoPath, roleForRepoPath(repoPath));
      }

      while (queue.length > 0) {
        const { repoPath, bytes } = queue.shift();
        const refs = getCachedAstRefs(repoPath, bytes);
        for (const specifier of refs.moduleSpecifiers) {
          if (specifier.startsWith('./') || specifier.startsWith('../')) {
            const target = resolveRelativeTarget(treeRoot, repoPath, specifier);
            if (target.kind === 'file') {
              addFile(target.path, roleForRepoPath(target.path));
            } else {
              throw new Error(`Directory import ${specifier} from ${repoPath} is unsupported`);
            }
          } else if (isBuiltin(specifier) || specifier === '@typicalday/owenbound' || specifier.startsWith('@typicalday/owenbound/')) {
            // Covered by runtime identity (node version/platform/arch and owenboundVersion/owenboundDigest).
          } else {
            // Covered by manifest + lockfiles in sharedConfig.
          }
        }
        for (const urlRef of refs.urlFiles) {
          const target = resolveRelativeTarget(treeRoot, repoPath, urlRef);
          if (target.kind === 'file') {
            addFile(target.path, roleForRepoPath(target.path, 'fixture'));
          } else {
            scannedDirs.add(target.path);
            const listed = listDirectoryFilesNoSymlink(treeRoot, target.path);
            for (const item of listed ?? []) {
              addFile(item, roleForRepoPath(item, 'fixture'));
            }
          }
        }
        for (const urlDir of refs.urlDirs) {
          const target = resolveRelativeTarget(treeRoot, repoPath, urlDir);
          if (target.kind !== 'directory') {
            throw new Error(`Expected directory for dynamic URL prefix ${urlDir} in ${repoPath}`);
          }
          scannedDirs.add(target.path);
          const listed = listDirectoryFilesNoSymlink(treeRoot, target.path);
          for (const item of listed ?? []) {
            addFile(item, roleForRepoPath(item, 'fixture'));
          }
        }
      }

      const closureRepoPaths = new Set(fileEntries.keys());
      const closureDirs = new Set([...closureRepoPaths].map((repoPath) => posix.dirname(repoPath)));
      for (const dir of scannedDirs) closureDirs.add(dir);

      const dirtyCheck = evaluateSubjectDirtyState({
        gitState,
        appPrefix,
        subjectEntry,
        closureRepoPaths,
        closureDirs,
        scannedDirs,
        ancestorConfigDirs: sharedConfig.ancestorConfigDirs,
        allStepFolders: enrollment.allStepFolders,
      });

      const identity = createVerificationIdentity({
        subject: {
          kind: subjectEntry.kind,
          suite: subjectEntry.suite,
          ...(subjectEntry.owner !== undefined ? { owner: subjectEntry.owner } : {}),
          ...(subjectEntry.workflows.length > 0 ? { workflows: subjectEntry.workflows } : {}),
        },
        files: [...fileEntries.values()],
        runtime,
        policyDigest,
        toolVersion: TOOL_VERSION,
      });
      const identityDigest = await computeIdentityDigest(identity, crypto);

      closures.set(suiteFile, {
        file: suiteFile,
        eligible: true,
        dirty: dirtyCheck.dirty,
        reason: dirtyCheck.dirty ? (dirtyCheck.reasons[0] ?? 'dirty-subject') : null,
        message: dirtyCheck.message,
        dirtyPaths: dirtyCheck.dirtyPaths,
        subjectKind: subjectEntry.kind,
        identity,
        identityDigest,
      });
    } catch (error) {
      closures.set(suiteFile, {
        file: suiteFile,
        eligible: false,
        dirty: true,
        reason: 'closure-error',
        message: error instanceof Error ? error.message : String(error),
        dirtyPaths: [],
        subjectKind: subjectEntry.kind,
        identity: null,
        identityDigest: null,
      });
    }
  }

  return {
    git: gitState,
    toolVersion: TOOL_VERSION,
    closures,
  };
}
