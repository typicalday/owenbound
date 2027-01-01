import { constants, closeSync, fstatSync, globSync, lstatSync, openSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { isBuiltin } from 'node:module';
import { join, posix } from 'node:path';
import { git, gitCheckout } from './check-selection.mjs';
import { npmInstanceFingerprint, traceNpmDependency } from './npm-dependency-tree.mjs';
import { ts } from './step-boundaries.mjs';
import { inventoryPath, isSourcePath, resolveAppScope } from './step-scope.mjs';

const packagePath = 'package.json';
const lockPath = 'package-lock.json';
const pnpmLockFilename = 'pnpm-lock.yaml';
const pnpmWorkspaceFiles = new Set(['pnpm-workspace.yaml', '.pnpmfile.cjs', 'pnpmfile.cjs']);
const pnpmMarkerFiles = [pnpmLockFilename, ...pnpmWorkspaceFiles];
const otherLockOrConfigFiles = ['npm-shrinkwrap.json', '.npmrc', 'yarn.lock', 'bun.lock', 'bun.lockb'];
const exampleInventory = /^examples\/.+\/\.owenbound-policy\.json$/u;
const ignoredDirectories = ['.git', 'node_modules', 'dist'];
const npmConfiguration = /(?:^|\/)(?:\.npmrc|npm-shrinkwrap\.json|yarn\.lock|bun\.lockb?)$/u;
const opaqueResolutionConfig = /^(?:rollup|vite|webpack|esbuild|babel|next|swc)\.config\.[^/]+$/u;
const isPnpmLockfilePath = (path) => posix.basename(path) === pnpmLockFilename;
const isPnpmWorkspacePath = (path) => pnpmWorkspaceFiles.has(posix.basename(path));
const hasPnpmPackageConfig = (manifest) => Boolean(
  manifest && ((typeof manifest.packageManager === 'string' && /^pnpm@/u.test(manifest.packageManager)) ||
    Object.hasOwn(manifest, 'pnpm')),
);

function requirePath(path) {
  if (!/^(?:[\w.-]+\/)*[\w.-]+$/u.test(path) || path.split('/').some((part) => part === '.' || part === '..')) {
    throw new Error(`Unsupported snapshot path: ${JSON.stringify(path)}`);
  }
}

function requireChangedPath(prefix, path) {
  if (typeof path !== 'string' || !path || path.startsWith('/') || /[\\\u0000]/u.test(path)) {
    throw new Error(`Unsupported changed path: ${JSON.stringify(path)}`);
  }
  const repoPath = posix.join(prefix, path);
  if (repoPath === '.' || repoPath === '..' || repoPath.startsWith('../') || repoPath.startsWith('/')) {
    throw new Error(`Changed path escapes checkout root: ${JSON.stringify(path)}`);
  }
  return repoPath;
}

function candidateReader(root) {
  const inspect = (path) => {
    requirePath(path);
    const parts = path.split('/');
    const file = parts.pop();
    let directory = root;
    for (const part of parts) {
      directory = join(directory, part);
      const stat = lstatSync(directory, { throwIfNoEntry: false });
      if (!stat) return undefined;
      if (!stat.isDirectory()) throw new Error(`Expected a real directory leading to ${path}`);
    }
    const absolute = join(directory, file);
    const stat = lstatSync(absolute, { throwIfNoEntry: false });
    if (!stat) return undefined;
    if (!stat.isFile() || (stat.mode & 0o111) !== 0) throw new Error(`Expected a regular, non-executable file at ${path}`);
    return { absolute, stat };
  };
  return {
    hasFile(path) {
      return inspect(path) !== undefined;
    },
    read(path) {
      const target = inspect(path);
      if (!target) return undefined;
      const { absolute, stat } = target;
      const fd = openSync(absolute, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      try {
        const opened = fstatSync(fd);
        if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino || (opened.mode & 0o111) !== 0) {
          throw new Error(`File changed while opening ${path}`);
        }
        return readFileSync(fd, 'utf8');
      } finally {
        closeSync(fd);
      }
    },
  };
}

function baselineReader(root, baseline) {
  const entries = new Map(git(root, 'ls-tree', '-r', '-z', baseline).split('\0').filter(Boolean).map((entry) => {
    const tab = entry.indexOf('\t');
    return [entry.slice(tab + 1), entry.slice(0, tab)];
  }));
  const blobOid = (path) => {
    requirePath(path);
    const entry = entries.get(path);
    if (!entry) return undefined;
    const match = /^100644 blob ([0-9a-f]+)$/u.exec(entry);
    if (!match) throw new Error(`Expected a regular, non-executable baseline file at ${path}`);
    return match[1];
  };
  return {
    paths: [...entries.keys()],
    hasFile(path) {
      return blobOid(path) !== undefined;
    },
    read(path) {
      const oid = blobOid(path);
      return oid === undefined ? undefined : git(root, 'cat-file', 'blob', oid);
    },
  };
}

function currentInventories(root, prefix) {
  const examples = join(root, prefix, 'examples');
  const directory = lstatSync(examples, { throwIfNoEntry: false });
  if (!directory) return [];
  if (!directory.isDirectory()) throw new Error('Expected a real examples directory');
  return globSync(`examples/**/${inventoryPath}`, {
    cwd: join(root, prefix),
    exclude: ignoredDirectories.map((name) => `**/${name}`),
  }).filter((path) => exampleInventory.test(path)).map((path) => posix.join(prefix, path));
}

function readJson(read, path) {
  const text = read(path);
  if (text === undefined) return undefined;
  let contents;
  try {
    contents = JSON.parse(text);
  } catch {
    throw new Error(`${path}: Invalid JSON`);
  }
  if (!contents || typeof contents !== 'object' || Array.isArray(contents)) {
    throw new Error(`Expected a JSON object at ${path}`);
  }
  return contents;
}

function snapshot(reader, findOpaqueConfig) {
  const exists = new Map();
  const content = new Map();
  const json = new Map();
  const memoize = (cache, fetch) => (path) => {
    if (!cache.has(path)) cache.set(path, fetch(path));
    return cache.get(path);
  };
  const source = memoize(content, reader.read);
  return {
    hasFile: memoize(exists, reader.hasFile),
    read: source,
    json: memoize(json, (path) => readJson(source, path)),
    opaqueConfig: memoize(new Map(), findOpaqueConfig),
  };
}

function stepInventory(inventory, app) {
  const rows = inventory.isolation?.steps ?? inventory.steps;
  if (!Array.isArray(rows) || rows.length === 0) throw new Error('Missing step enrollment');
  const steps = new Map();
  const owned = new Set();
  for (const entry of rows) {
    const privateFiles = entry?.private ?? [];
    if (!isSourcePath(entry?.path) || !Array.isArray(privateFiles) || privateFiles.some((file) => !isSourcePath(file))) {
      throw new Error('Invalid step or private module path');
    }
    const files = [entry.path, ...privateFiles].map((path) => posix.join(app, path));
    if (files.some((file) => owned.has(file)) || new Set(files).size !== files.length) {
      throw new Error('Duplicate step implementation ownership');
    }
    files.forEach((file) => owned.add(file));
    steps.set(files[0], new Set(files.slice(1)));
  }
  return steps;
}

function* ancestors(directory) {
  for (let current = directory; ; current = posix.dirname(current)) {
    yield current;
    if (current === '.') return;
  }
}

function matchesAlias(pattern, specifier) {
  const star = pattern.indexOf('*');
  return star === -1 ? pattern === specifier :
    specifier.startsWith(pattern.slice(0, star)) && specifier.endsWith(pattern.slice(star + 1));
}

function checkResolutionConfig({ read, opaqueConfig }, file, specifier) {
  for (const directory of ancestors(posix.dirname(file))) {
    const opaque = opaqueConfig(directory);
    if (opaque) throw new Error(`Unsupported build resolution in ${posix.join(directory, opaque)}`);
    for (const name of ['tsconfig.json', 'jsconfig.json']) {
      const path = posix.join(directory, name);
      const text = read(path);
      if (text === undefined) continue;
      const { config, error } = ts.parseConfigFileTextToJson(path, text);
      const options = config?.compilerOptions;
      if (error || config?.extends || options?.baseUrl || options?.rootDirs || options?.moduleSuffixes || options?.customConditions ||
          options?.moduleResolution?.toLowerCase?.() === 'bundler' ||
          Object.keys(options?.paths ?? {}).some((pattern) => matchesAlias(pattern, specifier))) {
        throw new Error(`Unsupported build resolution for ${specifier} in ${path}`);
      }
    }
  }
}

function checkPnpmAncestors(snapshot, appDirectory, limitation) {
  for (const directory of ancestors(appDirectory)) {
    for (const marker of pnpmMarkerFiles) {
      const markerPath = posix.join(directory, marker);
      try {
        if (snapshot.hasFile(markerPath)) {
          limitation(`${markerPath}: pnpm workspace or lockfile dependency attribution is unsupported`);
        }
      } catch (error) {
        limitation(`${directory}: ${error.message}`);
      }
    }
    const manifestPath = posix.join(directory, packagePath);
    try {
      const manifest = snapshot.json(manifestPath);
      if (hasPnpmPackageConfig(manifest)) {
        limitation(`${manifestPath}: pnpm package manager configuration is unsupported for dependency attribution`);
      }
    } catch (error) {
      limitation(`${directory}: ${error.message}`);
    }
  }
}

function checkEnclosingWorkspaces(snapshot, installationDirectory) {
  const { json, hasFile } = snapshot;
  for (const directory of ancestors(posix.dirname(installationDirectory))) {
    for (const marker of pnpmMarkerFiles) {
      const markerPath = posix.join(directory, marker);
      if (hasFile(markerPath)) {
        throw new Error(`Unsupported pnpm workspace or lockfile resolution in ${markerPath}`);
      }
    }
    const manifestPath = posix.join(directory, packagePath);
    const manifest = json(manifestPath);
    if (!manifest) continue;
    if (hasPnpmPackageConfig(manifest)) {
      throw new Error(`Unsupported pnpm workspace or lockfile resolution in ${manifestPath}`);
    }
    const workspace = manifest.workspaces;
    if (workspace === undefined) continue;
    const relative = posix.relative(directory, installationDirectory);
    // Only rule out ownership for simple positive patterns with unambiguous path matching.
    if (!Array.isArray(workspace) || workspace.some((pattern) =>
      typeof pattern !== 'string' || !/^(?:(?:[\w.-]+|\*)\/)*(?:[\w.-]+|\*)$/u.test(pattern) ||
      pattern.split('/').some((part) => part === '.' || part === '..') ||
      [...ancestors(relative)].some((path) => posix.matchesGlob(path, pattern)))) {
      throw new Error(`Unsupported npm workspace resolution in ${manifestPath}`);
    }
  }
}

function installation(snapshot, file, name) {
  const { json, hasFile } = snapshot;
  for (const directory of ancestors(posix.dirname(file))) {
    for (const marker of pnpmMarkerFiles) {
      const markerPath = posix.join(directory, marker);
      if (hasFile(markerPath)) {
        throw new Error(`Unsupported pnpm workspace or lockfile resolution in ${markerPath}`);
      }
    }
    const manifestPath = posix.join(directory, packagePath);
    const manifest = json(manifestPath);
    const lockfilePath = posix.join(directory, lockPath);
    const lockfile = json(lockfilePath);
    if (hasPnpmPackageConfig(manifest)) {
      throw new Error(`Unsupported pnpm workspace or lockfile resolution in ${manifestPath}`);
    }
    if (!manifest && !lockfile) continue;
    if (!manifest || !lockfile) {
      if (directory !== '.') checkEnclosingWorkspaces(snapshot, directory);
      throw new Error(`Missing installation manifest or lockfile in ${directory}`);
    }
    if (manifest.name === name || manifest.workspaces || manifest.overrides || manifest.packageManager &&
        !/^npm@/u.test(manifest.packageManager) ||
        otherLockOrConfigFiles.some((config) => hasFile(posix.join(directory, config)))) {
      throw new Error(`Unsupported package resolution in ${directory}`);
    }
    const categories = ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies'];
    const declared = categories.filter((key) => Object.hasOwn(manifest[key] ?? {}, name));
    if (declared.length === 0) throw new Error(`Undeclared runtime package ${name} in ${manifestPath}`);
    if (declared.some((key) => typeof manifest[key][name] !== 'string' ||
        lockfile.packages?.['']?.[key]?.[name] !== manifest[key][name])) {
      throw new Error(`Package manifest and lockfile disagree on ${name} in ${directory}`);
    }
    if (declared.some((key) => /[:/\\]/u.test(manifest[key][name]))) {
      throw new Error(`Unsupported source or alias for ${name} in ${manifestPath}`);
    }
    if (directory !== '.') checkEnclosingWorkspaces(snapshot, directory);
    return { directory, lockfile, lockfilePath };
  }
  throw new Error(`No npm installation found for ${name}`);
}

function runtimeImports(file, content, addLimitation) {
  const source = ts.createSourceFile(file, content, ts.ScriptTarget.Latest, true);
  if (source.parseDiagnostics.length > 0) {
    addLimitation('Could not parse TypeScript');
    return [];
  }
  const imports = new Set();
  function visit(node) {
    if (ts.isImportDeclaration(node)) {
      // A declaration-level import type is erased. An all-inline-type import can still load the module.
      if (node.importClause?.isTypeOnly) return;
      if (node.attributes || !ts.isStringLiteral(node.moduleSpecifier)) addLimitation('Unsupported import attributes or specifier');
      else imports.add(node.moduleSpecifier.text);
      return;
    }
    if (ts.isImportEqualsDeclaration(node) && !node.isTypeOnly ||
        ts.isExportDeclaration(node) && node.moduleSpecifier && !node.isTypeOnly ||
        node.kind === ts.SyntaxKind.ImportKeyword ||
        ts.isIdentifier(node) && ['require', 'eval', 'createRequire'].includes(node.text)) {
      addLimitation('Unsupported dynamic load, import alias, or runtime re-export');
      return;
    }
    if (!ts.isImportTypeNode(node)) ts.forEachChild(node, visit);
  }
  visit(source);
  return imports;
}

function traceStep(snapshot, step, privateFiles, limitation) {
  const { read } = snapshot;
  const instances = new Map();
  const unknownFiles = new Set();
  const importCoverage = new Map();
  const seen = new Set();
  function visit(file, chain) {
    if (seen.has(file)) return;
    seen.add(file);
    const report = (message) => limitation(`${chain.join(' -> ')}: ${message}`);
    try {
      const text = read(file);
      if (text === undefined) throw new Error('Enrolled implementation is missing');
      for (const specifier of runtimeImports(file, text, (message) => {
        unknownFiles.add(file);
        report(message);
      })) {
        const importKey = JSON.stringify([file, specifier]);
        try {
          if (specifier.startsWith('./') || specifier.startsWith('../')) {
            const imported = posix.join(posix.dirname(file), specifier);
            const relative = posix.relative(posix.dirname(file), imported);
            const target = imported.endsWith('.js') && read(imported) === undefined
              ? imported.slice(0, -3) + '.ts' : imported;
            if (!privateFiles.has(target) ||
                specifier !== (relative.startsWith('../') ? relative : `./${relative}`)) {
              throw new Error(`Undeclared or unsupported local runtime import ${specifier}`);
            }
            checkResolutionConfig(snapshot, file, specifier);
            visit(target, [...chain, target]);
            continue;
          }
          if (isBuiltin(specifier)) throw new Error(`Node built-in ${specifier} has no npm lockfile identity`);
          const pkg = /^(?<name>(?:@[a-z\d][a-z\d._-]*\/)?[a-z\d][a-z\d._-]*)(?:\/[a-z\d._/-]+)?$/u.exec(specifier);
          if (!pkg) throw new Error(`Unsupported runtime import or alias ${specifier}`);
          checkResolutionConfig(snapshot, file, specifier);
          const { directory, lockfile, lockfilePath } = installation(snapshot, file, pkg.groups.name);
          const trace = traceNpmDependency(lockfile, { specifier, from: posix.relative(directory, file) });
          if (trace.status !== 'known') throw new Error(`${specifier}: ${trace.reason}`);
          const installed = new Map(trace.instances.map((dependency) => [dependency.path, dependency]));
          for (const dependency of trace.instances) {
            const key = JSON.stringify([file, specifier, lockfilePath, dependency.path]);
            const packages = dependency.chainPaths.map((path) => {
              const { name, version } = installed.get(path);
              return path === dependency.path ? `${name}@${version} (${posix.join(directory, path)})` : `${name}@${version}`;
            });
            instances.set(key, {
              identity: npmInstanceFingerprint(dependency),
              chain: [...chain, ...packages],
              files: chain, specifier, importKey, dependency,
            });
          }
          importCoverage.set(importKey, 'known');
          report(`External runtime import ${specifier} is outside the step isolation policy`);
        } catch (error) {
          if (specifier.startsWith('./') || specifier.startsWith('../')) unknownFiles.add(file);
          else importCoverage.set(importKey, 'unknown');
          report(error.message);
        }
      }
    } catch (error) {
      unknownFiles.add(file);
      report(error.message);
    }
  }
  visit(step, [step]);
  return { instances, unknownFiles, importCoverage };
}

function snapshotTraces(snapshot, manifests, limitation) {
  const steps = new Map();
  const unknown = new Set();
  const checkedApps = new Set();
  for (const manifest of manifests) {
    const appDirectory = posix.dirname(manifest);
    if (!checkedApps.has(appDirectory)) {
      checkedApps.add(appDirectory);
      checkPnpmAncestors(snapshot, appDirectory, limitation);
    }
    try {
      const inventory = snapshot.json(manifest);
      if (!inventory) throw new Error('No enrolled step inventory in this snapshot');
      for (const [step, privateFiles] of stepInventory(inventory, appDirectory)) {
        steps.set(step, traceStep(snapshot, step, privateFiles, limitation));
      }
    } catch (error) {
      unknown.add(appDirectory);
      limitation(`${manifest}: ${error.message}`);
    }
  }
  return { steps, unknown };
}

function differs(before, after) {
  return before?.identity !== after?.identity ||
    JSON.stringify(before?.chain) !== JSON.stringify(after?.chain);
}

function uncertain(snapshot, step, trace) {
  if ([...snapshot.unknown].some((app) => app === '.' || step.startsWith(`${app}/`))) return true;
  const data = snapshot.steps.get(step);
  if (!data) return false;
  const coverage = data.importCoverage.get(trace.importKey);
  if (coverage !== undefined) return coverage === 'unknown';
  return trace.files.some((file) => data.unknownFiles.has(file));
}

export function buildStepDependencyReport(root, { baseline, changed, examples = false, app } = {}) {
  if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(baseline ?? '') || !Array.isArray(changed)) {
    return { available: false, affectedSteps: [], limitations: ['Baseline or changed paths are unavailable'] };
  }
  if (examples && app !== undefined) {
    return { available: false, affectedSteps: [], limitations: ['Cannot combine --app with examples mode'] };
  }
  try {
    const { treeRoot, prefix } = gitCheckout(root);
    try {
      if (git(treeRoot, 'rev-parse', '--verify', '--end-of-options', `${baseline}^{commit}`).trim() !== baseline) {
        throw new Error();
      }
    } catch {
      throw new Error(`Approved base commit ${baseline} is missing from the checkout`);
    }
    if (git(treeRoot, 'ls-files', '--unmerged', '-z') !== '') {
      throw new Error('The checkout has unresolved merge paths');
    }
    const hiddenTrackedPaths = git(treeRoot, 'ls-files', '-v', '-z').split('\0')
      .filter((entry) => /^[a-zS] /u.test(entry)).map((entry) => JSON.stringify(entry.slice(2)));
    if (hiddenTrackedPaths.length > 0) {
      throw new Error(`The checkout has hidden tracked paths: ${hiddenTrackedPaths.join(', ')}`);
    }
    if (app !== undefined) {
      if (prefix !== '' || realpathSync(root) !== realpathSync(treeRoot)) {
        throw new Error('Provide the repository checkout root when using --app <root-rel>');
      }
      resolveAppScope(treeRoot, app);
    }
    const changedEntries = changed.map((path) => ({ path, repoPath: requireChangedPath(prefix, path) }));
    const baselineSnapshot = baselineReader(treeRoot, baseline);
    const baselineConfigs = new Map();
    for (const path of baselineSnapshot.paths) {
      const name = posix.basename(path);
      if (opaqueResolutionConfig.test(name)) baselineConfigs.set(posix.dirname(path), name);
    }
    const baseSnapshot = snapshot(baselineSnapshot, (directory) => baselineConfigs.get(directory));
    const currentSnapshot = snapshot(candidateReader(treeRoot), (directory) => {
      const target = join(treeRoot, directory);
      const stat = lstatSync(target, { throwIfNoEntry: false });
      if (!stat?.isDirectory()) return undefined;
      return readdirSync(target).sort().find((name) => opaqueResolutionConfig.test(name));
    });
    const manifests = app !== undefined
      ? [posix.join(app, inventoryPath)]
      : examples
        ? [...new Set([
          ...baselineSnapshot.paths.filter((path) => path.startsWith(prefix) && exampleInventory.test(path.slice(prefix.length)) &&
            !path.slice(prefix.length).split('/').some((part) => ignoredDirectories.includes(part))),
          ...currentInventories(treeRoot, prefix),
        ])].sort()
        : [posix.join(prefix, inventoryPath)];
    if (manifests.length === 0) throw new Error('No step inventories found');
    const limitations = new Set();
    const before = snapshotTraces(baseSnapshot, manifests, (message) => limitations.add(`Baseline: ${message}`));
    const after = snapshotTraces(currentSnapshot, manifests, (message) => limitations.add(`Current: ${message}`));
    if (before.steps.size === 0 || after.steps.size === 0) limitations.add('One or both snapshots have no readable step enrollment');
    const affectedSteps = [];
    for (const path of [...new Set([...before.steps.keys(), ...after.steps.keys()])].sort()) {
      const base = before.steps.get(path)?.instances ?? new Map();
      const current = after.steps.get(path)?.instances ?? new Map();
      const finding = { path: posix.relative(prefix || '.', path), reasons: new Set(), before: [], after: [] };
      for (const key of [...new Set([...base.keys(), ...current.keys()])].sort()) {
        const previous = base.get(key);
        const next = current.get(key);
        if (!previous && uncertain(before, path, next)) continue;
        if (!next && uncertain(after, path, previous)) continue;
        if (!differs(previous, next)) continue;
        finding.reasons.add(`Runtime dependency changed for import ${JSON.stringify((next ?? previous).specifier)}`);
        if (previous && next && previous.dependency.version === next.dependency.version) {
          if (previous.dependency.integrity !== next.dependency.integrity) {
            finding.reasons.add(`Locked content integrity changed for ${next.dependency.name}@${next.dependency.version}`);
          }
          if (previous.dependency.resolved !== next.dependency.resolved) {
            finding.reasons.add(`Locked package source changed for ${next.dependency.name}@${next.dependency.version}`);
          }
        }
        if (previous) finding.before.push(previous.chain);
        if (next) finding.after.push(next.chain);
      }
      if (finding.reasons.size) affectedSteps.push({ ...finding, reasons: [...finding.reasons].sort() });
    }
    for (const { path, repoPath } of changedEntries) {
      if (isPnpmLockfilePath(path) || isPnpmWorkspacePath(path)) {
        const kind = isPnpmLockfilePath(path) ? 'pnpm lockfile' : 'pnpm workspace configuration';
        limitations.add(`${path}: ${kind} dependency attribution is unsupported; full verification is required`);
        for (const [label, reader] of [['Baseline', baseSnapshot], ['Current', currentSnapshot]]) {
          try {
            reader.hasFile(repoPath);
          } catch (error) {
            limitations.add(`${label}: ${error.message}`);
          }
        }
      } else if (/(?:^|\/)(?:package(?:-lock)?\.json|npm-shrinkwrap\.json)$/u.test(path)) {
        limitations.add(`${path}: shared workflow, adapter, framework, or other installation dependencies cannot be attributed by step imports alone`);
        if (posix.basename(path) !== packagePath) {
          for (const [label, reader] of [['Baseline', baseSnapshot], ['Current', currentSnapshot]]) {
            try {
              const lockfile = reader.json(repoPath);
              if (!lockfile) limitations.add(`${label}: ${path}: Missing lockfile`);
              else if (![2, 3].includes(lockfile.lockfileVersion) || !lockfile.packages?.['']) {
                limitations.add(`${label}: ${path}: Expected npm v2 or v3 lockfile with a packages table and root entry`);
              }
            } catch (error) {
              limitations.add(`${label}: ${error.message}`);
            }
          }
        }
      } else if (npmConfiguration.test(path) || opaqueResolutionConfig.test(posix.basename(path)) ||
          /^[jt]sconfig[^/]*\.json$/u.test(posix.basename(path))) {
        limitations.add(`${path}: changed build or package resolution configuration has unknown step impact`);
      }
    }
    return { available: true, affectedSteps, limitations: [...limitations].sort() };
  } catch (error) {
    return { available: false, affectedSteps: [], limitations: [error.message] };
  }
}
