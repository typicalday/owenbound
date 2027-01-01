import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';

const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex');

export function expectedTarballFilename(expectedName, expectedVersion) {
  assert.ok(typeof expectedName === 'string' && expectedName.length > 0, 'Expected a package name.');
  assert.ok(typeof expectedVersion === 'string' && expectedVersion.length > 0, 'Expected a package version.');
  const stem = expectedName.replace(/^@/u, '').replaceAll('/', '-');
  return `${stem}-${expectedVersion}.tgz`;
}

export function resolvePackageDirOption({ argv = process.argv.slice(2), env = process.env } = {}) {
  const { values } = parseArgs({
    args: argv,
    options: {
      'package-dir': { type: 'string' },
    },
  });
  const packageDir = values['package-dir'] ?? env.OWENBOUND_PACKAGE_DIR;
  assert.ok(
    typeof packageDir === 'string' && packageDir.trim().length > 0,
    'Pass --package-dir <dir> or set OWENBOUND_PACKAGE_DIR to the retained package directory containing SHA256SUMS and the .tgz tarball.',
  );
  return resolve(packageDir);
}

export function parseSha256Sums(contents, expectedFilename) {
  const lines = contents.replace(/\r\n/gu, '\n').split('\n');
  if (lines.at(-1) === '') lines.pop();
  assert.equal(lines.length, 1, 'Expected SHA256SUMS to contain exactly one checksum entry.');
  const match = /^([0-9a-f]{64})  ([^\s/\\]+)$/u.exec(lines[0]);
  assert.ok(match, 'Malformed SHA256SUMS entry.');
  const [, digest, filename] = match;
  assert.ok(filename !== '.' && filename !== '..' && !filename.includes('..'), `Invalid tarball filename in SHA256SUMS: ${filename}`);
  if (expectedFilename !== undefined) {
    assert.equal(filename, expectedFilename, `Expected SHA256SUMS to reference ${expectedFilename}, found ${filename}.`);
  }
  return { digest, filename };
}

export function verifyRetainedTarball(packageDir, { expectedName, expectedVersion }) {
  const resolvedDir = resolve(packageDir);
  const dirStat = lstatSync(resolvedDir, { throwIfNoEntry: false });
  assert.ok(dirStat?.isDirectory(), `Retained package directory does not exist: ${resolvedDir}`);

  const sumsPath = join(resolvedDir, 'SHA256SUMS');
  const sumsStat = lstatSync(sumsPath, { throwIfNoEntry: false });
  assert.ok(sumsStat?.isFile(), `Missing SHA256SUMS regular file in ${resolvedDir}`);

  const expectedFilename = expectedTarballFilename(expectedName, expectedVersion);
  const { digest, filename } = parseSha256Sums(readFileSync(sumsPath, 'utf8'), expectedFilename);

  const tarballPath = join(resolvedDir, filename);
  const tarballStat = lstatSync(tarballPath, { throwIfNoEntry: false });
  assert.ok(tarballStat?.isFile(), `Missing retained package tarball ${filename} in ${resolvedDir}`);

  const actualDigest = sha256Hex(readFileSync(tarballPath));
  assert.equal(actualDigest, digest, `SHA-256 mismatch for ${filename}: expected ${digest}, got ${actualDigest}.`);
  return { tarballPath, filename, digest };
}

function selectExportTarget(target, subpath) {
  if (typeof target === 'string') return target;
  if (target && typeof target === 'object') {
    for (const condition of ['workerd', 'worker', 'browser', 'import', 'default']) {
      if (typeof target[condition] === 'string') return target[condition];
    }
  }
  throw new Error(`Unsupported export target for ${subpath}`);
}

export function extractVerifiedTarball(tarballPath, destinationDir, { expectedName, expectedVersion }) {
  mkdirSync(destinationDir, { recursive: true });
  execFileSync('tar', ['-xzf', tarballPath, '-C', destinationDir], { stdio: 'pipe' });

  const packageRoot = join(destinationDir, 'package');
  const manifestPath = join(packageRoot, 'package.json');
  assert.ok(lstatSync(manifestPath, { throwIfNoEntry: false })?.isFile(), 'Unpacked tarball is missing package/package.json.');
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  assert.equal(manifest.name, expectedName, `Unexpected packed package name: ${manifest.name}`);
  assert.equal(manifest.version, expectedVersion, `Unexpected packed package version: ${manifest.version}`);
  assert.ok(manifest.exports && typeof manifest.exports === 'object', 'Unpacked package.json is missing exports.');

  const realPackageRoot = realpathSync(packageRoot);
  const exportsMap = new Map();
  for (const [subpath, target] of Object.entries(manifest.exports)) {
    assert.ok(subpath === '.' || subpath.startsWith('./'), `Invalid package export key: ${subpath}`);
    const relTarget = selectExportTarget(target, subpath);
    const resolvedTarget = resolve(packageRoot, relTarget);
    const relToRoot = relative(packageRoot, resolvedTarget);
    assert.ok(
      relToRoot !== '' && !relToRoot.startsWith('..') && !isAbsolute(relToRoot),
      `Export target escapes unpacked package directory: ${subpath} -> ${relTarget}`,
    );
    assert.ok(lstatSync(resolvedTarget, { throwIfNoEntry: false })?.isFile(), `Missing unpacked export target ${relTarget} for ${subpath}`);
    const realTarget = realpathSync(resolvedTarget);
    const realRel = relative(realPackageRoot, realTarget);
    assert.ok(
      realRel !== '' && !realRel.startsWith('..') && !isAbsolute(realRel),
      `Export target resolves outside unpacked package directory: ${subpath} -> ${relTarget}`,
    );
    const specifier = subpath === '.' ? expectedName : `${expectedName}/${subpath.slice(2)}`;
    exportsMap.set(specifier, realTarget);
  }
  return { packageRoot: realPackageRoot, manifest, exportsMap };
}

export function resolveTarballExport(specifier, exportsMap) {
  const resolved = exportsMap.get(specifier);
  if (!resolved) {
    throw new Error(`Export ${specifier} is not declared in the verified package tarball.`);
  }
  return resolved;
}

export function assertBundledFromTarball(inputPaths, { cwd, repoRoot, packageRoot }) {
  const realRepo = realpathSync(repoRoot);
  const realPackage = realpathSync(packageRoot);
  const isInside = (parent, candidate) => {
    const rel = relative(parent, candidate);
    return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel);
  };
  const resolved = inputPaths.map((entry) => {
    const abs = resolve(cwd, entry);
    return existsSync(abs) ? realpathSync(abs) : abs;
  });
  const fromTarball = resolved
    .filter((file) => isInside(realPackage, file))
    .map((file) => file.replaceAll('\\', '/'));

  assert.ok(
    fromTarball.some((file) => file.endsWith('/dist/src/core/index.js')),
    'Expected core entry point to be bundled from the verified tarball.',
  );
  assert.ok(
    fromTarball.some((file) => file.endsWith('/dist/src/recording/recorder.js')),
    'Expected recording entry point to be bundled from the verified tarball.',
  );
  assert.ok(
    fromTarball.some((file) => file.endsWith('/dist/src/adapters/r2/index.js')),
    'Expected R2 adapter entry point to be bundled from the verified tarball.',
  );

  for (const file of resolved) {
    const normalized = file.replaceAll('\\', '/');
    assert.ok(
      !isInside(join(realRepo, 'dist'), file),
      `Bundled a local dist/ file instead of the verified tarball: ${normalized}`,
    );
    assert.ok(
      !isInside(join(realRepo, 'src'), file),
      `Bundled repository src/ file instead of the verified tarball: ${normalized}`,
    );
    assert.ok(
      !/(?:^|\/)(?:packages\/inspect|node_modules\/@typicalday\/owenbound-inspect)\//u.test(normalized),
      `Bundled optional inspector module into the Worker bundle: ${normalized}`,
    );
  }
}
