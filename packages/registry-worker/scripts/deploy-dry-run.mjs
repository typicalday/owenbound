import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const pkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = resolve(pkgRoot, '../..');
const wranglerPath = join(pkgRoot, 'wrangler.toml');

export function validateWranglerToml(tomlText, packageDir) {
  const findings = [];
  const check = (pattern, message) => {
    if (!pattern.test(tomlText)) findings.push(message);
  };

  check(/^\s*name\s*=\s*"owenbound-registry-worker"\s*$/mu, 'Missing name = "owenbound-registry-worker"');
  check(/^\s*main\s*=\s*"src\/index\.ts"\s*$/mu, 'Missing main = "src/index.ts"');
  check(/^\s*compatibility_date\s*=\s*"\d{4}-\d{2}-\d{2}"\s*$/mu, 'Missing valid compatibility_date');
  check(/^\s*workers_dev\s*=\s*false\s*$/mu, 'Expected workers_dev = false for production safety');
  check(/\[\[r2_buckets\]\][\s\S]*?binding\s*=\s*"REGISTRY_BUCKET"/mu, 'Missing REGISTRY_BUCKET R2 binding');
  check(
    /\[\[durable_objects\.bindings\]\][\s\S]*?name\s*=\s*"REGISTRY_CATALOG"[\s\S]*?class_name\s*=\s*"RegistryCatalogDO"/mu,
    'Missing REGISTRY_CATALOG -> RegistryCatalogDO Durable Object binding',
  );
  check(
    /\[\[migrations\]\][\s\S]*?new_sqlite_classes\s*=\s*\[\s*"RegistryCatalogDO"\s*\]/mu,
    'Missing SQLite Durable Object migration new_sqlite_classes = ["RegistryCatalogDO"]',
  );

  const mainPath = join(packageDir, 'src/index.ts');
  if (!existsSync(mainPath)) {
    findings.push(`Missing Worker entry point: ${mainPath}`);
  }
  return findings;
}

function resolveVerificationEntry(root) {
  const distPath = join(root, 'dist/src/verification/index.js');
  if (existsSync(distPath)) return distPath;
  const srcPath = join(root, 'src/verification/index.ts');
  if (existsSync(srcPath)) return srcPath;
  throw new Error('Could not resolve @typicalday/owenbound/verification in dist/ or src/');
}

async function main() {
  assert.ok(existsSync(wranglerPath), `Missing ${wranglerPath}`);
  const tomlText = readFileSync(wranglerPath, 'utf8');
  const tomlFindings = validateWranglerToml(tomlText, pkgRoot);
  if (tomlFindings.length > 0) {
    throw new Error(`wrangler.toml validation failed:\n- ${tomlFindings.join('\n- ')}`);
  }

  const verificationEntry = resolveVerificationEntry(repoRoot);
  const boundaryPlugin = {
    name: 'owenbound-worker-offline-boundary',
    setup(buildApi) {
      buildApi.onResolve({ filter: /^[^./]/ }, (args) => {
        if (args.path.startsWith('node:')) {
          return { errors: [{ text: `Forbidden Node.js built-in import in Worker bundle: ${args.path}` }] };
        }
        if (args.path === '@typicalday/owenbound/verification') {
          return { path: verificationEntry };
        }
        if (args.path === '@cfworker/json-schema') {
          if (args.importer.includes('/src/core/') || args.importer.includes('/dist/src/core/')) {
            return undefined;
          }
          return {
            errors: [{ text: `Direct import of @cfworker/json-schema is forbidden outside Owenbound core: ${args.importer}` }],
          };
        }
        return {
          errors: [{ text: `Forbidden external dependency in Worker bundle: ${args.path} (from ${args.importer})` }],
        };
      });
    },
  };

  const result = await build({
    entryPoints: [join(pkgRoot, 'src/index.ts')],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    conditions: ['workerd', 'worker', 'browser'],
    target: 'es2022',
    metafile: true,
    nodePaths: [join(repoRoot, 'node_modules')],
    plugins: [boundaryPlugin],
    tsconfigRaw: { compilerOptions: {} },
  });

  const output = result.outputFiles[0];
  assert.ok(output && output.contents.byteLength > 0, 'Expected non-empty bundled Worker output');

  const metaOutputs = Object.values(result.metafile.outputs);
  assert.equal(metaOutputs.length, 1, 'Expected single bundled Worker entry output');
  const entryMeta = metaOutputs[0];
  assert.equal(entryMeta.imports.length, 0, `Expected zero external runtime imports, found: ${JSON.stringify(entryMeta.imports)}`);
  assert.ok(entryMeta.exports.includes('default'), 'Worker bundle must export default fetch handler');
  assert.ok(entryMeta.exports.includes('RegistryCatalogDO'), 'Worker bundle must export RegistryCatalogDO');

  const inputFiles = Object.keys(result.metafile.inputs);
  console.log(
    `Offline deploy dry-run passed: wrangler.toml valid, bundled ${inputFiles.length} modules ` +
      `(${output.contents.byteLength} bytes, zero node:* or external imports, exports: default + RegistryCatalogDO).`,
  );
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}
