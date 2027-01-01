#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { parseArgs } from 'node:util';
import {
  approvedCheckout, checkStepScope, gitToplevel, inventoryPath, isSourcePath,
  readBaselineFile, requireBaselineFile, resolveAppScope,
} from './step-scope.mjs';

function assertPassed(findings) {
  if (findings.length > 0) throw new Error(findings.join('\n'));
}

function legacySteps(inventory) {
  if (!Array.isArray(inventory?.steps) || inventory.steps.length === 0 ||
      inventory.steps.some((entry) => !isSourcePath(entry?.path) || !isSourcePath(entry?.contract))) {
    throw new Error(`${inventoryPath} in the approved base must list steps with relative .ts paths and contracts.`);
  }
  const paths = new Set(inventory.steps.map(({ path }) => path));
  if (paths.size !== inventory.steps.length || inventory.steps.some(({ contract }) => paths.has(contract))) {
    throw new Error(`${inventoryPath} cannot repeat a step or delegate an approved contract as a step.`);
  }
  return new Map(inventory.steps.map(({ path, contract }) => [path, contract]));
}

function resolveInventoryStep(step, app, hasStep) {
  if (app === undefined) {
    if (!hasStep(step)) throw new Error(`Step ${JSON.stringify(step)} is not in the approved base inventory.`);
    return step;
  }
  const matches = [];
  if (hasStep(step)) matches.push(step);
  const prefix = `${app}/`;
  if (step.startsWith(prefix)) {
    const stripped = step.slice(prefix.length);
    if (isSourcePath(stripped) && hasStep(stripped)) matches.push(stripped);
  }
  if (matches.length === 0) {
    throw new Error(`Step ${JSON.stringify(step)} is not in the approved base inventory for --app ${app}.`);
  }
  if (matches.length > 1) {
    throw new Error(`Step ${JSON.stringify(step)} is ambiguous for --app ${app}.`);
  }
  return matches[0];
}

async function lint([root = process.cwd(), ...extra], app) {
  if (extra.length > 0) throw new Error('Usage: owenbound-policy lint [--app <root-rel>] [application-root]');
  let target = root;
  if (app !== undefined) {
    const toplevel = gitToplevel(root);
    if (toplevel && realpathSync(root) !== realpathSync(toplevel)) {
      throw new Error('Provide the repository checkout root when using --app <root-rel>.');
    }
    target = resolveAppScope(root, app).appRoot;
  }
  const { lintApplication } = await import('./application-isolation.mjs');
  assertPassed(lintApplication(target));
  console.log('Owenbound application isolation passed.');
}

async function scope([candidate, base, step, ...extra], app) {
  if (extra.length > 0 || !candidate || !base || !isSourcePath(step)) {
    throw new Error('Usage: owenbound-policy [--app <root-rel>] <candidate-checkout-root> <approved-base-commit-sha> <exact-step-path>');
  }
  const root = approvedCheckout(candidate, base);
  const appScope = resolveAppScope(root, app);
  const inventory = JSON.parse(readBaselineFile(root, base, appScope.toRepoPath(inventoryPath)));
  let repoStep;
  if (Object.hasOwn(inventory, 'isolation')) {
    const { applicationInventory, lintApplication } = await import('./application-isolation.mjs');
    const { roles, steps } = applicationInventory(inventory);
    const appStep = resolveInventoryStep(step, app, (path) => {
      const entry = roles.get(path);
      return entry?.role === 'handler' || entry?.role === 'private';
    });
    const entry = roles.get(appStep);
    repoStep = appScope.toRepoPath(appStep);
    requireBaselineFile(root, base, appScope.toRepoPath(steps.get(entry.owner).contract));
    checkStepScope(root, base, repoStep, { app });
    assertPassed(lintApplication(appScope.appRoot, { inventory }));
  } else {
    const contracts = legacySteps(inventory);
    const appStep = resolveInventoryStep(step, app, (path) => contracts.has(path));
    const contract = contracts.get(appStep);
    repoStep = appScope.toRepoPath(appStep);
    requireBaselineFile(root, base, appScope.toRepoPath(contract));
    checkStepScope(root, base, repoStep, { app });
    const path = relative(dirname(appStep), contract).split(sep).join('/');
    const specifier = path.startsWith('../') ? path : `./${path}`;
    const { inspectFile } = await import('./step-boundaries.mjs');
    assertPassed(inspectFile(join(appScope.appRoot, appStep), appScope.appRoot, {
      allowedImports: new Set([
        specifier, specifier.replace(/\.ts$/u, '.js'), '@typicalday/owenbound/step-api',
      ]),
      step: true,
    }));
  }
  console.log(`Owenbound policy passed for ${repoStep} against ${base}.`);
}

async function main() {
  const { values, positionals } = parseArgs({
    args: process.argv.slice(2),
    options: {
      app: { type: 'string', multiple: true },
    },
    allowPositionals: true,
  });
  if (values.app && values.app.length > 1) {
    throw new Error('Provide --app at most once.');
  }
  const app = values.app?.[0];
  if (positionals[0] === 'lint') await lint(positionals.slice(1), app);
  else await scope(positionals, app);
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
