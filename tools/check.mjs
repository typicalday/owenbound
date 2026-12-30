#!/usr/bin/env node

import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  buildVerificationPlan, fullSuites, planChecks, reportPlan, reportStepDependencies, runTests,
} from './check-selection.mjs';

try {
  const { values } = parseArgs({
    options: {
      base: { type: 'string' },
      full: { type: 'boolean' },
      plan: { type: 'boolean' },
      json: { type: 'boolean' },
      help: { type: 'boolean' },
    },
  });
  if (values.help) {
    console.log('Usage: owenflow-check [--base <git-revision>] [--full] [--plan [--json]]');
  } else if (values.json && !values.plan) {
    throw new Error('--json requires --plan');
  } else if (values.json) {
    const root = process.cwd();
    const document = await buildVerificationPlan(root, values);
    console.log(JSON.stringify(document, null, 2));
    if (document.lint.status !== 'passed') process.exitCode = 1;
  } else {
    const root = process.cwd();
    const plan = planChecks(root, values);
    await reportStepDependencies(root, plan);
    execFileSync(process.execPath, [fileURLToPath(new URL('./policy.mjs', import.meta.url)), 'lint', root], { stdio: 'inherit' });
    const files = plan.mode === 'full' ? fullSuites(root) : plan.selected.map(({ file }) => file);
    reportPlan(plan, files);
    if (!values.plan) runTests(root, files);
  }
} catch (error) {
  if (error.status === undefined) console.error(error.message);
  process.exitCode = error.status || 1;
}
