#!/usr/bin/env node

import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  buildVerificationPlan,
  evaluateVerificationReceipts,
  fullSuites,
  normalizeReceiptOptions,
  planChecks,
  reportPlan,
  reportStepDependencies,
  runTests,
  runTestsWithReceipts,
} from './check-selection.mjs';

try {
  const { values } = parseArgs({
    options: {
      base: { type: 'string' },
      full: { type: 'boolean' },
      plan: { type: 'boolean' },
      json: { type: 'boolean' },
      'receipt-store': { type: 'string' },
      'use-receipts': { type: 'boolean' },
      'write-receipts': { type: 'boolean' },
      'verify-key': { type: 'string' },
      'sign-key': { type: 'string' },
      help: { type: 'boolean' },
    },
  });
  if (values.help) {
    console.log(
      'Usage: owenflow-check [--base <git-revision>] [--full] [--plan [--json]] ' +
      '[--receipt-store <dir>] [--use-receipts] [--write-receipts] [--verify-key <pub.pem>] [--sign-key <priv.pem>]',
    );
  } else if (values.json && !values.plan) {
    throw new Error('--json requires --plan');
  } else {
    const receiptOptions = normalizeReceiptOptions(values);
    if (values.json) {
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
      const receiptEvaluation = receiptOptions.enabled
        ? await evaluateVerificationReceipts(root, files, { ...values, lintStatus: 'passed' })
        : null;
      reportPlan(plan, files, receiptEvaluation);
      if (!values.plan) {
        if (receiptEvaluation) {
          await runTestsWithReceipts(root, receiptEvaluation, values);
        } else {
          runTests(root, files);
        }
      }
    }
  }
} catch (error) {
  if (error.status === undefined) console.error(error.message);
  process.exitCode = error.status || 1;
}
