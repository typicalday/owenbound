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
  resolveCheckScope,
  runTests,
  runTestsWithReceipts,
} from './check-selection.mjs';

try {
  const { values } = parseArgs({
    options: {
      app: { type: 'string', multiple: true },
      base: { type: 'string' },
      full: { type: 'boolean' },
      plan: { type: 'boolean' },
      json: { type: 'boolean' },
      'receipt-store': { type: 'string' },
      'remote-receipt-store': { type: 'string' },
      'remote-receipt-auth-env': { type: 'string' },
      'allow-unsigned-remote': { type: 'boolean' },
      'use-receipts': { type: 'boolean' },
      'write-receipts': { type: 'boolean' },
      'verify-key': { type: 'string' },
      'sign-key': { type: 'string' },
      help: { type: 'boolean' },
    },
  });
  if (values.help) {
    console.log(
      'Usage: owenbound-check [--app <root-rel>] [--base <git-revision>] [--full] [--plan [--json]] ' +
      '[--receipt-store <dir>] [--remote-receipt-store <url>] [--remote-receipt-auth-env <env>] [--allow-unsigned-remote] ' +
      '[--use-receipts] [--write-receipts] [--verify-key <pub.pem>] [--sign-key <priv.pem>]',
    );
  } else if (values.json && !values.plan) {
    throw new Error('--json requires --plan');
  } else {
    if (values.app && values.app.length > 1) {
      throw new Error('Provide --app at most once.');
    }
    const app = values.app?.[0];
    const options = { ...values, app };
    const receiptOptions = normalizeReceiptOptions(options);
    const root = process.cwd();
    const scope = resolveCheckScope(root, app);

    if (values.json) {
      const document = await buildVerificationPlan(root, options);
      console.log(JSON.stringify(document, null, 2));
      if (document.lint.status !== 'passed') process.exitCode = 1;
    } else {
      const plan = planChecks(root, options);
      await reportStepDependencies(root, plan, { app });
      execFileSync(
        process.execPath,
        [fileURLToPath(new URL('./policy.mjs', import.meta.url)), 'lint', ...(app !== undefined ? ['--app', app] : []), root],
        { stdio: 'inherit' },
      );
      const files = plan.mode === 'full' ? fullSuites(scope.appRoot) : plan.selected.map(({ file }) => file);
      const receiptEvaluation = receiptOptions.enabled
        ? await evaluateVerificationReceipts(root, files, { ...options, lintStatus: 'passed' })
        : null;
      reportPlan(plan, files, receiptEvaluation);
      if (!values.plan) {
        if (receiptEvaluation) {
          await runTestsWithReceipts(root, receiptEvaluation, options);
        } else {
          runTests(scope.appRoot, files);
        }
      }
    }
  }
} catch (error) {
  const isSubprocessExit =
    error?.name !== 'ReceiptTransportError' &&
    typeof error?.status === 'number' &&
    Number.isInteger(error.status) &&
    error.status >= 1 &&
    error.status <= 255;
  if (!isSubprocessExit) console.error(error?.message ?? String(error));
  process.exitCode = isSubprocessExit ? error.status : 1;
}
