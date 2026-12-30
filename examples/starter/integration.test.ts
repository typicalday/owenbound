import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { starterCases } from './fixtures/cases.ts';
import { evaluateRequest } from './starter.ts';
import { worker } from './worker.ts';

const cliPath = fileURLToPath(new URL('./cli.ts', import.meta.url));

test('starter JSON fixtures match the typed cases across programmatic, Worker, and CLI adapters', async () => {
  for (const fixture of starterCases) {
    const raw = readFileSync(new URL(`./fixtures/${fixture.fixtureFile}`, import.meta.url), 'utf8');
    const parsed = JSON.parse(raw);
    assert.deepEqual(parsed, fixture.input, `Fixture file ${fixture.fixtureFile} drifted from cases.ts`);

    const direct = await evaluateRequest(parsed);
    assert.deepEqual(direct, fixture.expected, `${fixture.name}: programmatic mismatch`);

    const response = await worker.fetch(new Request('https://starter.example/requests', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: raw,
    }));
    assert.equal(response.status, fixture.httpStatus, `${fixture.name}: HTTP status mismatch`);
    assert.deepEqual(await response.json(), fixture.expected, `${fixture.name}: HTTP body mismatch`);

    let stdout = '';
    let exitCode = 0;
    try {
      stdout = execFileSync(process.execPath, [
        '--disable-warning=ExperimentalWarning',
        '--experimental-strip-types',
        cliPath,
        raw,
      ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (error) {
      if (typeof error === 'object' && error !== null && 'status' in error && 'stdout' in error) {
        exitCode = Number(error.status);
        stdout = String(error.stdout);
      } else {
        throw error;
      }
    }
    assert.equal(exitCode, fixture.cliExitCode, `${fixture.name}: CLI exit code mismatch`);
    assert.deepEqual(JSON.parse(stdout), fixture.expected, `${fixture.name}: CLI stdout mismatch`);
  }
});
