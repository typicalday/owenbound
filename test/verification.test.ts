import assert from 'node:assert/strict';
import test from 'node:test';
import { compileWorkflow, defineArtifact, defineStep, runWorkflow } from '../src/core/index.ts';
import type { JsonSchema } from '../src/core/index.ts';
import { canonicalDigest, canonicalJson, planVerification } from '../src/verification/index.ts';
import type { VerificationChanges, VerificationSuite } from '../src/verification/index.ts';

const input = defineArtifact<number>('input', { type: 'number' });
const normalized = defineArtifact<number>('normalized', { type: 'number' });
const right = defineArtifact<number>('right', { type: 'number' });
const result = defineArtifact<number>('result', { type: 'number' });
const unrelated = defineArtifact<number>('unrelated', { type: 'number' });
function diamond(leftSchema: JsonSchema = { type: 'number' }, withLeftBinding = true) {
  const left = defineArtifact<number>('left', leftSchema);
  return compileWorkflow({
    inputs: { payload: input },
    steps: [
      withLeftBinding ? defineStep({
        id: 'join', inputs: { alpha: left, beta: right }, outputs: { result },
        run: ({ inputs }) => ({ result: inputs.alpha + inputs.beta }),
      }) : defineStep({
        id: 'join', inputs: { beta: right }, outputs: { result },
        run: ({ inputs }) => ({ result: inputs.beta }),
      }),
      defineStep({
        id: 'left', inputs: { normalized }, outputs: { left },
        run: ({ inputs }) => ({ left: inputs.normalized + 1 }),
      }),
      defineStep({
        id: 'right', inputs: { normalized }, outputs: { right },
        run: ({ inputs }) => ({ right: inputs.normalized * 2 }),
      }),
      defineStep({
        id: 'normalize', inputs: { input }, outputs: { normalized },
        run: ({ inputs }) => ({ normalized: Math.abs(inputs.input) }),
      }),
      defineStep({
        id: 'unrelated', inputs: { input }, outputs: { unrelated },
        run: ({ inputs }) => ({ unrelated: -inputs.input }),
      }),
    ],
    outputs: { result, unrelated },
  });
}
const workflow = diamond();

const suites = [
  { id: 'left-contract', subjects: [{ kind: 'contract', artifact: 'left' }] },
  { id: 'left-unit', subjects: [{ kind: 'step', step: 'left' }] },
  { id: 'right-unit', subjects: [{ kind: 'step', step: 'right' }] },
  { id: 'join-unit', subjects: [{ kind: 'step', step: 'join' }] },
  { id: 'join-left-binding', subjects: [{ kind: 'binding', step: 'join', artifact: 'left' }] },
  { id: 'join-right-binding', subjects: [{ kind: 'binding', step: 'join', artifact: 'right' }] },
  { id: 'join-integration', subjects: [{ kind: 'integration', step: 'join' }] },
  { id: 'unrelated-integration', subjects: [{ kind: 'integration', step: 'unrelated' }] },
  { id: 'workflow-acceptance', subjects: [{ kind: 'workflow' }] },
  { id: 'left-instance', subjects: [{ kind: 'instance', artifact: 'left' }] },
] as const satisfies readonly VerificationSuite[];
const baseline = { workflow, suites };

function selected(manifest: VerificationChanges) {
  return planVerification(workflow, suites, { baseline, ...manifest }).selected.map(({ id }) => id);
}

test('plans a contract change at producer, consumer, binding, and integration claims', () => {
  const plan = planVerification(diamond({ type: 'number', minimum: 0 }), suites, {
    baseline, complete: true, changes: [],
  });
  assert.equal(plan.mode, 'selective');
  assert.deepEqual(plan.selected.map(({ id }) => id), [
    'left-contract', 'left-unit', 'join-unit', 'join-left-binding', 'join-integration', 'unrelated-integration', 'workflow-acceptance', 'left-instance',
  ]);
  assert.deepEqual(plan.deferred, ['right-unit', 'join-right-binding']);
  assert.deepEqual(plan.selected.find(({ id }) => id === 'join-left-binding')?.reasons, [
    'Contract left changed the input binding of join',
  ]);
});

test('ignores schema object-key ordering when the actual contract is unchanged', () => {
  const original = diamond({ type: 'number', allOf: [{ minimum: 0, maximum: 20 }] });
  const reordered = diamond({ allOf: [{ maximum: 20, minimum: 0 }], type: 'number' });
  const plan = planVerification(reordered, suites, {
    baseline: { workflow: original, suites }, complete: true, changes: [],
  });
  assert.equal(plan.mode, 'selective');
  assert.deepEqual(plan.selected, []);
  assert.deepEqual(plan.deferred, suites.map(({ id }) => id));
});

test('falls back across graph and suite drift even with an otherwise complete inventory', () => {
  const withoutBinding = diamond(undefined, false);
  const unboundSuites = suites.filter(({ id }) => id !== 'join-left-binding');
  for (const plan of [
    planVerification(withoutBinding, suites, { baseline, complete: true, changes: [] }),
    planVerification(workflow, suites, {
      baseline: { workflow: withoutBinding, suites: unboundSuites }, complete: true, changes: [],
    }),
  ]) {
    assert.equal(plan.mode, 'full');
    assert(plan.fallbackReasons.includes('Workflow wiring changed'));
    assert.deepEqual(plan.selected.map(({ id }) => id), suites.map(({ id }) => id));
  }
  const suiteDrift = planVerification(workflow, unboundSuites, { baseline, complete: true, changes: [] });
  assert.equal(suiteDrift.mode, 'full');
  assert.deepEqual(suiteDrift.fallbackReasons, ['Verification suite declarations changed']);
});

test('selects whole workflow and legacy integration claims for any registered implementation change', () => {
  assert.deepEqual(selected({
    complete: true, changes: [{ kind: 'implementation', step: 'normalize' }],
  }), ['join-integration', 'unrelated-integration', 'workflow-acceptance']);
  assert.deepEqual(selected({
    complete: true, changes: [{ kind: 'implementation', step: 'left' }],
  }), ['left-unit', 'join-left-binding', 'join-integration', 'unrelated-integration', 'workflow-acceptance']);
});

test('distinguishes a covered artifact instance change from an uncovered instance change', () => {
  const covered = planVerification(workflow, suites, {
    baseline, complete: true, changes: [{ kind: 'instance', artifact: 'left' }],
  });
  assert.equal(covered.mode, 'selective');
  assert.deepEqual(covered.selected, [{
    id: 'left-instance',
    reasons: ['New instance of left affects its instance-specific claim'],
  }]);
  assert.deepEqual(covered.deferred, suites.filter(({ id }) => id !== 'left-instance').map(({ id }) => id));
  assert.deepEqual(covered.fallbackReasons, []);

  // Negative control: an instance change with no matching instance claim must fall back to full verification.
  const uncovered = planVerification(workflow, suites, {
    baseline, complete: true, changes: [{ kind: 'instance', artifact: 'right' }],
  });
  assert.equal(uncovered.mode, 'full');
  assert.deepEqual(uncovered.selected.map(({ id }) => id), suites.map(({ id }) => id));
  assert.deepEqual(uncovered.deferred, []);
  assert.deepEqual(uncovered.fallbackReasons, ['No verification claim covers instance right']);

  // Negative control: contract and workflow claims alone do not cover an instance change.
  const withoutInstanceClaim = suites.filter(({ id }) => id !== 'left-instance');
  const uncoveredLeft = planVerification(workflow, withoutInstanceClaim, {
    baseline: { workflow, suites: withoutInstanceClaim },
    complete: true,
    changes: [{ kind: 'instance', artifact: 'left' }],
  });
  assert.equal(uncoveredLeft.mode, 'full');
  assert.deepEqual(uncoveredLeft.selected.map(({ id }) => id), withoutInstanceClaim.map(({ id }) => id));
  assert.deepEqual(uncoveredLeft.deferred, []);
  assert.deepEqual(uncoveredLeft.fallbackReasons, ['No verification claim covers instance left']);

  // Negative control: combining a covered instance change with an uncovered instance change still triggers full verification.
  const mixed = planVerification(workflow, suites, {
    baseline,
    complete: true,
    changes: [
      { kind: 'instance', artifact: 'left' },
      { kind: 'instance', artifact: 'right' },
    ],
  });
  assert.equal(mixed.mode, 'full');
  assert.deepEqual(mixed.deferred, []);
  assert.deepEqual(mixed.fallbackReasons, ['No verification claim covers instance right']);
});

test('unions affected claims and preserves distinct reasons in declaration order', () => {
  const plan = planVerification(workflow, suites, {
    baseline,
    complete: true,
    changes: [
      { kind: 'implementation', step: 'left' },
      { kind: 'contract', artifact: 'left' },
      { kind: 'implementation', step: 'left' },
    ],
  });
  assert.deepEqual(plan.selected.find(({ id }) => id === 'left-unit')?.reasons, [
    'Implementation of left changed',
    'Contract left changed an input or output of left',
  ]);
  assert.deepEqual(plan.fallbackReasons, []);
});

test('falls back to the full suite for missing classification, unknown IDs, or uncovered changes', () => {
  const requests = [
    { complete: false, changes: [{ kind: 'contract', artifact: 'left' }] },
    { complete: true, changes: [{ kind: 'unknown', description: 'Toolchain upgraded' }] },
    { complete: true, changes: [{ kind: 'contract', artifact: 'renamed' }] },
    { complete: true, changes: [{ kind: 'instance', artifact: 'renamed' }] },
    { complete: true, changes: [{ kind: 'implementation', step: 'renamed' }] },
    { complete: true, changes: [null as never] },
  ] as const satisfies readonly VerificationChanges[];
  for (const request of requests) {
    const plan = planVerification(workflow, suites, { baseline, ...request });
    assert.equal(plan.mode, 'full');
    assert.deepEqual(plan.selected.map(({ id }) => id), suites.map(({ id }) => id));
    assert(plan.selected.every(({ reasons }) => reasons.length > 0));
    assert.deepEqual(plan.deferred, []);
    assert(plan.fallbackReasons.length > 0);
  }
  const partialSuites = suites.slice(0, 3);
  const plan = planVerification(workflow, partialSuites, {
    baseline: { workflow, suites: partialSuites },
    complete: true, changes: [{ kind: 'implementation', step: 'join' }],
  });
  assert.equal(plan.mode, 'full');
  assert.match(plan.selected[0]!.reasons[0]!, /No verification claim covers implementation join/);
  const uncoveredContract = planVerification(workflow, partialSuites, {
    baseline: { workflow, suites: partialSuites },
    complete: true, changes: [{ kind: 'contract', artifact: 'unrelated' }],
  });
  assert.equal(uncoveredContract.mode, 'full');
  assert.deepEqual(uncoveredContract.fallbackReasons, ['No verification claim covers contract unrelated']);
  const noBaseline = planVerification(workflow, suites, {
    complete: true, changes: [{ kind: 'instance', artifact: 'left' }],
  });
  assert.equal(noBaseline.mode, 'full');
  assert.match(noBaseline.fallbackReasons[0]!, /No baseline/);
  const counterfeit = planVerification(workflow, suites, {
    baseline: { workflow: {} as never, suites }, complete: true, changes: [],
  });
  assert.equal(counterfeit.mode, 'full');
  assert.deepEqual(counterfeit.fallbackReasons, ['The baseline workflow was not admitted by Owenbound']);
});

test('rejects duplicate suite IDs and unrecognized declared evidence subjects', () => {
  const changes = { complete: false, changes: [] };
  assert.throws(() => planVerification(workflow, [suites[0], suites[0]], changes), /duplicate.*left-contract/i);
  for (const [subject, error] of [
    [{ kind: 'contract', artifact: 'typo' }, /Unknown artifact typo/],
    [{ kind: 'step', step: 'typo' }, /Unknown step typo/],
    [{ kind: 'binding', step: 'join', artifact: 'normalized' }, /Unknown input binding/],
  ] as const) {
    assert.throws(() => planVerification(workflow, [{ id: 'bad', subjects: [subject] }], changes), error);
  }
});

test('an unexported side branch can fail the receipt workflow and selects its acceptance suite', { timeout: 3000 }, async () => {
  let recordReceipt!: () => void;
  const receiptPublished = new Promise<void>((resolve) => { recordReceipt = resolve; });
  const graph = compileWorkflow({
    inputs: { input },
    steps: [
      defineStep({
        id: 'receipt', inputs: { input }, outputs: { result },
        run: ({ inputs }) => ({ result: inputs.input }),
      }),
      defineStep({
        id: 'review', inputs: { input }, outputs: { unrelated },
        run: async () => {
          await receiptPublished;
          throw new Error('review unavailable');
        },
      }),
    ],
    outputs: { result },
  });
  const claims = [
    { id: 'receipt-unit', subjects: [{ kind: 'step', step: 'receipt' }] },
    { id: 'review-unit', subjects: [{ kind: 'step', step: 'review' }] },
    { id: 'order-acceptance', subjects: [{ kind: 'workflow' }] },
    { id: 'existing-order-acceptance', subjects: [{ kind: 'integration', step: 'receipt' }] },
  ] as const;
  const plan = planVerification(graph, claims, {
    baseline: { workflow: graph, suites: claims }, complete: true,
    changes: [{ kind: 'implementation', step: 'review' }],
  });
  assert.deepEqual(plan.selected.map(({ id }) => id), ['review-unit', 'order-acceptance', 'existing-order-acceptance']);
  assert.deepEqual(plan.deferred, ['receipt-unit']);
  await assert.rejects(runWorkflow(graph, {
    inputs: { input: 42 },
    onTrace(event) {
      if (event.stepId === 'receipt' && event.status === 'succeeded') recordReceipt();
    },
  }), /step review failed/i);
});

test('canonicalJson implements RFC 8785 primitives, strings, numbers, and UTF-16 key ordering', () => {
  assert.equal(canonicalJson(null), 'null');
  assert.equal(canonicalJson(true), 'true');
  assert.equal(canonicalJson(false), 'false');
  assert.equal(canonicalJson(''), '""');
  assert.equal(canonicalJson([]), '[]');
  assert.equal(canonicalJson({}), '{}');

  // RFC 8785 Section 3.2.2.3 & Appendix B number formatting (including -0 -> 0).
  assert.equal(canonicalJson(0), '0');
  assert.equal(canonicalJson(-0), '0');
  assert.equal(canonicalJson(333333333.33333329), '333333333.3333333');
  assert.equal(canonicalJson(1e30), '1e+30');
  assert.equal(canonicalJson(4.50), '4.5');
  assert.equal(canonicalJson(2e-3), '0.002');
  assert.equal(canonicalJson(0.000000000000000000000000001), '1e-27');
  assert.equal(canonicalJson(1e20), '100000000000000000000');
  assert.equal(canonicalJson(1e21), '1e+21');
  assert.equal(canonicalJson(1e-6), '0.000001');
  assert.equal(canonicalJson(1e-7), '1e-7');
  assert.equal(canonicalJson(Number.MIN_VALUE), '5e-324');
  assert.equal(canonicalJson(Number.MAX_VALUE), '1.7976931348623157e+308');
  assert.equal(canonicalJson(Number.MAX_SAFE_INTEGER), '9007199254740991');
  assert.equal(canonicalJson(Number.MIN_SAFE_INTEGER), '-9007199254740991');

  // RFC 8785 Section 3.2.2.2 string serialization: control chars, quotes, slashes, raw Unicode.
  assert.equal(
    canonicalJson('\u20ac$\x0f\nA\'B"\\\\"/'),
    '"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"',
  );
  assert.equal(
    canonicalJson('\u0000\b\t\n\u000b\f\r\u001f\u007f\u2028\u2029\ud83d\ude00'),
    '"\\u0000\\b\\t\\n\\u000b\\f\\r\\u001f\u007f\u2028\u2029\ud83d\ude00"',
  );

  // RFC 8785 Section 3.2.3 UTF-16 code unit key ordering (surrogate pair 0xD83D < 0xFB33).
  assert.equal(
    canonicalJson({
      '\u20ac': 'Euro Sign',
      '\r': 'Carriage Return',
      '1': 'One',
      '\u0080': 'Control',
      '\ufb33': 'Hebrew Letter Dalet With Dagesh',
      '\ud83d\ude00': 'Emoji: Grinning Face',
      '\u00f6': 'Latin Small Letter O With Diaeresis',
    }),
    '{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis","\u20ac":"Euro Sign","\ud83d\ude00":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}',
  );

  // Sorting operates on unescaped UTF-16 keys (0x001F < 0x0020, unlike escaped "\\u001f" vs " ").
  assert.equal(canonicalJson({ ' ': 2, '\u001f': 1 }), '{"\\u001f":1," ":2}');

  // Arrays keep element order while recursively canonicalizing nested objects; DAG references are allowed.
  const shared = { b: 2, a: 1 };
  assert.equal(
    canonicalJson({
      numbers: [333333333.33333329, 1e30, 4.5, 2e-3, 0.000000000000000000000000001],
      string: '\u20ac$\x0f\nA\'B"\\\\"/',
      literals: [null, true, false],
      nested: [shared, { d: -0, c: shared }],
    }),
    '{"literals":[null,true,false],"nested":[{"a":1,"b":2},{"c":{"a":1,"b":2},"d":0}],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}',
  );

  // Null-prototype objects and own "__proto__" data properties serialize deterministically.
  const nullProto = Object.create(null) as Record<string, unknown>;
  nullProto['z'] = 1;
  nullProto['__proto__'] = 2;
  assert.equal(canonicalJson(nullProto), '{"__proto__":2,"z":1}');
});

test('canonicalJson rejects non-JSON values, non-finite numbers, lone surrogates, and cycles', () => {
  const cyclicObject: Record<string, unknown> = {};
  cyclicObject['self'] = cyclicObject;
  const cyclicArray: unknown[] = [];
  cyclicArray.push(cyclicArray);
  // eslint-disable-next-line no-sparse-arrays
  const sparseArray = [1, , 3];
  const extraPropArray = Object.assign([1], { extra: 2 });
  const withGetter = Object.defineProperty({}, 'x', { enumerable: true, get: () => 1 });
  const withNonEnum = Object.defineProperty({}, 'x', { enumerable: false, value: 1 });
  const withSymbolKey = { [Symbol('k')]: 1 };

  for (const [label, invalid, pattern] of [
    ['NaN', NaN, /finite JSON number/],
    ['Infinity', Infinity, /finite JSON number/],
    ['-Infinity', -Infinity, /finite JSON number/],
    ['nested NaN', { a: [NaN] }, /finite JSON number/],
    ['top-level undefined', undefined, /must be a JSON value/],
    ['array undefined', [undefined], /must be a JSON value/],
    ['object undefined', { a: undefined }, /must be a JSON value/],
    ['bigint', 1n, /must be a JSON value/],
    ['symbol', Symbol('s'), /must be a JSON value/],
    ['function', () => 1, /must be a JSON value/],
    ['lone high surrogate', '\ud800', /unpaired UTF-16 surrogate/],
    ['lone low surrogate', '\udfff', /unpaired UTF-16 surrogate/],
    ['reversed surrogate pair', '\udc00\ud800', /unpaired UTF-16 surrogate/],
    ['high surrogate followed by ASCII', '\ud800a', /unpaired UTF-16 surrogate/],
    ['lone surrogate key', { ['\ud800']: 1 }, /unpaired UTF-16 surrogate/],
    ['cyclic object', cyclicObject, /cycle/],
    ['cyclic array', cyclicArray, /cycle/],
    ['sparse array', sparseArray, /dense JSON array|data property/],
    ['empty sparse array', new Array(2), /dense JSON array|data property/],
    ['array with extra property', extraPropArray, /dense JSON array/],
    ['Date instance', new Date(0), /plain object/],
    ['Map instance', new Map(), /plain object/],
    ['Set instance', new Set(), /plain object/],
    ['RegExp instance', /abc/, /plain object/],
    ['boxed number', new Number(1), /plain object/],
    ['getter property', withGetter, /enumerable string data properties/],
    ['non-enumerable property', withNonEnum, /enumerable string data properties/],
    ['symbol property', withSymbolKey, /enumerable string data properties/],
  ] as const) {
    assert.throws(() => canonicalJson(invalid), { name: 'TypeError', message: pattern }, label);
  }
});

test('planVerification uses RFC 8785 canonical JSON for contract drift comparison', () => {
  const original = diamond({
    type: 'number',
    minimum: -0,
    multipleOf: 0.002,
    description: '\ud83d\ude00',
  });
  const equivalent = diamond({
    description: '\ud83d\ude00',
    multipleOf: 2e-3,
    minimum: 0,
    type: 'number',
  });
  const unchanged = planVerification(equivalent, suites, {
    baseline: { workflow: original, suites }, complete: true, changes: [],
  });
  assert.equal(unchanged.mode, 'selective');
  assert.deepEqual(unchanged.selected, []);
  assert.deepEqual(unchanged.deferred, suites.map(({ id }) => id));

  const changed = planVerification(diamond({
    type: 'number',
    minimum: 0,
    multipleOf: 0.003,
    description: '\ud83d\ude00',
  }), suites, {
    baseline: { workflow: original, suites }, complete: true, changes: [],
  });
  assert.equal(changed.mode, 'selective');
  assert.ok(changed.selected.some(({ id }) => id === 'left-contract'));
});

test('canonicalDigest produces deterministic RFC 8785 SHA-256 digests with WebCrypto or injected hasher', async () => {
  const first = await canonicalDigest({ b: 2, a: -0, nested: { z: true, y: [1, 2e-3] } });
  const second = await canonicalDigest({ nested: { y: [1, 0.002], z: true }, a: 0, b: 2 });
  assert.match(first, /^sha256:[0-9a-f]{64}$/u);
  assert.equal(first, second);

  const different = await canonicalDigest({ b: 2, a: 1, nested: { z: true, y: [1, 0.002] } });
  assert.notEqual(first, different);

  let observedInput = '';
  const custom = await canonicalDigest(
    { b: 2, a: 1 },
    {
      sha256(bytes) {
        observedInput = new TextDecoder().decode(bytes);
        return 'f'.repeat(64);
      },
    },
  );
  assert.equal(observedInput, '{"a":1,"b":2}');
  assert.equal(custom, `sha256:${'f'.repeat(64)}`);

  await assert.rejects(() => canonicalDigest({ bad: Number.NaN }), TypeError);
  await assert.rejects(() => canonicalDigest({ ok: 1 }, {} as never), TypeError);
});
