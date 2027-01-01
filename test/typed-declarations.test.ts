import assert from "node:assert/strict";
import { test } from "node:test";
import { ArtifactDefinition, compileWorkflow, defineArtifact, defineStep, describeWorkflow, runWorkflow, StepDefinition, WorkflowRunError } from "../src/core/index.ts";
import type { Step } from "../src/core/step-api.ts";

interface Quote {
  text: string;
}

const quoteSchema = {
  type: "object",
  properties: { text: { type: "string", minLength: 1 } },
  required: ["text"],
} as const;

class OriginalQuote extends ArtifactDefinition<Quote> {
  constructor() {
    super("quote.original", quoteSchema);
  }
}

class RevisedQuote extends ArtifactDefinition<Quote> {
  constructor() {
    super("quote.revised", quoteSchema);
  }
}

test("a step can consume and produce separately named artifact declarations using one schema", async () => {
  const original = new OriginalQuote();
  const revised = new RevisedQuote();
  const inputs = { original };
  const outputs = { revised };
  type Revision = Step<typeof inputs, typeof outputs>;
  class ReviseQuote extends StepDefinition<typeof inputs, typeof outputs> {}
  const revise: Revision["run"] = ({ inputs }) => {
    assert.ok(Object.isFrozen(inputs.original));
    return { revised: { text: inputs.original.text.trim() } };
  };
  const step = new ReviseQuote({ id: "revise", inputs, outputs, run: revise });
  assert.ok(Object.isFrozen(step) && Object.isFrozen(step.inputs) && Object.isFrozen(step.outputs));
  assert.ok(Object.isFrozen(original) && Object.isFrozen(revised) && Object.isFrozen(original.schema));
  assert.equal(Object.isFrozen(inputs), false);
  assert.equal(Object.isFrozen(outputs), false);
  assert.deepEqual(original.schema, revised.schema);

  const workflow = compileWorkflow({ inputs, outputs, steps: [step] });
  const { trace, outputs: result } = await runWorkflow(workflow, { inputs: { original: { text: "  Owenbound  " } } });
  const text: string = result.revised.text;
  assert.equal(text, "Owenbound");
  assert.ok(Object.isFrozen(result.revised));
  assert.deepEqual(describeWorkflow(workflow).artifacts, ["quote.original", "quote.revised"]);
  assert.equal(trace[0]?.inputs[0]?.artifactName, "quote.original");
  assert.equal(trace[1]?.outputs[0]?.artifactName, "quote.revised");

  await assert.rejects(runWorkflow(workflow, { inputs: { original: new OriginalQuote() } }), (error) =>
    error instanceof WorkflowRunError && error.phase === "input");
  await assert.rejects(runWorkflow(workflow, { inputs: { original: { text: " " } } }), (error) =>
    error instanceof WorkflowRunError && error.phase === "step");
});

test("class admission is limited to Owenbound declarations", () => {
  class OtherArtifact {
    readonly name = "quote.other";
    readonly schema = quoteSchema;
  }
  assert.throws(() => compileWorkflow({ inputs: { other: new OtherArtifact() }, outputs: {}, steps: [] }),
    /must be a plain object/);
});

test("links structurally identical artifact declarations across instances and carries optional module metadata", async () => {
  const reorderedSchema = {
    required: ["text"],
    properties: { text: { minLength: 1, type: "string" } },
    type: "object",
  } as const;
  const moduleMeta = { moduleId: "@acme/quotes", moduleRevision: "1.0.0+build.7" } as const;

  const originalFromInput = new ArtifactDefinition<Quote>("quote.original", quoteSchema, moduleMeta);
  const originalFromStep = defineArtifact<Quote>("quote.original", reorderedSchema, moduleMeta);
  const revisedFromStep = new ArtifactDefinition<Quote>("quote.revised", quoteSchema, moduleMeta);
  const revisedFromOutput = new ArtifactDefinition<Quote>("quote.revised", reorderedSchema, moduleMeta);

  assert.notEqual(originalFromInput, originalFromStep);
  assert.notEqual(revisedFromStep, revisedFromOutput);
  assert.ok(Object.isFrozen(originalFromInput));
  assert.equal(originalFromInput.moduleId, moduleMeta.moduleId);
  assert.equal(originalFromInput.moduleRevision, moduleMeta.moduleRevision);

  const plainOriginal = new OriginalQuote();
  assert.deepEqual(Object.keys(plainOriginal), ["name", "schema"]);

  const step = new StepDefinition({
    id: "revise",
    moduleId: "@acme/quotes/revise",
    moduleRevision: "1.0.0",
    inputs: { original: originalFromStep },
    outputs: { revised: revisedFromStep },
    run: ({ inputs }) => ({ revised: { text: inputs.original.text.trim() } }),
  });

  const workflow = compileWorkflow({
    moduleId: "@acme/quotes/workflow",
    moduleRevision: "2.0.0",
    inputs: { original: originalFromInput },
    outputs: { revised: revisedFromOutput },
    steps: [step],
  });

  const description = describeWorkflow(workflow);
  assert.equal(description.moduleId, "@acme/quotes/workflow");
  assert.equal(description.moduleRevision, "2.0.0");
  assert.deepEqual(description.contracts, [
    {
      artifact: "quote.original",
      schema: quoteSchema,
      moduleId: "@acme/quotes",
      moduleRevision: "1.0.0+build.7",
    },
    {
      artifact: "quote.revised",
      schema: reorderedSchema,
      moduleId: "@acme/quotes",
      moduleRevision: "1.0.0+build.7",
    },
  ]);
  assert.equal(description.steps[0]?.moduleId, "@acme/quotes/revise");
  assert.equal(description.steps[0]?.moduleRevision, "1.0.0");

  const result = await runWorkflow(workflow, { inputs: { original: { text: "  linked  " } } });
  assert.deepEqual(result.outputs, { revised: { text: "linked" } });
});

test("rejects conflicting schemas, mismatched module identity, or malformed module labels", () => {
  const base = defineArtifact<Quote>("quote.original", quoteSchema, {
    moduleId: "@acme/quotes",
    moduleRevision: "1.0.0",
  });
  const differentSchema = defineArtifact<Quote>("quote.original", {
    type: "object",
    properties: { text: { type: "string", minLength: 2 } },
    required: ["text"],
  }, {
    moduleId: "@acme/quotes",
    moduleRevision: "1.0.0",
  });
  const differentModule = defineArtifact<Quote>("quote.original", quoteSchema, {
    moduleId: "@acme/other",
    moduleRevision: "1.0.0",
  });
  const differentRevision = defineArtifact<Quote>("quote.original", quoteSchema, {
    moduleId: "@acme/quotes",
    moduleRevision: "2.0.0",
  });
  const unattributed = defineArtifact<Quote>("quote.original", quoteSchema);

  for (const conflict of [differentSchema, differentModule, differentRevision, unattributed]) {
    const step = defineStep({
      id: "passthrough",
      inputs: { original: conflict },
      outputs: {},
      run: () => ({}),
    });
    assert.throws(
      () => compileWorkflow({ inputs: { original: base }, outputs: {}, steps: [step] }),
      /duplicate artifact declaration quote\.original/,
    );
  }

  for (const badLabel of ["", "   ", "../escape", "bad..id", "has space", "bad\nline", "a".repeat(161), 42]) {
    assert.throws(
      () => new ArtifactDefinition("quote.bad", quoteSchema, { moduleId: badLabel as never }),
      TypeError,
    );
    assert.throws(
      () => defineArtifact("quote.bad", quoteSchema, { moduleRevision: badLabel as never }),
      TypeError,
    );
    assert.throws(
      () => new StepDefinition({
        id: "bad-step",
        inputs: {},
        outputs: {},
        run: () => ({}),
        moduleId: badLabel as never,
      }),
      TypeError,
    );
    assert.throws(
      () => compileWorkflow({
        inputs: {},
        outputs: {},
        steps: [],
        moduleRevision: badLabel as never,
      }),
      TypeError,
    );
  }

  assert.throws(
    () => new ArtifactDefinition("quote.extra", quoteSchema, { moduleId: "@acme/quotes", extra: "nope" } as never),
    TypeError,
  );
  assert.throws(
    () => compileWorkflow({
      inputs: {},
      outputs: {},
      steps: [defineStep({ id: "s", inputs: {}, outputs: {}, run: () => ({}), moduleId: "../bad" })],
    }),
    TypeError,
  );
});
