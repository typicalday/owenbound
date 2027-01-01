import { StepDefinition } from '../core/index.ts';
import type { ArtifactMap, ArtifactValues, DeepReadonly, Step } from '../core/index.ts';
import { canonicalJson } from '../verification/index.ts';
import type { RolloutController } from './types.ts';

export interface WrapStepWithRolloutOptions<Inputs extends ArtifactMap, Outputs extends ArtifactMap> {
  readonly controller: RolloutController;
  readonly legacy: Step<Inputs, Outputs>;
  readonly candidate: Step<Inputs, Outputs> | Step<Inputs, Outputs>['run'];
  readonly getSamplingKey?: (inputs: DeepReadonly<ArtifactValues<Inputs>>) => unknown;
  readonly moduleId?: string;
  readonly moduleRevision?: string;
}

function assertCompatiblePorts(
  legacyPorts: ArtifactMap,
  candidatePorts: ArtifactMap,
  direction: 'inputs' | 'outputs',
  stepId: string,
): void {
  const legacyKeys = Object.keys(legacyPorts).sort();
  const candidateKeys = Object.keys(candidatePorts).sort();
  if (
    legacyKeys.length !== candidateKeys.length ||
    legacyKeys.some((key, index) => key !== candidateKeys[index])
  ) {
    throw new TypeError(
      `Rollout candidate step for ${stepId} declares mismatched ${direction} ports`,
    );
  }
  for (const key of legacyKeys) {
    const left = legacyPorts[key]!;
    const right = candidatePorts[key]!;
    if (left.name !== right.name || canonicalJson(left.schema) !== canonicalJson(right.schema)) {
      throw new TypeError(
        `Rollout candidate step for ${stepId} has incompatible ${direction}.${key} artifact contract (${left.name} vs ${right.name})`,
      );
    }
  }
}

/**
 * Wrap a legacy Owenbound step and a candidate replacement step/handler behind a
 * `RolloutController`, returning a standard `StepDefinition` that plugs directly
 * into `compileWorkflow` without modifying `src/core/`.
 */
export function wrapStepWithRollout<Inputs extends ArtifactMap, Outputs extends ArtifactMap>(
  options: WrapStepWithRolloutOptions<Inputs, Outputs>,
): StepDefinition<Inputs, Outputs> {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('wrapStepWithRollout requires an options object');
  }
  const { controller, legacy, candidate, getSamplingKey } = options;
  if (controller === null || typeof controller !== 'object' || typeof controller.execute !== 'function') {
    throw new TypeError('wrapStepWithRollout requires a RolloutController');
  }
  if (legacy === null || typeof legacy !== 'object' || typeof legacy.run !== 'function') {
    throw new TypeError('wrapStepWithRollout requires a legacy Step');
  }
  if (getSamplingKey !== undefined && typeof getSamplingKey !== 'function') {
    throw new TypeError('wrapStepWithRollout getSamplingKey must be a function');
  }

  let candidateRun: Step<Inputs, Outputs>['run'];
  if (typeof candidate === 'function') {
    candidateRun = candidate;
  } else if (candidate !== null && typeof candidate === 'object' && typeof candidate.run === 'function') {
    if (candidate.id !== legacy.id) {
      throw new TypeError(
        `Rollout candidate step ID (${candidate.id}) must match legacy step ID (${legacy.id})`,
      );
    }
    assertCompatiblePorts(legacy.inputs, candidate.inputs, 'inputs', legacy.id);
    assertCompatiblePorts(legacy.outputs, candidate.outputs, 'outputs', legacy.id);
    candidateRun = candidate.run;
  } else {
    throw new TypeError('wrapStepWithRollout requires a candidate Step or handler function');
  }

  const moduleId = options.moduleId ?? legacy.moduleId;
  const moduleRevision = options.moduleRevision ?? legacy.moduleRevision;

  return new StepDefinition<Inputs, Outputs>({
    id: legacy.id,
    inputs: legacy.inputs,
    outputs: legacy.outputs,
    ...(moduleId !== undefined ? { moduleId } : {}),
    ...(moduleRevision !== undefined ? { moduleRevision } : {}),
    run(context) {
      const samplingKey = getSamplingKey !== undefined ? getSamplingKey(context.inputs) : undefined;
      return controller.execute({
        stepId: legacy.id,
        legacy: legacy.run,
        candidate: candidateRun,
        context,
        ...(samplingKey !== undefined ? { samplingKey } : {}),
      });
    },
  });
}
