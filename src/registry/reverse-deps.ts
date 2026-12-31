import { assertSha256Digest, canonicalJson } from '../verification/index.ts';
import type { Sha256Digest } from '../verification/index.ts';
import {
  assertModuleId,
  assertModuleKind,
  assertModuleRevision,
  assertPlainRecord,
  compareModuleCoordinates,
  formatModuleCoordinate,
  moduleCoordinateKey,
} from './common.ts';
import type {
  ModuleCoordinateV1,
  ModuleKind,
} from './common.ts';
import { decodeReleaseCatalogEntry } from './catalog.ts';
import type { ReleaseCatalogEntryV1 } from './catalog.ts';

export const REVERSE_DEP_RESULT_SCHEMA = 'owenflow.reverse-dep-result.v1' as const;
export const DEFAULT_REVERSE_DEP_MAX_DEPTH = 64;
export const DEFAULT_REVERSE_DEP_MAX_NODES = 10_000;

export interface ReverseDependentV1 {
  readonly moduleId: string;
  readonly revision: string;
  readonly manifestDigest: Sha256Digest;
  readonly kind: ModuleKind;
  readonly depth: number;
  readonly via: readonly ModuleCoordinateV1[];
}

export interface ReverseDepEdgeV1 {
  readonly targetModuleId: string;
  readonly targetRevision: string;
  readonly dependentModuleId: string;
  readonly dependentRevision: string;
  readonly dependentManifestDigest: Sha256Digest;
  readonly dependentKind: ModuleKind;
  readonly expectedTargetDigest?: Sha256Digest;
}

export type ReverseDepFailureCode =
  | 'invalid-input'
  | 'invalid-catalog'
  | 'duplicate-entry'
  | 'incomplete-catalog'
  | 'target-not-found'
  | 'unresolved-dependency'
  | 'dependency-digest-mismatch'
  | 'cycle-detected'
  | 'depth-limit-exceeded'
  | 'node-limit-exceeded';

export interface ReverseDepStatsV1 {
  readonly catalogEntries: number;
  readonly visitedNodes: number;
  readonly maxDepthObserved: number;
}

export interface ReverseDepResultV1 {
  readonly schema: typeof REVERSE_DEP_RESULT_SCHEMA;
  readonly status: 'resolved' | 'fallback';
  readonly ok: boolean;
  readonly fallbackToFull: boolean;
  readonly catalogEpoch: number | null;
  readonly targets: readonly ModuleCoordinateV1[];
  readonly directDependents: readonly ReverseDependentV1[];
  readonly transitiveDependents: readonly ReverseDependentV1[];
  readonly affectedModules: readonly ModuleCoordinateV1[];
  readonly cycleDetected: boolean;
  readonly cycles: readonly (readonly ModuleCoordinateV1[])[];
  readonly failureCode?: ReverseDepFailureCode;
  readonly fallbackReasons: readonly string[];
  readonly stats: ReverseDepStatsV1;
}

export interface ReverseDepTargetQuery {
  readonly moduleId: string;
  readonly revision?: string;
}

export interface ResolveReverseDependenciesInput {
  readonly entries: readonly ReleaseCatalogEntryV1[];
  readonly targets: readonly ReverseDepTargetQuery[];
  readonly catalogEpoch?: number | null;
  readonly catalogComplete?: boolean;
  readonly requireTargetsExist?: boolean;
  readonly requireCompleteGraph?: boolean;
  readonly failOnCycle?: boolean;
  readonly includeYanked?: boolean;
  readonly maxDepth?: number;
  readonly maxNodes?: number;
}

const VALID_FAILURE_CODES = new Set<string>([
  'invalid-input',
  'invalid-catalog',
  'duplicate-entry',
  'incomplete-catalog',
  'target-not-found',
  'unresolved-dependency',
  'dependency-digest-mismatch',
  'cycle-detected',
  'depth-limit-exceeded',
  'node-limit-exceeded',
]);

const RESULT_KEYS = new Set([
  'schema',
  'status',
  'ok',
  'fallbackToFull',
  'catalogEpoch',
  'targets',
  'directDependents',
  'transitiveDependents',
  'affectedModules',
  'cycleDetected',
  'cycles',
  'failureCode',
  'fallbackReasons',
  'stats',
]);
const COORD_KEYS = new Set(['moduleId', 'revision']);
const DEPENDENT_KEYS = new Set(['moduleId', 'revision', 'manifestDigest', 'kind', 'depth', 'via']);
const STATS_KEYS = new Set(['catalogEntries', 'visitedNodes', 'maxDepthObserved']);

function freezeCoord(moduleId: string, revision: string): ModuleCoordinateV1 {
  return Object.freeze({ moduleId, revision });
}

function makeFallbackResult(options: {
  readonly catalogEpoch: number | null;
  readonly targets: readonly ModuleCoordinateV1[];
  readonly failureCode: ReverseDepFailureCode;
  readonly fallbackReasons: readonly string[];
  readonly cycleDetected?: boolean;
  readonly cycles?: readonly (readonly ModuleCoordinateV1[])[];
  readonly catalogEntries?: number;
  readonly visitedNodes?: number;
  readonly maxDepthObserved?: number;
}): ReverseDepResultV1 {
  return Object.freeze({
    schema: REVERSE_DEP_RESULT_SCHEMA,
    status: 'fallback',
    ok: false,
    fallbackToFull: true,
    catalogEpoch: options.catalogEpoch,
    targets: Object.freeze([...options.targets]),
    directDependents: Object.freeze([]),
    transitiveDependents: Object.freeze([]),
    affectedModules: Object.freeze([]),
    cycleDetected: options.cycleDetected ?? false,
    cycles: Object.freeze(options.cycles ? options.cycles.map((cycle) => Object.freeze([...cycle])) : []),
    failureCode: options.failureCode,
    fallbackReasons: Object.freeze([...options.fallbackReasons]),
    stats: Object.freeze({
      catalogEntries: options.catalogEntries ?? 0,
      visitedNodes: options.visitedNodes ?? 0,
      maxDepthObserved: options.maxDepthObserved ?? 0,
    }),
  });
}

function canonicalizeCycle(rawCycle: readonly ModuleCoordinateV1[]): readonly ModuleCoordinateV1[] {
  // rawCycle is a closed walk [v0, v1, ..., vk-1, v0] with k >= 1.
  if (rawCycle.length <= 2) {
    return Object.freeze(rawCycle.map((node) => freezeCoord(node.moduleId, node.revision)));
  }
  const ring = rawCycle.slice(0, -1);
  let bestIndex = 0;
  for (let index = 1; index < ring.length; index++) {
    if (compareModuleCoordinates(ring[index]!, ring[bestIndex]!) < 0) {
      bestIndex = index;
    }
  }
  const rotated: ModuleCoordinateV1[] = [];
  for (let offset = 0; offset < ring.length; offset++) {
    const node = ring[(bestIndex + offset) % ring.length]!;
    rotated.push(freezeCoord(node.moduleId, node.revision));
  }
  rotated.push(rotated[0]!);
  return Object.freeze(rotated);
}

function compareCycles(
  left: readonly ModuleCoordinateV1[],
  right: readonly ModuleCoordinateV1[],
): number {
  const limit = Math.min(left.length, right.length);
  for (let index = 0; index < limit; index++) {
    const diff = compareModuleCoordinates(left[index]!, right[index]!);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
}

/**
 * Extract deterministically sorted reverse-dependency edges from a catalog entry
 * (useful for populating SQLite reverse_edges tables).
 */
export function extractReverseEdges(
  entry: Pick<ReleaseCatalogEntryV1, 'moduleId' | 'revision' | 'manifestDigest' | 'kind' | 'dependencies'>,
): readonly ReverseDepEdgeV1[] {
  const dependentModuleId = assertModuleId(entry.moduleId, 'entry.moduleId');
  const dependentRevision = assertModuleRevision(entry.revision, 'entry.revision');
  const dependentManifestDigest = assertSha256Digest(entry.manifestDigest, 'entry.manifestDigest');
  const dependentKind = assertModuleKind(entry.kind, 'entry.kind');
  const edges: ReverseDepEdgeV1[] = [];
  for (const dep of entry.dependencies) {
    const targetModuleId = assertModuleId(dep.moduleId, 'dependency.moduleId');
    const targetRevision = assertModuleRevision(dep.revision, 'dependency.revision');
    const expectedTargetDigest = dep.manifestDigest !== undefined
      ? assertSha256Digest(dep.manifestDigest, 'dependency.manifestDigest')
      : undefined;
    edges.push(
      Object.freeze({
        targetModuleId,
        targetRevision,
        dependentModuleId,
        dependentRevision,
        dependentManifestDigest,
        dependentKind,
        ...(expectedTargetDigest !== undefined ? { expectedTargetDigest } : {}),
      }),
    );
  }
  edges.sort((left, right) => {
    const targetDiff = compareModuleCoordinates(
      { moduleId: left.targetModuleId, revision: left.targetRevision },
      { moduleId: right.targetModuleId, revision: right.targetRevision },
    );
    if (targetDiff !== 0) return targetDiff;
    return compareModuleCoordinates(
      { moduleId: left.dependentModuleId, revision: left.dependentRevision },
      { moduleId: right.dependentModuleId, revision: right.dependentRevision },
    );
  });
  return Object.freeze(edges);
}

/**
 * Deterministic, cycle-safe, fail-closed reverse-dependency resolver.
 *
 * Guarantees:
 * - Input-order independent (permutation of catalog entries, dependencies, or targets yields identical output).
 * - Cycle-safe: handles self-loops and multi-node cycles without infinite recursion, reporting canonical cycles.
 * - Fail-closed: any malformed input, incomplete catalog, conflicting duplicate entry, dependency manifestDigest
 *   mismatch, missing target (when required), unresolved dependency (when required), cycle (when `failOnCycle: true`),
 *   or depth/node budget overflow produces `{ status: 'fallback', ok: false, fallbackToFull: true }` with empty
 *   dependent sets so callers never act on a partial closure.
 */
export function resolveReverseDependencies(input: ResolveReverseDependenciesInput): ReverseDepResultV1 {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    return makeFallbackResult({
      catalogEpoch: null,
      targets: [],
      failureCode: 'invalid-input',
      fallbackReasons: ['Reverse-dependency input must be an object'],
    });
  }

  let catalogEpoch: number | null = null;
  if (input.catalogEpoch !== undefined && input.catalogEpoch !== null) {
    if (typeof input.catalogEpoch !== 'number' || !Number.isSafeInteger(input.catalogEpoch) || input.catalogEpoch < 0) {
      return makeFallbackResult({
        catalogEpoch: null,
        targets: [],
        failureCode: 'invalid-input',
        fallbackReasons: ['catalogEpoch must be a non-negative safe integer or null'],
      });
    }
    catalogEpoch = input.catalogEpoch === 0 ? 0 : input.catalogEpoch;
  }

  const maxDepth = input.maxDepth ?? DEFAULT_REVERSE_DEP_MAX_DEPTH;
  if (typeof maxDepth !== 'number' || !Number.isSafeInteger(maxDepth) || maxDepth < 1) {
    return makeFallbackResult({
      catalogEpoch,
      targets: [],
      failureCode: 'invalid-input',
      fallbackReasons: ['maxDepth must be a positive safe integer'],
    });
  }

  const maxNodes = input.maxNodes ?? DEFAULT_REVERSE_DEP_MAX_NODES;
  if (typeof maxNodes !== 'number' || !Number.isSafeInteger(maxNodes) || maxNodes < 1) {
    return makeFallbackResult({
      catalogEpoch,
      targets: [],
      failureCode: 'invalid-input',
      fallbackReasons: ['maxNodes must be a positive safe integer'],
    });
  }

  if (input.catalogComplete === false) {
    return makeFallbackResult({
      catalogEpoch,
      targets: [],
      failureCode: 'incomplete-catalog',
      fallbackReasons: ['Catalog snapshot is marked incomplete; falling back to full verification'],
    });
  }

  if (!Array.isArray(input.entries)) {
    return makeFallbackResult({
      catalogEpoch,
      targets: [],
      failureCode: 'invalid-catalog',
      fallbackReasons: ['Catalog entries must be an array'],
    });
  }

  if (!Array.isArray(input.targets) || input.targets.length === 0) {
    return makeFallbackResult({
      catalogEpoch,
      targets: [],
      failureCode: 'invalid-input',
      fallbackReasons: ['At least one target module coordinate is required'],
    });
  }

  const includeYanked = input.includeYanked ?? false;
  const requireTargetsExist = input.requireTargetsExist ?? true;
  const requireCompleteGraph = input.requireCompleteGraph ?? false;
  const failOnCycle = input.failOnCycle ?? false;

  // 1. Validate and deduplicate catalog entries deterministically.
  const entriesByKey = new Map<string, ReleaseCatalogEntryV1>();
  const revisionsByModule = new Map<string, ModuleCoordinateV1[]>();

  for (let index = 0; index < input.entries.length; index++) {
    let entry: ReleaseCatalogEntryV1;
    try {
      entry = decodeReleaseCatalogEntry(input.entries[index]);
    } catch (error) {
      return makeFallbackResult({
        catalogEpoch,
        targets: [],
        failureCode: 'invalid-catalog',
        fallbackReasons: [
          `Invalid catalog entry at index ${index}: ${error instanceof Error ? error.message : String(error)}`,
        ],
      });
    }

    const key = moduleCoordinateKey(entry.moduleId, entry.revision);
    const existing = entriesByKey.get(key);
    if (existing !== undefined) {
      if (
        existing.manifestDigest !== entry.manifestDigest ||
        existing.integrity.digest !== entry.integrity.digest ||
        canonicalJson(existing.dependencies) !== canonicalJson(entry.dependencies)
      ) {
        return makeFallbackResult({
          catalogEpoch,
          targets: [],
          failureCode: 'duplicate-entry',
          fallbackReasons: [
            `Conflicting duplicate catalog entry for ${formatModuleCoordinate(entry)}`,
          ],
          catalogEntries: entriesByKey.size,
        });
      }
      continue;
    }

    entriesByKey.set(key, entry);
    let revList = revisionsByModule.get(entry.moduleId);
    if (revList === undefined) {
      revList = [];
      revisionsByModule.set(entry.moduleId, revList);
    }
    revList.push(freezeCoord(entry.moduleId, entry.revision));
  }

  const sortedEntries = [...entriesByKey.values()].sort(compareModuleCoordinates);
  for (const revList of revisionsByModule.values()) {
    revList.sort(compareModuleCoordinates);
  }

  // 2. Validate targets and expand moduleId-only targets across matching catalog revisions.
  const resolvedTargetsByKey = new Map<string, ModuleCoordinateV1>();
  for (let index = 0; index < input.targets.length; index++) {
    const rawTarget = input.targets[index];
    if (rawTarget === null || typeof rawTarget !== 'object' || Array.isArray(rawTarget)) {
      return makeFallbackResult({
        catalogEpoch,
        targets: [],
        failureCode: 'invalid-input',
        fallbackReasons: [`Target at index ${index} must be an object`],
        catalogEntries: sortedEntries.length,
      });
    }
    let moduleId: string;
    let revision: string | undefined;
    try {
      moduleId = assertModuleId(rawTarget.moduleId, `targets[${index}].moduleId`);
      if (rawTarget.revision !== undefined) {
        revision = assertModuleRevision(rawTarget.revision, `targets[${index}].revision`);
      }
    } catch (error) {
      return makeFallbackResult({
        catalogEpoch,
        targets: [],
        failureCode: 'invalid-input',
        fallbackReasons: [error instanceof Error ? error.message : String(error)],
        catalogEntries: sortedEntries.length,
      });
    }

    if (revision !== undefined) {
      const key = moduleCoordinateKey(moduleId, revision);
      if (requireTargetsExist && !entriesByKey.has(key)) {
        return makeFallbackResult({
          catalogEpoch,
          targets: [freezeCoord(moduleId, revision)],
          failureCode: 'target-not-found',
          fallbackReasons: [`Target module ${moduleId}@${revision} is not present in the catalog`],
          catalogEntries: sortedEntries.length,
        });
      }
      resolvedTargetsByKey.set(key, freezeCoord(moduleId, revision));
    } else {
      const matches = revisionsByModule.get(moduleId) ?? [];
      const activeMatches = includeYanked
        ? matches
        : matches.filter((coord) => entriesByKey.get(moduleCoordinateKey(coord.moduleId, coord.revision))?.status !== 'yanked');
      if (activeMatches.length === 0) {
        if (requireTargetsExist) {
          return makeFallbackResult({
            catalogEpoch,
            targets: [],
            failureCode: 'target-not-found',
            fallbackReasons: [`Target module ${moduleId} has no matching entries in the catalog`],
            catalogEntries: sortedEntries.length,
          });
        }
        continue;
      }
      for (const coord of activeMatches) {
        resolvedTargetsByKey.set(moduleCoordinateKey(coord.moduleId, coord.revision), coord);
      }
    }
  }

  const targets = [...resolvedTargetsByKey.values()].sort(compareModuleCoordinates);

  // 3. Build reverse adjacency index and validate dependency integrity.
  //    targetKey -> sorted list of dependent ReleaseCatalogEntryV1
  const reverseAdj = new Map<string, ReleaseCatalogEntryV1[]>();

  for (const entry of sortedEntries) {
    if (!includeYanked && entry.status === 'yanked') continue;
    for (const dep of entry.dependencies) {
      const depKey = moduleCoordinateKey(dep.moduleId, dep.revision);
      const depEntry = entriesByKey.get(depKey);
      if (depEntry === undefined) {
        if (requireCompleteGraph) {
          return makeFallbackResult({
            catalogEpoch,
            targets,
            failureCode: 'unresolved-dependency',
            fallbackReasons: [
              `Module ${formatModuleCoordinate(entry)} depends on missing catalog entry ${formatModuleCoordinate(dep)}`,
            ],
            catalogEntries: sortedEntries.length,
          });
        }
      } else if (dep.manifestDigest !== undefined && depEntry.manifestDigest !== dep.manifestDigest) {
        return makeFallbackResult({
          catalogEpoch,
          targets,
          failureCode: 'dependency-digest-mismatch',
          fallbackReasons: [
            `Module ${formatModuleCoordinate(entry)} expects ${formatModuleCoordinate(dep)} manifestDigest ${dep.manifestDigest}, but catalog has ${depEntry.manifestDigest}`,
          ],
          catalogEntries: sortedEntries.length,
        });
      }

      let dependents = reverseAdj.get(depKey);
      if (dependents === undefined) {
        dependents = [];
        reverseAdj.set(depKey, dependents);
      }
      dependents.push(entry);
    }
  }

  for (const dependents of reverseAdj.values()) {
    dependents.sort(compareModuleCoordinates);
  }

  // 4. Deterministic cycle detection on the reachable reverse-dependency subgraph using canonical DFS.
  const reachableKeys = new Set<string>();
  const depthByKey = new Map<string, number>();
  const viaByKey = new Map<string, Map<string, ModuleCoordinateV1>>();
  const queue: { readonly key: string; readonly coord: ModuleCoordinateV1; readonly depth: number }[] = [];

  for (const target of targets) {
    const key = moduleCoordinateKey(target.moduleId, target.revision);
    if (!depthByKey.has(key)) {
      depthByKey.set(key, 0);
      reachableKeys.add(key);
      queue.push({ key, coord: target, depth: 0 });
    }
  }

  if (reachableKeys.size > maxNodes) {
    return makeFallbackResult({
      catalogEpoch,
      targets,
      failureCode: 'node-limit-exceeded',
      fallbackReasons: [`Target set size (${reachableKeys.size}) exceeds maxNodes (${maxNodes})`],
      catalogEntries: sortedEntries.length,
      visitedNodes: reachableKeys.size,
    });
  }

  let maxDepthObserved = 0;
  let queueIndex = 0;
  while (queueIndex < queue.length) {
    const current = queue[queueIndex++]!;
    const dependents = reverseAdj.get(current.key) ?? [];
    for (const dependent of dependents) {
      const depKey = moduleCoordinateKey(dependent.moduleId, dependent.revision);
      const nextDepth = current.depth + 1;
      const existingDepth = depthByKey.get(depKey);

      if (existingDepth === undefined) {
        if (nextDepth > maxDepth) {
          return makeFallbackResult({
            catalogEpoch,
            targets,
            failureCode: 'depth-limit-exceeded',
            fallbackReasons: [
              `Reverse-dependency depth exceeded maxDepth (${maxDepth}) while reaching ${formatModuleCoordinate(dependent)}`,
            ],
            catalogEntries: sortedEntries.length,
            visitedNodes: reachableKeys.size,
            maxDepthObserved,
          });
        }
        if (reachableKeys.size + 1 > maxNodes) {
          return makeFallbackResult({
            catalogEpoch,
            targets,
            failureCode: 'node-limit-exceeded',
            fallbackReasons: [
              `Reverse-dependency node count exceeded maxNodes (${maxNodes}) while reaching ${formatModuleCoordinate(dependent)}`,
            ],
            catalogEntries: sortedEntries.length,
            visitedNodes: reachableKeys.size,
            maxDepthObserved,
          });
        }
        depthByKey.set(depKey, nextDepth);
        reachableKeys.add(depKey);
        if (nextDepth > maxDepthObserved) {
          maxDepthObserved = nextDepth;
        }
        const viaMap = new Map<string, ModuleCoordinateV1>();
        viaMap.set(current.key, current.coord);
        viaByKey.set(depKey, viaMap);
        queue.push({ key: depKey, coord: freezeCoord(dependent.moduleId, dependent.revision), depth: nextDepth });
      } else {
        // Record additional shortest-path or direct-parent causes deterministically (for diamond DAGs).
        if (existingDepth > 0 && nextDepth === existingDepth) {
          let viaMap = viaByKey.get(depKey);
          if (viaMap === undefined) {
            viaMap = new Map<string, ModuleCoordinateV1>();
            viaByKey.set(depKey, viaMap);
          }
          viaMap.set(current.key, current.coord);
        }
      }
    }
  }

  // Detect all elementary cycles reachable from targets in the reverse-dependency graph deterministically.
  const cycleByCanonicalKey = new Map<string, readonly ModuleCoordinateV1[]>();
  const color = new Map<string, 0 | 1 | 2>(); // 0 = unvisited, 1 = on stack, 2 = finished
  const stack: { readonly key: string; readonly coord: ModuleCoordinateV1 }[] = [];
  const stackIndexByKey = new Map<string, number>();

  function dfs(key: string, coord: ModuleCoordinateV1): void {
    color.set(key, 1);
    stackIndexByKey.set(key, stack.length);
    stack.push({ key, coord });

    const dependents = reverseAdj.get(key) ?? [];
    for (const dependent of dependents) {
      const nextKey = moduleCoordinateKey(dependent.moduleId, dependent.revision);
      if (!reachableKeys.has(nextKey)) continue;
      const nextState = color.get(nextKey) ?? 0;
      if (nextState === 1) {
        const cycleStart = stackIndexByKey.get(nextKey)!;
        const rawCycle = [
          ...stack.slice(cycleStart).map((frame) => frame.coord),
          stack[cycleStart]!.coord,
        ];
        const canonical = canonicalizeCycle(rawCycle);
        cycleByCanonicalKey.set(canonicalJson(canonical), canonical);
      } else if (nextState === 0) {
        dfs(nextKey, freezeCoord(dependent.moduleId, dependent.revision));
      }
    }

    stack.pop();
    stackIndexByKey.delete(key);
    color.set(key, 2);
  }

  const sortedReachableCoords = [...reachableKeys]
    .map((key) => {
      const entry = entriesByKey.get(key);
      if (entry !== undefined) return { key, coord: freezeCoord(entry.moduleId, entry.revision) };
      const target = resolvedTargetsByKey.get(key)!;
      return { key, coord: target };
    })
    .sort((left, right) => compareModuleCoordinates(left.coord, right.coord));

  for (const item of sortedReachableCoords) {
    if ((color.get(item.key) ?? 0) === 0) {
      dfs(item.key, item.coord);
    }
  }

  const cycles = [...cycleByCanonicalKey.values()].sort(compareCycles);
  const cycleDetected = cycles.length > 0;

  if (cycleDetected && failOnCycle) {
    return makeFallbackResult({
      catalogEpoch,
      targets,
      failureCode: 'cycle-detected',
      fallbackReasons: cycles.map(
        (cycle) => `Dependency cycle detected: ${cycle.map(formatModuleCoordinate).join(' -> ')}`,
      ),
      cycleDetected: true,
      cycles,
      catalogEntries: sortedEntries.length,
      visitedNodes: reachableKeys.size,
      maxDepthObserved,
    });
  }

  // 5. Build deterministic sorted dependent lists.
  const transitiveDependents: ReverseDependentV1[] = [];
  for (const [key, depth] of depthByKey.entries()) {
    if (depth === 0) continue;
    const entry = entriesByKey.get(key)!;
    const via = [...(viaByKey.get(key)?.values() ?? [])].sort(compareModuleCoordinates);
    transitiveDependents.push(
      Object.freeze({
        moduleId: entry.moduleId,
        revision: entry.revision,
        manifestDigest: entry.manifestDigest,
        kind: entry.kind,
        depth,
        via: Object.freeze(via),
      }),
    );
  }

  transitiveDependents.sort((left, right) => {
    if (left.depth !== right.depth) return left.depth - right.depth;
    return compareModuleCoordinates(left, right);
  });

  const directDependents = transitiveDependents.filter((item) => item.depth === 1);
  const affectedModules = sortedReachableCoords.map((item) => item.coord);

  return Object.freeze({
    schema: REVERSE_DEP_RESULT_SCHEMA,
    status: 'resolved',
    ok: true,
    fallbackToFull: false,
    catalogEpoch,
    targets: Object.freeze(targets),
    directDependents: Object.freeze(directDependents),
    transitiveDependents: Object.freeze(transitiveDependents),
    affectedModules: Object.freeze(affectedModules),
    cycleDetected,
    cycles: Object.freeze(cycles),
    fallbackReasons: Object.freeze([]),
    stats: Object.freeze({
      catalogEntries: sortedEntries.length,
      visitedNodes: reachableKeys.size,
      maxDepthObserved,
    }),
  });
}

function validateCoordinate(input: unknown, label: string): ModuleCoordinateV1 {
  const record = assertPlainRecord(input, label, COORD_KEYS);
  return freezeCoord(
    assertModuleId(record['moduleId'], `${label}.moduleId`),
    assertModuleRevision(record['revision'], `${label}.revision`),
  );
}

function validateDependent(input: unknown, label: string): ReverseDependentV1 {
  const record = assertPlainRecord(input, label, DEPENDENT_KEYS);
  const moduleId = assertModuleId(record['moduleId'], `${label}.moduleId`);
  const revision = assertModuleRevision(record['revision'], `${label}.revision`);
  const manifestDigest = assertSha256Digest(record['manifestDigest'], `${label}.manifestDigest`);
  const kind = assertModuleKind(record['kind'], `${label}.kind`);
  const depth = record['depth'];
  if (typeof depth !== 'number' || !Number.isSafeInteger(depth) || depth < 1) {
    throw new TypeError(`${label}.depth must be a positive safe integer`);
  }
  const rawVia = record['via'];
  if (!Array.isArray(rawVia) || rawVia.length === 0) {
    throw new TypeError(`${label}.via must be a non-empty array`);
  }
  const via = rawVia.map((item, idx) => validateCoordinate(item, `${label}.via[${idx}]`));
  return Object.freeze({
    moduleId,
    revision,
    manifestDigest,
    kind,
    depth,
    via: Object.freeze(via),
  });
}

function validateStats(input: unknown): ReverseDepStatsV1 {
  const record = assertPlainRecord(input, 'reverseDepResult.stats', STATS_KEYS);
  for (const field of ['catalogEntries', 'visitedNodes', 'maxDepthObserved'] as const) {
    const val = record[field];
    if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < 0) {
      throw new TypeError(`reverseDepResult.stats.${field} must be a non-negative safe integer`);
    }
  }
  return Object.freeze({
    catalogEntries: record['catalogEntries'] as number,
    visitedNodes: record['visitedNodes'] as number,
    maxDepthObserved: record['maxDepthObserved'] as number,
  });
}

export function decodeReverseDepResult(input: unknown): ReverseDepResultV1 {
  const record = assertPlainRecord(input, 'reverse-dep result', RESULT_KEYS);
  if (record['schema'] !== REVERSE_DEP_RESULT_SCHEMA) {
    throw new TypeError(`reverse-dep result schema must be ${REVERSE_DEP_RESULT_SCHEMA}`);
  }
  const status = record['status'];
  if (status !== 'resolved' && status !== 'fallback') {
    throw new TypeError('reverseDepResult.status must be "resolved" or "fallback"');
  }
  const ok = record['ok'];
  const fallbackToFull = record['fallbackToFull'];
  if (typeof ok !== 'boolean' || typeof fallbackToFull !== 'boolean') {
    throw new TypeError('reverseDepResult.ok and fallbackToFull must be booleans');
  }
  if (status === 'resolved' && (!ok || fallbackToFull)) {
    throw new TypeError('Resolved reverseDepResult must have ok=true and fallbackToFull=false');
  }
  if (status === 'fallback' && (ok || !fallbackToFull)) {
    throw new TypeError('Fallback reverseDepResult must have ok=false and fallbackToFull=true');
  }

  const rawEpoch = record['catalogEpoch'];
  if (rawEpoch !== null && (typeof rawEpoch !== 'number' || !Number.isSafeInteger(rawEpoch) || rawEpoch < 0)) {
    throw new TypeError('reverseDepResult.catalogEpoch must be a non-negative safe integer or null');
  }

  const rawTargets = record['targets'];
  if (!Array.isArray(rawTargets)) throw new TypeError('reverseDepResult.targets must be an array');
  const targets = rawTargets.map((item, idx) => validateCoordinate(item, `reverseDepResult.targets[${idx}]`));

  const rawDirect = record['directDependents'];
  if (!Array.isArray(rawDirect)) throw new TypeError('reverseDepResult.directDependents must be an array');
  const directDependents = rawDirect.map((item, idx) =>
    validateDependent(item, `reverseDepResult.directDependents[${idx}]`),
  );

  const rawTransitive = record['transitiveDependents'];
  if (!Array.isArray(rawTransitive)) throw new TypeError('reverseDepResult.transitiveDependents must be an array');
  const transitiveDependents = rawTransitive.map((item, idx) =>
    validateDependent(item, `reverseDepResult.transitiveDependents[${idx}]`),
  );

  const rawAffected = record['affectedModules'];
  if (!Array.isArray(rawAffected)) throw new TypeError('reverseDepResult.affectedModules must be an array');
  const affectedModules = rawAffected.map((item, idx) =>
    validateCoordinate(item, `reverseDepResult.affectedModules[${idx}]`),
  );

  const cycleDetected = record['cycleDetected'];
  if (typeof cycleDetected !== 'boolean') {
    throw new TypeError('reverseDepResult.cycleDetected must be a boolean');
  }
  const rawCycles = record['cycles'];
  if (!Array.isArray(rawCycles)) throw new TypeError('reverseDepResult.cycles must be an array');
  const cycles = rawCycles.map((cycle, cIdx) => {
    if (!Array.isArray(cycle) || cycle.length < 2) {
      throw new TypeError(`reverseDepResult.cycles[${cIdx}] must be an array of at least 2 coordinates`);
    }
    return Object.freeze(
      cycle.map((item, nIdx) => validateCoordinate(item, `reverseDepResult.cycles[${cIdx}][${nIdx}]`)),
    );
  });
  if (cycleDetected !== (cycles.length > 0)) {
    throw new TypeError('reverseDepResult.cycleDetected must match cycles.length > 0');
  }

  let failureCode: ReverseDepFailureCode | undefined;
  if ('failureCode' in record) {
    const rawCode = record['failureCode'];
    if (typeof rawCode !== 'string' || !VALID_FAILURE_CODES.has(rawCode)) {
      throw new TypeError('reverseDepResult.failureCode is not a recognized failure code');
    }
    failureCode = rawCode as ReverseDepFailureCode;
  }
  if (status === 'fallback' && failureCode === undefined) {
    throw new TypeError('Fallback reverseDepResult must include failureCode');
  }
  if (status === 'resolved' && failureCode !== undefined) {
    throw new TypeError('Resolved reverseDepResult must not include failureCode');
  }

  const rawReasons = record['fallbackReasons'];
  if (!Array.isArray(rawReasons) || rawReasons.some((item) => typeof item !== 'string' || item.trim().length === 0)) {
    throw new TypeError('reverseDepResult.fallbackReasons must be an array of non-empty strings');
  }
  if (status === 'fallback' && rawReasons.length === 0) {
    throw new TypeError('Fallback reverseDepResult must include at least one fallbackReason');
  }

  const stats = validateStats(record['stats']);

  return Object.freeze({
    schema: REVERSE_DEP_RESULT_SCHEMA,
    status,
    ok,
    fallbackToFull,
    catalogEpoch: rawEpoch === 0 ? 0 : rawEpoch,
    targets: Object.freeze(targets),
    directDependents: Object.freeze(directDependents),
    transitiveDependents: Object.freeze(transitiveDependents),
    affectedModules: Object.freeze(affectedModules),
    cycleDetected,
    cycles: Object.freeze(cycles),
    ...(failureCode !== undefined ? { failureCode } : {}),
    fallbackReasons: Object.freeze([...rawReasons]),
    stats,
  });
}
