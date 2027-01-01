import {
  ReceiptTransportError,
  assertSha256Digest,
  createWebCryptoReceiptCrypto,
  transportErrorToLookupReason,
  verifyVerificationReceipt,
} from '../verification/index.ts';
import type {
  ReceiptCrypto,
  ReceiptLookupOptions,
  ReceiptStore,
  Sha256Digest,
} from '../verification/index.ts';
import {
  assertModuleId,
  assertModuleKind,
  assertModuleRevision,
  assertNonEmptyString,
  assertPlainRecord,
  compareModuleCoordinates,
  moduleCoordinateKey,
} from './common.ts';
import type { ModuleCoordinateV1, ModuleKind } from './common.ts';
import { decodeReleaseCatalogEntry } from './catalog.ts';
import type { ReleaseCatalogEntryV1 } from './catalog.ts';
import {
  decodeReverseDepResult,
  resolveReverseDependencies,
} from './reverse-deps.ts';
import type {
  ReverseDepFailureCode,
  ReverseDepResultV1,
  ReverseDepTargetQuery,
} from './reverse-deps.ts';

export const IMPACT_PLAN_SCHEMA = 'owenbound.impact-plan.v1' as const;

export type ImpactObligationRole = 'target' | 'direct-dependent' | 'transitive-dependent';
export type ImpactObligationAction = 'verify' | 'reuse';

export interface ImpactReusedReceiptV1 {
  readonly identityDigest: Sha256Digest;
  readonly receiptDigest: Sha256Digest;
  readonly signed: boolean;
  readonly signatureVerified: boolean;
  readonly keyId?: string;
}

export interface ImpactMissingReceiptV1 {
  readonly identityDigest: Sha256Digest;
  readonly reason: string;
  readonly message: string;
}

export interface ImpactObligationV1 {
  readonly moduleId: string;
  readonly revision: string;
  readonly manifestDigest: Sha256Digest;
  readonly kind: ModuleKind;
  readonly role: ImpactObligationRole;
  readonly depth: number;
  readonly via: readonly ModuleCoordinateV1[];
  readonly action: ImpactObligationAction;
  readonly reasons: readonly string[];
  readonly requiredReceipts: readonly Sha256Digest[];
  readonly reusedReceipts: readonly ImpactReusedReceiptV1[];
  readonly missingReceipts: readonly ImpactMissingReceiptV1[];
}

export interface ImpactPlanSummaryV1 {
  readonly affectedModules: number;
  readonly directDependents: number;
  readonly transitiveDependents: number;
  readonly toVerify: number;
  readonly reused: number;
  readonly receiptsRequired: number;
  readonly receiptsReused: number;
  readonly receiptsMissing: number;
}

export interface ImpactPlanV1 {
  readonly schema: typeof IMPACT_PLAN_SCHEMA;
  readonly mode: 'selective' | 'full';
  readonly status: 'resolved' | 'fallback';
  readonly ok: boolean;
  readonly fallbackToFull: boolean;
  readonly catalogEpoch: number | null;
  readonly targets: readonly ModuleCoordinateV1[];
  readonly obligations: readonly ImpactObligationV1[];
  readonly toVerify: readonly ModuleCoordinateV1[];
  readonly reused: readonly ModuleCoordinateV1[];
  readonly summary: ImpactPlanSummaryV1;
  readonly reverseDeps: ReverseDepResultV1;
  readonly failureCode?: ReverseDepFailureCode;
  readonly fallbackReasons: readonly string[];
}

export interface PlanRegistryImpactInput {
  readonly entries: readonly ReleaseCatalogEntryV1[];
  readonly targets: readonly ReverseDepTargetQuery[];
  readonly catalogEpoch?: number | null;
  readonly catalogComplete?: boolean;
  readonly requireTargetsExist?: boolean;
  readonly requireCompleteGraph?: boolean;
  /** Defaults to `true` (fail closed on dependency cycles). */
  readonly failOnCycle?: boolean;
  readonly includeYanked?: boolean;
  readonly maxDepth?: number;
  readonly maxNodes?: number;
  readonly receiptStore?: ReceiptStore;
  readonly receiptVerifyOptions?: ReceiptLookupOptions;
  /** Optional crypto fallback when `receiptStore` implements only `get()` and not `lookup()`. */
  readonly crypto?: ReceiptCrypto;
  /** Defaults to `true`: only cryptographically signature-verified receipts satisfy reuse. */
  readonly requireSignedReceipts?: boolean;
  /** Defaults to `false`: modules declaring zero receipts require verification. */
  readonly allowEmptyReceipts?: boolean;
  /** Defaults to `false`: when true, changed target modules always require re-verification. */
  readonly alwaysVerifyTargets?: boolean;
}

const PLAN_KEYS = new Set([
  'schema',
  'mode',
  'status',
  'ok',
  'fallbackToFull',
  'catalogEpoch',
  'targets',
  'obligations',
  'toVerify',
  'reused',
  'summary',
  'reverseDeps',
  'failureCode',
  'fallbackReasons',
]);
const OBLIGATION_KEYS = new Set([
  'moduleId',
  'revision',
  'manifestDigest',
  'kind',
  'role',
  'depth',
  'via',
  'action',
  'reasons',
  'requiredReceipts',
  'reusedReceipts',
  'missingReceipts',
]);
const REUSED_RECEIPT_KEYS = new Set(['identityDigest', 'receiptDigest', 'signed', 'signatureVerified', 'keyId']);
const MISSING_RECEIPT_KEYS = new Set(['identityDigest', 'reason', 'message']);
const SUMMARY_KEYS = new Set([
  'affectedModules',
  'directDependents',
  'transitiveDependents',
  'toVerify',
  'reused',
  'receiptsRequired',
  'receiptsReused',
  'receiptsMissing',
]);
const COORD_KEYS = new Set(['moduleId', 'revision']);
const VALID_ROLES = new Set<string>(['target', 'direct-dependent', 'transitive-dependent']);
const VALID_ACTIONS = new Set<string>(['verify', 'reuse']);

function freezeCoord(moduleId: string, revision: string): ModuleCoordinateV1 {
  return Object.freeze({ moduleId, revision });
}

function makeFallbackPlan(reverseDeps: ReverseDepResultV1): ImpactPlanV1 {
  return Object.freeze({
    schema: IMPACT_PLAN_SCHEMA,
    mode: 'full',
    status: 'fallback',
    ok: false,
    fallbackToFull: true,
    catalogEpoch: reverseDeps.catalogEpoch,
    targets: reverseDeps.targets,
    obligations: Object.freeze([]),
    toVerify: Object.freeze([]),
    reused: Object.freeze([]),
    summary: Object.freeze({
      affectedModules: 0,
      directDependents: 0,
      transitiveDependents: 0,
      toVerify: 0,
      reused: 0,
      receiptsRequired: 0,
      receiptsReused: 0,
      receiptsMissing: 0,
    }),
    reverseDeps,
    ...(reverseDeps.failureCode !== undefined ? { failureCode: reverseDeps.failureCode } : {}),
    fallbackReasons: reverseDeps.fallbackReasons,
  });
}

async function lookupSingleReceipt(
  store: ReceiptStore,
  digest: Sha256Digest,
  lookupOptions: ReceiptLookupOptions,
  requireSignedReceipts: boolean,
  crypto?: ReceiptCrypto,
): Promise<
  | { readonly hit: true; readonly receipt: ImpactReusedReceiptV1 }
  | { readonly hit: false; readonly miss: ImpactMissingReceiptV1 }
> {
  try {
    if (typeof store.lookup === 'function') {
      const lookup = await store.lookup(digest, {
        ...lookupOptions,
        requireSignature: requireSignedReceipts,
      });
      if (lookup.status !== 'hit') {
        return {
          hit: false,
          miss: Object.freeze({
            identityDigest: digest,
            reason: lookup.reason,
            message: lookup.message,
          }),
        };
      }
      if (requireSignedReceipts && !lookup.signatureVerified) {
        return {
          hit: false,
          miss: Object.freeze({
            identityDigest: digest,
            reason: 'unsigned-receipt-rejected',
            message: `Receipt ${digest} did not pass Ed25519 signature verification`,
          }),
        };
      }
      return {
        hit: true,
        receipt: Object.freeze({
          identityDigest: digest,
          receiptDigest: lookup.receipt.integrity.digest,
          signed: lookup.signed,
          signatureVerified: lookup.signatureVerified,
          ...(lookup.keyId !== undefined ? { keyId: lookup.keyId } : {}),
        }),
      };
    }

    const loaded = await store.get(digest);
    if (loaded === null) {
      return {
        hit: false,
        miss: Object.freeze({
          identityDigest: digest,
          reason: 'not-found',
          message: `No receipt found for ${digest}`,
        }),
      };
    }
    const effectiveCrypto = crypto ?? createWebCryptoReceiptCrypto();
    const verified = await verifyVerificationReceipt(loaded, {
      ...lookupOptions,
      crypto: effectiveCrypto,
      expectedIdentityDigest: digest,
      requireSignature: requireSignedReceipts,
    });
    if (!verified.ok) {
      return {
        hit: false,
        miss: Object.freeze({
          identityDigest: digest,
          reason: verified.code,
          message: verified.message,
        }),
      };
    }
    if (requireSignedReceipts && !verified.signatureVerified) {
      return {
        hit: false,
        miss: Object.freeze({
          identityDigest: digest,
          reason: 'unsigned-receipt-rejected',
          message: `Receipt ${digest} did not pass Ed25519 signature verification`,
        }),
      };
    }
    return {
      hit: true,
      receipt: Object.freeze({
        identityDigest: digest,
        receiptDigest: verified.receipt.integrity.digest,
        signed: verified.signed,
        signatureVerified: verified.signatureVerified,
        ...(verified.keyId !== undefined ? { keyId: verified.keyId } : {}),
      }),
    };
  } catch (error) {
    const reason = error instanceof ReceiptTransportError
      ? transportErrorToLookupReason(error.code)
      : 'receipt-lookup-error';
    const message = error instanceof Error ? error.message : String(error);
    return {
      hit: false,
      miss: Object.freeze({
        identityDigest: digest,
        reason,
        message,
      }),
    };
  }
}

/**
 * Plan deterministic cross-module verification obligations by combining
 * reverse-dependency resolution (`resolveReverseDependencies`) with fail-closed
 * signed verification receipt reuse (`ReceiptStore`), emitting `owenbound.impact-plan.v1`.
 */
export async function planRegistryImpact(input: PlanRegistryImpactInput): Promise<ImpactPlanV1> {
  const safeInput = input !== null && typeof input === 'object' && !Array.isArray(input)
    ? input
    : ({} as PlanRegistryImpactInput);

  const reverseDeps = resolveReverseDependencies({
    entries: safeInput.entries,
    targets: safeInput.targets,
    ...(safeInput.catalogEpoch !== undefined ? { catalogEpoch: safeInput.catalogEpoch } : {}),
    ...(safeInput.catalogComplete !== undefined ? { catalogComplete: safeInput.catalogComplete } : {}),
    ...(safeInput.requireTargetsExist !== undefined ? { requireTargetsExist: safeInput.requireTargetsExist } : {}),
    ...(safeInput.requireCompleteGraph !== undefined ? { requireCompleteGraph: safeInput.requireCompleteGraph } : {}),
    failOnCycle: safeInput.failOnCycle ?? true,
    ...(safeInput.includeYanked !== undefined ? { includeYanked: safeInput.includeYanked } : {}),
    ...(safeInput.maxDepth !== undefined ? { maxDepth: safeInput.maxDepth } : {}),
    ...(safeInput.maxNodes !== undefined ? { maxNodes: safeInput.maxNodes } : {}),
  });

  if (!reverseDeps.ok || reverseDeps.fallbackToFull) {
    return makeFallbackPlan(reverseDeps);
  }

  // Index validated catalog entries by coordinate for receiptDigests & metadata lookup.
  const entryByKey = new Map<string, ReleaseCatalogEntryV1>();
  for (const rawEntry of safeInput.entries) {
    const entry = decodeReleaseCatalogEntry(rawEntry);
    entryByKey.set(moduleCoordinateKey(entry.moduleId, entry.revision), entry);
  }

  const receiptStore = safeInput.receiptStore;
  const receiptVerifyOptions = safeInput.receiptVerifyOptions ?? {};
  const requireSignedReceipts = safeInput.requireSignedReceipts ?? true;
  const allowEmptyReceipts = safeInput.allowEmptyReceipts ?? false;
  const alwaysVerifyTargets = safeInput.alwaysVerifyTargets ?? false;

  interface ObligationSeed {
    readonly entry: ReleaseCatalogEntryV1;
    readonly role: ImpactObligationRole;
    readonly depth: number;
    readonly via: readonly ModuleCoordinateV1[];
  }

  const seeds: ObligationSeed[] = [];
  for (const target of reverseDeps.targets) {
    const entry = entryByKey.get(moduleCoordinateKey(target.moduleId, target.revision));
    if (entry === undefined) {
      return makeFallbackPlan(
        resolveReverseDependencies({
          entries: safeInput.entries,
          targets: safeInput.targets,
          requireTargetsExist: true,
          ...(safeInput.catalogEpoch !== undefined ? { catalogEpoch: safeInput.catalogEpoch } : {}),
        }),
      );
    }
    seeds.push({
      entry,
      role: 'target',
      depth: 0,
      via: Object.freeze([]),
    });
  }

  for (const dependent of reverseDeps.transitiveDependents) {
    const entry = entryByKey.get(moduleCoordinateKey(dependent.moduleId, dependent.revision));
    if (entry === undefined) continue;
    seeds.push({
      entry,
      role: dependent.depth === 1 ? 'direct-dependent' : 'transitive-dependent',
      depth: dependent.depth,
      via: dependent.via,
    });
  }

  seeds.sort((left, right) => {
    if (left.depth !== right.depth) return left.depth - right.depth;
    return compareModuleCoordinates(left.entry, right.entry);
  });

  // Memoize receipt lookups within a single plan call so shared receipts are only fetched/verified once.
  const receiptCache = new Map<
    Sha256Digest,
    Promise<
      | { readonly hit: true; readonly receipt: ImpactReusedReceiptV1 }
      | { readonly hit: false; readonly miss: ImpactMissingReceiptV1 }
    >
  >();

  function getCachedLookup(digest: Sha256Digest) {
    let pending = receiptCache.get(digest);
    if (pending === undefined) {
      pending = lookupSingleReceipt(
        receiptStore!,
        digest,
        receiptVerifyOptions,
        requireSignedReceipts,
        safeInput.crypto,
      );
      receiptCache.set(digest, pending);
    }
    return pending;
  }

  const obligations: ImpactObligationV1[] = [];
  const toVerifyCoords: ModuleCoordinateV1[] = [];
  const reusedCoords: ModuleCoordinateV1[] = [];
  let receiptsRequired = 0;
  let receiptsReused = 0;
  let receiptsMissing = 0;

  for (const seed of seeds) {
    const { entry, role, depth, via } = seed;
    const requiredReceipts = entry.receiptDigests;
    receiptsRequired += requiredReceipts.length;

    const reusedReceipts: ImpactReusedReceiptV1[] = [];
    const missingReceipts: ImpactMissingReceiptV1[] = [];
    const reasons: string[] = [];
    let action: ImpactObligationAction = 'verify';

    if (alwaysVerifyTargets && role === 'target') {
      action = 'verify';
      reasons.push('target-always-verify');
    } else if (receiptStore === undefined) {
      action = 'verify';
      reasons.push('no-receipt-store');
      for (const digest of requiredReceipts) {
        missingReceipts.push(
          Object.freeze({
            identityDigest: digest,
            reason: 'no-receipt-store',
            message: 'No receipt store configured for receipt reuse',
          }),
        );
      }
    } else if (requiredReceipts.length === 0) {
      if (allowEmptyReceipts) {
        action = 'reuse';
        reasons.push('no-receipts-required');
      } else {
        action = 'verify';
        reasons.push('no-receipts-declared');
      }
    } else {
      for (const digest of requiredReceipts) {
        const result = await getCachedLookup(digest);
        if (result.hit) {
          reusedReceipts.push(result.receipt);
        } else {
          missingReceipts.push(result.miss);
        }
      }
      if (missingReceipts.length === 0) {
        action = 'reuse';
        reasons.push(
          requireSignedReceipts ? 'all-signed-receipts-verified' : 'all-receipts-verified',
        );
      } else {
        action = 'verify';
        const uniqueMissReasons = [...new Set(missingReceipts.map((item) => item.reason))].sort();
        reasons.push(...uniqueMissReasons);
      }
    }

    receiptsReused += reusedReceipts.length;
    receiptsMissing += missingReceipts.length;

    const coord = freezeCoord(entry.moduleId, entry.revision);
    if (action === 'reuse') reusedCoords.push(coord);
    else toVerifyCoords.push(coord);

    obligations.push(
      Object.freeze({
        moduleId: entry.moduleId,
        revision: entry.revision,
        manifestDigest: entry.manifestDigest,
        kind: entry.kind,
        role,
        depth,
        via,
        action,
        reasons: Object.freeze(reasons),
        requiredReceipts,
        reusedReceipts: Object.freeze(reusedReceipts),
        missingReceipts: Object.freeze(missingReceipts),
      }),
    );
  }

  toVerifyCoords.sort(compareModuleCoordinates);
  reusedCoords.sort(compareModuleCoordinates);

  return Object.freeze({
    schema: IMPACT_PLAN_SCHEMA,
    mode: 'selective',
    status: 'resolved',
    ok: true,
    fallbackToFull: false,
    catalogEpoch: reverseDeps.catalogEpoch,
    targets: reverseDeps.targets,
    obligations: Object.freeze(obligations),
    toVerify: Object.freeze(toVerifyCoords),
    reused: Object.freeze(reusedCoords),
    summary: Object.freeze({
      affectedModules: obligations.length,
      directDependents: reverseDeps.directDependents.length,
      transitiveDependents: reverseDeps.transitiveDependents.length,
      toVerify: toVerifyCoords.length,
      reused: reusedCoords.length,
      receiptsRequired,
      receiptsReused,
      receiptsMissing,
    }),
    reverseDeps,
    fallbackReasons: Object.freeze([]),
  });
}

function validateCoord(input: unknown, label: string): ModuleCoordinateV1 {
  const record = assertPlainRecord(input, label, COORD_KEYS);
  return freezeCoord(
    assertModuleId(record['moduleId'], `${label}.moduleId`),
    assertModuleRevision(record['revision'], `${label}.revision`),
  );
}

function validateNonNegInt(value: unknown, label: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${label} must be a non-negative safe integer`);
  }
  return value === 0 ? 0 : value;
}

function validateReusedReceipt(input: unknown, label: string): ImpactReusedReceiptV1 {
  const record = assertPlainRecord(input, label, REUSED_RECEIPT_KEYS);
  const identityDigest = assertSha256Digest(record['identityDigest'], `${label}.identityDigest`);
  const receiptDigest = assertSha256Digest(record['receiptDigest'], `${label}.receiptDigest`);
  const signed = record['signed'];
  const signatureVerified = record['signatureVerified'];
  if (typeof signed !== 'boolean' || typeof signatureVerified !== 'boolean') {
    throw new TypeError(`${label}.signed and signatureVerified must be booleans`);
  }
  let keyId: string | undefined;
  if ('keyId' in record) {
    keyId = assertNonEmptyString(record['keyId'], `${label}.keyId`);
  }
  return Object.freeze({
    identityDigest,
    receiptDigest,
    signed,
    signatureVerified,
    ...(keyId !== undefined ? { keyId } : {}),
  });
}

function validateMissingReceipt(input: unknown, label: string): ImpactMissingReceiptV1 {
  const record = assertPlainRecord(input, label, MISSING_RECEIPT_KEYS);
  return Object.freeze({
    identityDigest: assertSha256Digest(record['identityDigest'], `${label}.identityDigest`),
    reason: assertNonEmptyString(record['reason'], `${label}.reason`),
    message: assertNonEmptyString(record['message'], `${label}.message`),
  });
}

function validateObligation(input: unknown, label: string): ImpactObligationV1 {
  const record = assertPlainRecord(input, label, OBLIGATION_KEYS);
  const moduleId = assertModuleId(record['moduleId'], `${label}.moduleId`);
  const revision = assertModuleRevision(record['revision'], `${label}.revision`);
  const manifestDigest = assertSha256Digest(record['manifestDigest'], `${label}.manifestDigest`);
  const kind = assertModuleKind(record['kind'], `${label}.kind`);
  const rawRole = record['role'];
  if (typeof rawRole !== 'string' || !VALID_ROLES.has(rawRole)) {
    throw new TypeError(`${label}.role must be target, direct-dependent, or transitive-dependent`);
  }
  const role = rawRole as ImpactObligationRole;
  const depth = validateNonNegInt(record['depth'], `${label}.depth`);
  const rawVia = record['via'];
  if (!Array.isArray(rawVia)) throw new TypeError(`${label}.via must be an array`);
  const via = rawVia.map((item, idx) => validateCoord(item, `${label}.via[${idx}]`));
  const rawAction = record['action'];
  if (typeof rawAction !== 'string' || !VALID_ACTIONS.has(rawAction)) {
    throw new TypeError(`${label}.action must be verify or reuse`);
  }
  const action = rawAction as ImpactObligationAction;
  const rawReasons = record['reasons'];
  if (!Array.isArray(rawReasons)) throw new TypeError(`${label}.reasons must be an array`);
  const reasons = rawReasons.map((item, idx) => assertNonEmptyString(item, `${label}.reasons[${idx}]`));
  const rawRequired = record['requiredReceipts'];
  if (!Array.isArray(rawRequired)) throw new TypeError(`${label}.requiredReceipts must be an array`);
  const requiredReceipts = rawRequired.map((item, idx) =>
    assertSha256Digest(item, `${label}.requiredReceipts[${idx}]`),
  );
  const rawReused = record['reusedReceipts'];
  if (!Array.isArray(rawReused)) throw new TypeError(`${label}.reusedReceipts must be an array`);
  const reusedReceipts = rawReused.map((item, idx) =>
    validateReusedReceipt(item, `${label}.reusedReceipts[${idx}]`),
  );
  const rawMissing = record['missingReceipts'];
  if (!Array.isArray(rawMissing)) throw new TypeError(`${label}.missingReceipts must be an array`);
  const missingReceipts = rawMissing.map((item, idx) =>
    validateMissingReceipt(item, `${label}.missingReceipts[${idx}]`),
  );

  return Object.freeze({
    moduleId,
    revision,
    manifestDigest,
    kind,
    role,
    depth,
    via: Object.freeze(via),
    action,
    reasons: Object.freeze(reasons),
    requiredReceipts: Object.freeze(requiredReceipts),
    reusedReceipts: Object.freeze(reusedReceipts),
    missingReceipts: Object.freeze(missingReceipts),
  });
}

function validateSummary(input: unknown): ImpactPlanSummaryV1 {
  const record = assertPlainRecord(input, 'impactPlan.summary', SUMMARY_KEYS);
  return Object.freeze({
    affectedModules: validateNonNegInt(record['affectedModules'], 'impactPlan.summary.affectedModules'),
    directDependents: validateNonNegInt(record['directDependents'], 'impactPlan.summary.directDependents'),
    transitiveDependents: validateNonNegInt(record['transitiveDependents'], 'impactPlan.summary.transitiveDependents'),
    toVerify: validateNonNegInt(record['toVerify'], 'impactPlan.summary.toVerify'),
    reused: validateNonNegInt(record['reused'], 'impactPlan.summary.reused'),
    receiptsRequired: validateNonNegInt(record['receiptsRequired'], 'impactPlan.summary.receiptsRequired'),
    receiptsReused: validateNonNegInt(record['receiptsReused'], 'impactPlan.summary.receiptsReused'),
    receiptsMissing: validateNonNegInt(record['receiptsMissing'], 'impactPlan.summary.receiptsMissing'),
  });
}

/**
 * Strictly decode and validate an `owenbound.impact-plan.v1` document.
 */
export function decodeImpactPlan(input: unknown): ImpactPlanV1 {
  const record = assertPlainRecord(input, 'impact plan', PLAN_KEYS);
  if (record['schema'] !== IMPACT_PLAN_SCHEMA) {
    throw new TypeError(`impact plan schema must be ${IMPACT_PLAN_SCHEMA}`);
  }
  const mode = record['mode'];
  if (mode !== 'selective' && mode !== 'full') {
    throw new TypeError('impactPlan.mode must be "selective" or "full"');
  }
  const status = record['status'];
  if (status !== 'resolved' && status !== 'fallback') {
    throw new TypeError('impactPlan.status must be "resolved" or "fallback"');
  }
  const ok = record['ok'];
  const fallbackToFull = record['fallbackToFull'];
  if (typeof ok !== 'boolean' || typeof fallbackToFull !== 'boolean') {
    throw new TypeError('impactPlan.ok and fallbackToFull must be booleans');
  }
  if (status === 'resolved' && (!ok || fallbackToFull || mode !== 'selective')) {
    throw new TypeError('Resolved impact plan must have mode="selective", ok=true, fallbackToFull=false');
  }
  if (status === 'fallback' && (ok || !fallbackToFull || mode !== 'full')) {
    throw new TypeError('Fallback impact plan must have mode="full", ok=false, fallbackToFull=true');
  }

  const rawEpoch = record['catalogEpoch'];
  const catalogEpoch = rawEpoch === null ? null : validateNonNegInt(rawEpoch, 'impactPlan.catalogEpoch');

  const rawTargets = record['targets'];
  if (!Array.isArray(rawTargets)) throw new TypeError('impactPlan.targets must be an array');
  const targets = rawTargets.map((item, idx) => validateCoord(item, `impactPlan.targets[${idx}]`));

  const rawObligations = record['obligations'];
  if (!Array.isArray(rawObligations)) throw new TypeError('impactPlan.obligations must be an array');
  const obligations = rawObligations.map((item, idx) => validateObligation(item, `impactPlan.obligations[${idx}]`));

  const rawToVerify = record['toVerify'];
  if (!Array.isArray(rawToVerify)) throw new TypeError('impactPlan.toVerify must be an array');
  const toVerify = rawToVerify.map((item, idx) => validateCoord(item, `impactPlan.toVerify[${idx}]`));

  const rawReused = record['reused'];
  if (!Array.isArray(rawReused)) throw new TypeError('impactPlan.reused must be an array');
  const reused = rawReused.map((item, idx) => validateCoord(item, `impactPlan.reused[${idx}]`));

  const summary = validateSummary(record['summary']);
  const reverseDeps = decodeReverseDepResult(record['reverseDeps']);

  const rawReasons = record['fallbackReasons'];
  if (!Array.isArray(rawReasons)) throw new TypeError('impactPlan.fallbackReasons must be an array');
  const fallbackReasons = rawReasons.map((item, idx) => assertNonEmptyString(item, `impactPlan.fallbackReasons[${idx}]`));

  const failureCode = 'failureCode' in record ? (record['failureCode'] as ReverseDepFailureCode) : undefined;
  if (failureCode !== undefined && reverseDeps.failureCode !== undefined && failureCode !== reverseDeps.failureCode) {
    throw new TypeError('impactPlan.failureCode must match reverseDeps.failureCode');
  }

  return Object.freeze({
    schema: IMPACT_PLAN_SCHEMA,
    mode,
    status,
    ok,
    fallbackToFull,
    catalogEpoch,
    targets: Object.freeze(targets),
    obligations: Object.freeze(obligations),
    toVerify: Object.freeze(toVerify),
    reused: Object.freeze(reused),
    summary,
    reverseDeps,
    ...(failureCode !== undefined ? { failureCode } : {}),
    fallbackReasons: Object.freeze(fallbackReasons),
  });
}
