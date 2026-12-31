export {
  assertSha256Digest,
  canonicalDigest,
  canonicalJson,
  createWebCryptoReceiptCrypto,
  extractSha256Hex,
  isSha256Digest,
  normalizeSha256Hex,
} from '../verification/index.ts';
export type {
  ReceiptCrypto,
  ReceiptHasher,
  Sha256Digest,
} from '../verification/index.ts';

export {
  ED25519_BASE64URL_LENGTH,
  ED25519_SIGNATURE_BYTES,
  assertModuleId,
  assertModuleKind,
  assertModuleRevision,
  compareModuleCoordinates,
  formatModuleCoordinate,
  manifestObjectKey,
  moduleCoordinateKey,
} from './common.ts';
export type {
  ModuleCoordinateV1,
  ModuleDependencyKind,
  ModuleDependencyRefV1,
  ModuleKind,
  ModuleManifestFileV1,
  RegistryIntegrityV1,
  RegistrySignatureV1,
  RegistrySigningInput,
  RegistryVerifyKeyOptions,
} from './common.ts';

export {
  MODULE_MANIFEST_SCHEMA,
  MODULE_MANIFEST_SIGNATURE_PREFIX,
  computeManifestPayloadDigest,
  createModuleManifest,
  decodeModuleManifest,
  manifestPayloadOf,
  manifestSigningBytes,
  manifestSigningMessage,
  manifestsEquivalentForPut,
  verifyModuleManifest,
} from './manifest.ts';
export type {
  CreateModuleManifestInput,
  ManifestVerificationFailureCode,
  ManifestVerificationResult,
  ModuleManifestPayloadV1,
  ModuleManifestProvenanceV1,
  ModuleManifestV1,
  VerifyModuleManifestOptions,
} from './manifest.ts';

export {
  RELEASE_CATALOG_ENTRY_SCHEMA,
  RELEASE_CATALOG_ENTRY_SIGNATURE_PREFIX,
  catalogEntriesEquivalentForPut,
  catalogEntryPayloadOf,
  catalogEntrySigningBytes,
  catalogEntrySigningMessage,
  computeCatalogEntryPayloadDigest,
  createReleaseCatalogEntry,
  createReleaseCatalogEntryFromManifest,
  decodeReleaseCatalogEntry,
  verifyReleaseCatalogEntry,
} from './catalog.ts';
export type {
  CatalogEntryVerificationFailureCode,
  CatalogEntryVerificationResult,
  CreateReleaseCatalogEntryFromManifestInput,
  CreateReleaseCatalogEntryInput,
  ReleaseCatalogEntryPayloadV1,
  ReleaseCatalogEntryV1,
  ReleaseCatalogStatus,
  VerifyReleaseCatalogEntryOptions,
} from './catalog.ts';

export {
  DEFAULT_REVERSE_DEP_MAX_DEPTH,
  DEFAULT_REVERSE_DEP_MAX_NODES,
  REVERSE_DEP_RESULT_SCHEMA,
  decodeReverseDepResult,
  extractReverseEdges,
  resolveReverseDependencies,
} from './reverse-deps.ts';
export type {
  ResolveReverseDependenciesInput,
  ReverseDepEdgeV1,
  ReverseDepFailureCode,
  ReverseDepResultV1,
  ReverseDepStatsV1,
  ReverseDepTargetQuery,
  ReverseDependentV1,
} from './reverse-deps.ts';

export {
  IMPACT_PLAN_SCHEMA,
  decodeImpactPlan,
  planRegistryImpact,
} from './impact.ts';
export type {
  ImpactMissingReceiptV1,
  ImpactObligationAction,
  ImpactObligationRole,
  ImpactObligationV1,
  ImpactPlanSummaryV1,
  ImpactPlanV1,
  ImpactReusedReceiptV1,
  PlanRegistryImpactInput,
} from './impact.ts';
