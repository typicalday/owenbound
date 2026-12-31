import { createRegistryWorkerHandler } from './worker.ts';

export { RegistryCatalogDO } from './catalog-do.ts';
export type {
  CatalogCommitRequest,
  CatalogManifestRow,
  CatalogReverseEdgeRow,
  CatalogReverseEdgesResponse,
} from './catalog-do.ts';
export { createRegistryWorkerHandler } from './worker.ts';
export type { RegistryWorkerHandler } from './worker.ts';
export {
  MODULE_MANIFEST_SCHEMA,
  MODULE_MANIFEST_SIGNATURE_PREFIX,
  REVERSE_DEPS_SCHEMA,
  ReverseDepCycleError,
  compareCodeUnits,
  computeManifestDigest,
  createModuleManifest,
  decodeModuleManifest,
  isSha256Hex,
  manifestObjectKey,
  manifestPayloadOf,
  manifestSigningBytes,
  manifestSigningMessage,
  manifestsEquivalentForPut,
  moduleCoordinateKey,
  resolveVerifiedReverseDeps,
  validateModuleId,
  validateModuleRevision,
  verifyModuleManifest,
} from './contracts.ts';
export type {
  CreateModuleManifestInput,
  ImpactedWorkflowV1,
  ModuleDependencyRole,
  ModuleManifestDependencyV1,
  ModuleManifestIntegrityV1,
  ModuleManifestKind,
  ModuleManifestPayloadV1,
  ModuleManifestSignatureV1,
  ModuleManifestV1,
  ModuleManifestVerificationFailureCode,
  ModuleManifestVerificationResult,
  ModuleVerificationObligationV1,
  ReverseDepResultV1,
  ReverseDepTargetV1,
  VerifyModuleManifestOptions,
} from './contracts.ts';
export {
  computeEd25519KeyId,
  constantTimeEqual,
  createWorkerCrypto,
  importEd25519PublicKey,
  parseTrustedPublicKeysJson,
  resolveManifestTrustPolicy,
  resolveReceiptTrustPolicy,
} from './crypto.ts';
export type {
  DurableObjectIdLike,
  DurableObjectNamespaceLike,
  DurableObjectStateLike,
  DurableObjectStorageLike,
  DurableObjectStubLike,
  ExecutionContextLike,
  R2BucketLike,
  R2HeadObjectLike,
  R2ObjectBodyLike,
  R2PutOptionsLike,
  RegistryWorkerEnv,
  SqlStorageCursorLike,
  SqlStorageLike,
} from './cloudflare-types.ts';

export default createRegistryWorkerHandler();
