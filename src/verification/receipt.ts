import { canonicalJson } from './canonical-json.ts';
import {
  assertSha256Digest,
  computeIdentityDigest,
  normalizeSha256Hex,
  validateVerificationIdentity,
} from './identity.ts';
import type { ReceiptHasher, Sha256Digest, VerificationIdentityV1 } from './identity.ts';

export const VERIFICATION_RECEIPT_SCHEMA = 'owenbound.verification-receipt.v1' as const;
export const VERIFICATION_RECEIPT_SIGNATURE_PREFIX = 'owenbound.verification-receipt.v1\n' as const;

export interface VerificationReceiptVerdictV1 {
  readonly status: 'passed';
  readonly exitCode: 0;
  readonly durationMs: number;
  readonly testsRun?: number;
}

export interface VerificationReceiptProvenanceV1 {
  readonly recordedAt: string;
  readonly commit: string | null;
  readonly tool: string;
  readonly toolVersion: string;
}

export interface VerificationReceiptPayloadV1 {
  readonly schema: typeof VERIFICATION_RECEIPT_SCHEMA;
  readonly identityDigest: Sha256Digest;
  readonly identity: VerificationIdentityV1;
  readonly verdict: VerificationReceiptVerdictV1;
  readonly provenance: VerificationReceiptProvenanceV1;
}

export interface VerificationReceiptIntegrityV1 {
  readonly canonicalization: 'rfc8785';
  readonly algorithm: 'sha256';
  readonly digest: Sha256Digest;
}

export interface VerificationReceiptSignatureV1 {
  readonly algorithm: 'ed25519';
  readonly keyId: string;
  readonly value: string;
}

export interface VerificationReceiptV1 extends VerificationReceiptPayloadV1 {
  readonly integrity: VerificationReceiptIntegrityV1;
  readonly signature?: VerificationReceiptSignatureV1;
}

export interface ReceiptCrypto extends ReceiptHasher {
  signEd25519?(message: Uint8Array, privateKey: unknown): Promise<Uint8Array> | Uint8Array;
  verifyEd25519?(message: Uint8Array, signature: Uint8Array, publicKey: unknown): Promise<boolean> | boolean;
}

export interface CreateVerificationReceiptInput {
  readonly identity: VerificationIdentityV1;
  readonly verdict: VerificationReceiptVerdictV1;
  readonly provenance: VerificationReceiptProvenanceV1;
  readonly crypto: ReceiptCrypto;
  readonly signing?: {
    readonly keyId: string;
    readonly privateKey: unknown;
  };
}

export interface VerifyReceiptOptions {
  readonly crypto: ReceiptCrypto;
  readonly expectedIdentityDigest?: Sha256Digest;
  readonly publicKey?: unknown;
  readonly expectedKeyId?: string;
  readonly publicKeys?: ReadonlyMap<string, unknown> | Readonly<Record<string, unknown>>;
  readonly requireSignature?: boolean;
}

export type ReceiptVerificationFailureCode =
  | 'invalid-schema'
  | 'identity-digest-mismatch'
  | 'expected-identity-mismatch'
  | 'receipt-digest-mismatch'
  | 'invalid-verdict'
  | 'missing-signature'
  | 'unknown-key'
  | 'crypto-unavailable'
  | 'invalid-signature';

export type ReceiptVerificationResult =
  | {
      readonly ok: true;
      readonly receipt: VerificationReceiptV1;
      readonly signed: boolean;
      readonly signatureVerified: boolean;
      readonly keyId?: string;
    }
  | {
      readonly ok: false;
      readonly code: ReceiptVerificationFailureCode;
      readonly message: string;
    };

const RECEIPT_KEYS = new Set(['schema', 'identityDigest', 'identity', 'verdict', 'provenance', 'integrity', 'signature']);
const VERDICT_KEYS = new Set(['status', 'exitCode', 'durationMs', 'testsRun']);
const PROVENANCE_KEYS = new Set(['recordedAt', 'commit', 'tool', 'toolVersion']);
const INTEGRITY_KEYS = new Set(['canonicalization', 'algorithm', 'digest']);
const SIGNATURE_KEYS = new Set(['algorithm', 'keyId', 'value']);
const ISO_UTC_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/u;
const GIT_COMMIT_PATTERN = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u;
const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const BASE64URL_DECODE_TABLE = new Int16Array(128).fill(-1);
for (let index = 0; index < BASE64URL_ALPHABET.length; index++) {
  BASE64URL_DECODE_TABLE[BASE64URL_ALPHABET.charCodeAt(index)] = index;
}
const ED25519_SIGNATURE_BYTES = 64;
const ED25519_BASE64URL_LENGTH = 86;
const utf8Encoder = new TextEncoder();

export function encodeBase64Url(bytes: Uint8Array): string {
  let out = '';
  for (let index = 0; index < bytes.length; index += 3) {
    const b0 = bytes[index]!;
    const has1 = index + 1 < bytes.length;
    const has2 = index + 2 < bytes.length;
    const b1 = has1 ? bytes[index + 1]! : 0;
    const b2 = has2 ? bytes[index + 2]! : 0;
    const triplet = (b0 << 16) | (b1 << 8) | b2;
    out += BASE64URL_ALPHABET[(triplet >>> 18) & 0x3f]!;
    out += BASE64URL_ALPHABET[(triplet >>> 12) & 0x3f]!;
    if (has1) out += BASE64URL_ALPHABET[(triplet >>> 6) & 0x3f]!;
    if (has2) out += BASE64URL_ALPHABET[triplet & 0x3f]!;
  }
  return out;
}

export function decodeBase64Url(encoded: string): Uint8Array {
  if (typeof encoded !== 'string' || encoded.length === 0 || encoded.length % 4 === 1) {
    throw new TypeError('Invalid base64url length');
  }
  const outputLength = Math.floor((encoded.length * 3) / 4);
  const out = new Uint8Array(outputLength);
  let outIndex = 0;
  for (let index = 0; index < encoded.length; index += 4) {
    const remaining = encoded.length - index;
    const c0 = encoded.charCodeAt(index);
    const c1 = encoded.charCodeAt(index + 1);
    const v0 = c0 < 128 ? BASE64URL_DECODE_TABLE[c0]! : -1;
    const v1 = c1 < 128 ? BASE64URL_DECODE_TABLE[c1]! : -1;
    if (v0 < 0 || v1 < 0) throw new TypeError('Invalid base64url character');

    if (remaining === 2) {
      if ((v1 & 0x0f) !== 0) throw new TypeError('Non-canonical base64url trailing bits');
      out[outIndex++] = (v0 << 2) | (v1 >>> 4);
    } else if (remaining === 3) {
      const c2 = encoded.charCodeAt(index + 2);
      const v2 = c2 < 128 ? BASE64URL_DECODE_TABLE[c2]! : -1;
      if (v2 < 0) throw new TypeError('Invalid base64url character');
      if ((v2 & 0x03) !== 0) throw new TypeError('Non-canonical base64url trailing bits');
      out[outIndex++] = (v0 << 2) | (v1 >>> 4);
      out[outIndex++] = ((v1 & 0x0f) << 4) | (v2 >>> 2);
    } else {
      const c2 = encoded.charCodeAt(index + 2);
      const c3 = encoded.charCodeAt(index + 3);
      const v2 = c2 < 128 ? BASE64URL_DECODE_TABLE[c2]! : -1;
      const v3 = c3 < 128 ? BASE64URL_DECODE_TABLE[c3]! : -1;
      if (v2 < 0 || v3 < 0) throw new TypeError('Invalid base64url character');
      out[outIndex++] = (v0 << 2) | (v1 >>> 4);
      out[outIndex++] = ((v1 & 0x0f) << 4) | (v2 >>> 2);
      out[outIndex++] = ((v2 & 0x03) << 6) | v3;
    }
  }
  return out;
}

function assertPlainRecord(value: unknown, label: string, allowedKeys: ReadonlySet<string>): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(`${label} must be a plain object`);
  }
  const record: Record<string, unknown> = {};
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') {
      throw new TypeError(`${label} must contain only string properties`);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !('value' in descriptor)) {
      throw new TypeError(`${label}.${key} must be an enumerable data property`);
    }
    if (!allowedKeys.has(key)) {
      throw new TypeError(`${label} contains unexpected property ${key}`);
    }
    record[key] = descriptor.value;
  }
  return record;
}

function assertNonEmptyString(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.trim().length === 0) {
    throw new TypeError(`${label} must be a non-empty string`);
  }
  return value;
}

function validateVerdict(input: unknown): VerificationReceiptVerdictV1 {
  const record = assertPlainRecord(input, 'receipt.verdict', VERDICT_KEYS);
  if (record['status'] !== 'passed') {
    throw new TypeError('receipt.verdict.status must be "passed"');
  }
  if (record['exitCode'] !== 0) {
    throw new TypeError('receipt.verdict.exitCode must be 0');
  }
  const durationMs = record['durationMs'];
  if (typeof durationMs !== 'number' || !Number.isFinite(durationMs) || durationMs < 0) {
    throw new TypeError('receipt.verdict.durationMs must be a non-negative finite number');
  }
  let testsRun: number | undefined;
  if ('testsRun' in record) {
    const raw = record['testsRun'];
    if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < 0) {
      throw new TypeError('receipt.verdict.testsRun must be a non-negative integer');
    }
    testsRun = raw;
  }
  return Object.freeze({
    status: 'passed',
    exitCode: 0,
    durationMs: durationMs === 0 ? 0 : durationMs,
    ...(testsRun !== undefined ? { testsRun } : {}),
  });
}

function validateProvenance(input: unknown): VerificationReceiptProvenanceV1 {
  const record = assertPlainRecord(input, 'receipt.provenance', PROVENANCE_KEYS);
  const recordedAt = assertNonEmptyString(record['recordedAt'], 'receipt.provenance.recordedAt');
  if (!ISO_UTC_PATTERN.test(recordedAt) || Number.isNaN(Date.parse(recordedAt))) {
    throw new TypeError('receipt.provenance.recordedAt must be a valid ISO-8601 UTC timestamp');
  }
  const rawCommit = record['commit'];
  if (rawCommit !== null && (typeof rawCommit !== 'string' || !GIT_COMMIT_PATTERN.test(rawCommit))) {
    throw new TypeError('receipt.provenance.commit must be a full Git commit SHA or null');
  }
  const tool = assertNonEmptyString(record['tool'], 'receipt.provenance.tool');
  const toolVersion = assertNonEmptyString(record['toolVersion'], 'receipt.provenance.toolVersion');
  return Object.freeze({
    recordedAt,
    commit: rawCommit,
    tool,
    toolVersion,
  });
}

function validateIntegrity(input: unknown): VerificationReceiptIntegrityV1 {
  const record = assertPlainRecord(input, 'receipt.integrity', INTEGRITY_KEYS);
  if (record['canonicalization'] !== 'rfc8785') {
    throw new TypeError('receipt.integrity.canonicalization must be "rfc8785"');
  }
  if (record['algorithm'] !== 'sha256') {
    throw new TypeError('receipt.integrity.algorithm must be "sha256"');
  }
  const digest = assertSha256Digest(record['digest'], 'receipt.integrity.digest');
  return Object.freeze({
    canonicalization: 'rfc8785',
    algorithm: 'sha256',
    digest,
  });
}

function validateSignature(input: unknown): VerificationReceiptSignatureV1 {
  const record = assertPlainRecord(input, 'receipt.signature', SIGNATURE_KEYS);
  if (record['algorithm'] !== 'ed25519') {
    throw new TypeError('receipt.signature.algorithm must be "ed25519"');
  }
  const keyId = assertNonEmptyString(record['keyId'], 'receipt.signature.keyId');
  const value = assertNonEmptyString(record['value'], 'receipt.signature.value');
  if (value.length !== ED25519_BASE64URL_LENGTH) {
    throw new TypeError('receipt.signature.value must be an 86-character unpadded base64url Ed25519 signature');
  }
  const decoded = decodeBase64Url(value);
  if (decoded.length !== ED25519_SIGNATURE_BYTES) {
    throw new TypeError('receipt.signature.value must decode to 64 bytes');
  }
  return Object.freeze({
    algorithm: 'ed25519',
    keyId,
    value,
  });
}

/**
 * Extract the exact signed payload covered by `integrity.digest` (all receipt fields
 * except `integrity` and `signature`).
 */
export function receiptPayloadOf(receipt: VerificationReceiptPayloadV1): VerificationReceiptPayloadV1 {
  return Object.freeze({
    schema: receipt.schema,
    identityDigest: receipt.identityDigest,
    identity: receipt.identity,
    verdict: receipt.verdict,
    provenance: receipt.provenance,
  });
}

/**
 * Exact domain-separated message signed by Ed25519:
 * `'owenbound.verification-receipt.v1\n' + integrity.digest`
 */
export function receiptSigningMessage(digest: Sha256Digest): string {
  assertSha256Digest(digest, 'integrity.digest');
  return `${VERIFICATION_RECEIPT_SIGNATURE_PREFIX}${digest}`;
}

export function receiptSigningBytes(digest: Sha256Digest): Uint8Array {
  return utf8Encoder.encode(receiptSigningMessage(digest));
}

export async function computeReceiptPayloadDigest(
  payload: VerificationReceiptPayloadV1,
  hasher: ReceiptHasher,
): Promise<Sha256Digest> {
  if (hasher === null || typeof hasher !== 'object' || typeof hasher.sha256 !== 'function') {
    throw new TypeError('ReceiptHasher with sha256() is required');
  }
  const canonical = canonicalJson(receiptPayloadOf(payload));
  const hex = await hasher.sha256(utf8Encoder.encode(canonical));
  return normalizeSha256Hex(hex, 'receipt sha256 digest');
}

/**
 * Strictly decode and structurally validate a `owenbound.verification-receipt.v1` object.
 * Does not check cryptographic digests or signatures; use `verifyVerificationReceipt` for full verification.
 */
export function decodeVerificationReceipt(input: unknown): VerificationReceiptV1 {
  const record = assertPlainRecord(input, 'verification receipt', RECEIPT_KEYS);
  if (record['schema'] !== VERIFICATION_RECEIPT_SCHEMA) {
    throw new TypeError(`verification receipt schema must be ${VERIFICATION_RECEIPT_SCHEMA}`);
  }
  const identityDigest = assertSha256Digest(record['identityDigest'], 'receipt.identityDigest');
  const identity = validateVerificationIdentity(record['identity']);
  const verdict = validateVerdict(record['verdict']);
  const provenance = validateProvenance(record['provenance']);
  const integrity = validateIntegrity(record['integrity']);
  const signature = 'signature' in record ? validateSignature(record['signature']) : undefined;

  return Object.freeze({
    schema: VERIFICATION_RECEIPT_SCHEMA,
    identityDigest,
    identity,
    verdict,
    provenance,
    integrity,
    ...(signature !== undefined ? { signature } : {}),
  });
}

export async function createVerificationReceipt(input: CreateVerificationReceiptInput): Promise<VerificationReceiptV1> {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('createVerificationReceipt input must be an object');
  }
  const identity = validateVerificationIdentity(input.identity);
  const verdict = validateVerdict(input.verdict);
  const provenance = validateProvenance(input.provenance);
  const identityDigest = await computeIdentityDigest(identity, input.crypto);
  const payload: VerificationReceiptPayloadV1 = Object.freeze({
    schema: VERIFICATION_RECEIPT_SCHEMA,
    identityDigest,
    identity,
    verdict,
    provenance,
  });
  const digest = await computeReceiptPayloadDigest(payload, input.crypto);
  const integrity: VerificationReceiptIntegrityV1 = Object.freeze({
    canonicalization: 'rfc8785',
    algorithm: 'sha256',
    digest,
  });

  let signature: VerificationReceiptSignatureV1 | undefined;
  if (input.signing !== undefined) {
    if (typeof input.crypto.signEd25519 !== 'function') {
      throw new TypeError('ReceiptCrypto.signEd25519 is required to sign receipts');
    }
    const keyId = assertNonEmptyString(input.signing.keyId, 'signing.keyId');
    const message = receiptSigningBytes(digest);
    const rawSig = await input.crypto.signEd25519(message, input.signing.privateKey);
    if (!(rawSig instanceof Uint8Array) || rawSig.length !== ED25519_SIGNATURE_BYTES) {
      throw new TypeError('Ed25519 signer must return a 64-byte Uint8Array');
    }
    signature = Object.freeze({
      algorithm: 'ed25519',
      keyId,
      value: encodeBase64Url(rawSig),
    });
  }

  return Object.freeze({
    ...payload,
    integrity,
    ...(signature !== undefined ? { signature } : {}),
  });
}

function resolvePublicKey(
  keyId: string,
  options: VerifyReceiptOptions,
): { readonly ok: true; readonly key: unknown } | { readonly ok: false; readonly message: string } {
  if (options.expectedKeyId !== undefined && keyId !== options.expectedKeyId) {
    return { ok: false, message: `Receipt signature keyId ${keyId} does not match expected keyId ${options.expectedKeyId}` };
  }
  if (options.publicKeys !== undefined) {
    if (options.publicKeys instanceof Map) {
      if (!options.publicKeys.has(keyId)) {
        return { ok: false, message: `Unknown verification keyId ${keyId}` };
      }
      return { ok: true, key: options.publicKeys.get(keyId) };
    }
    const table = options.publicKeys as Readonly<Record<string, unknown>>;
    if (!Object.hasOwn(table, keyId)) {
      return { ok: false, message: `Unknown verification keyId ${keyId}` };
    }
    return { ok: true, key: table[keyId] };
  }
  if (options.publicKey !== undefined) {
    return { ok: true, key: options.publicKey };
  }
  return { ok: false, message: `No verification public key provided for keyId ${keyId}` };
}

/**
 * Fail-closed verification of a verification receipt:
 * 1. Strict schema & structural decoding
 * 2. Recomputes identity SHA-256 digest and verifies equality with `receipt.identityDigest`
 * 3. Verifies `expectedIdentityDigest` if supplied
 * 4. Recomputes RFC 8785 payload SHA-256 digest and verifies equality with `receipt.integrity.digest`
 * 5. Enforces Ed25519 signature verification over `'owenbound.verification-receipt.v1\n' + integrity.digest`
 *    whenever `requireSignature` is true or a verification key is provided.
 */
export async function verifyVerificationReceipt(
  candidate: unknown,
  options: VerifyReceiptOptions,
): Promise<ReceiptVerificationResult> {
  if (options === null || typeof options !== 'object' || typeof options.crypto?.sha256 !== 'function') {
    return { ok: false, code: 'crypto-unavailable', message: 'ReceiptCrypto.sha256 is required to verify receipts' };
  }

  let receipt: VerificationReceiptV1;
  try {
    receipt = decodeVerificationReceipt(candidate);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (message.startsWith('receipt.verdict.')) {
      return { ok: false, code: 'invalid-verdict', message };
    }
    return { ok: false, code: 'invalid-schema', message };
  }

  let actualIdentityDigest: Sha256Digest;
  try {
    actualIdentityDigest = await computeIdentityDigest(receipt.identity, options.crypto);
  } catch (error) {
    return {
      ok: false,
      code: 'crypto-unavailable',
      message: error instanceof Error ? error.message : String(error),
    };
  }
  if (actualIdentityDigest !== receipt.identityDigest) {
    return {
      ok: false,
      code: 'identity-digest-mismatch',
      message: `Computed identity digest ${actualIdentityDigest} does not match receipt.identityDigest ${receipt.identityDigest}`,
    };
  }

  if (options.expectedIdentityDigest !== undefined && receipt.identityDigest !== options.expectedIdentityDigest) {
    return {
      ok: false,
      code: 'expected-identity-mismatch',
      message: `Receipt identityDigest ${receipt.identityDigest} does not match expected ${options.expectedIdentityDigest}`,
    };
  }

  let actualPayloadDigest: Sha256Digest;
  try {
    actualPayloadDigest = await computeReceiptPayloadDigest(receipt, options.crypto);
  } catch (error) {
    return {
      ok: false,
      code: 'crypto-unavailable',
      message: error instanceof Error ? error.message : String(error),
    };
  }
  if (actualPayloadDigest !== receipt.integrity.digest) {
    return {
      ok: false,
      code: 'receipt-digest-mismatch',
      message: `Computed receipt digest ${actualPayloadDigest} does not match receipt.integrity.digest ${receipt.integrity.digest}`,
    };
  }

  const hasVerificationKey = options.publicKey !== undefined || options.publicKeys !== undefined;
  const requireSignature = options.requireSignature ?? hasVerificationKey;

  if (receipt.signature === undefined) {
    if (requireSignature) {
      return { ok: false, code: 'missing-signature', message: 'Receipt is unsigned but signature verification is required' };
    }
    return { ok: true, receipt, signed: false, signatureVerified: false };
  }

  if (!requireSignature && !hasVerificationKey) {
    return {
      ok: true,
      receipt,
      signed: true,
      signatureVerified: false,
      keyId: receipt.signature.keyId,
    };
  }

  if (typeof options.crypto.verifyEd25519 !== 'function') {
    return {
      ok: false,
      code: 'crypto-unavailable',
      message: 'ReceiptCrypto.verifyEd25519 is required to verify signed receipts',
    };
  }

  const resolvedKey = resolvePublicKey(receipt.signature.keyId, options);
  if (!resolvedKey.ok) {
    return { ok: false, code: 'unknown-key', message: resolvedKey.message };
  }

  let signatureBytes: Uint8Array;
  try {
    signatureBytes = decodeBase64Url(receipt.signature.value);
  } catch (error) {
    return {
      ok: false,
      code: 'invalid-signature',
      message: error instanceof Error ? error.message : String(error),
    };
  }

  let verified = false;
  try {
    verified = (await options.crypto.verifyEd25519(
      receiptSigningBytes(receipt.integrity.digest),
      signatureBytes,
      resolvedKey.key,
    )) === true;
  } catch (error) {
    return {
      ok: false,
      code: 'invalid-signature',
      message: `Ed25519 verification error: ${error instanceof Error ? error.message : String(error)}`,
    };
  }

  if (!verified) {
    return {
      ok: false,
      code: 'invalid-signature',
      message: `Ed25519 signature verification failed for keyId ${receipt.signature.keyId}`,
    };
  }

  return {
    ok: true,
    receipt,
    signed: true,
    signatureVerified: true,
    keyId: receipt.signature.keyId,
  };
}
