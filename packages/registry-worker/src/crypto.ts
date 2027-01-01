import {
  createWebCryptoReceiptCrypto,
  decodeBase64Url,
} from '@typicalday/owenbound/verification';
import type {
  ReceiptCrypto,
  RemoteReceiptTrustPolicy,
} from '@typicalday/owenbound/verification';
import type { RegistryWorkerEnv } from './cloudflare-types.ts';

const utf8Encoder = new TextEncoder();

export function createWorkerCrypto(): ReceiptCrypto {
  return createWebCryptoReceiptCrypto();
}

function decodeBase64Any(input: string): Uint8Array {
  const compact = input.replace(/\s+/gu, '');
  if (compact.length === 0) {
    throw new TypeError('Empty key material');
  }
  // Support standard base64 (with +/ and optional =) as well as unpadded base64url.
  if (/[+/=]/u.test(compact)) {
    const normalized = compact.replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '');
    return decodeBase64Url(normalized);
  }
  return decodeBase64Url(compact);
}

function extractSpkiDer(pemOrBase64: string): Uint8Array<ArrayBuffer> {
  if (typeof pemOrBase64 !== 'string' || pemOrBase64.trim().length === 0) {
    throw new TypeError('Ed25519 public key must be a non-empty SPKI PEM or base64 string');
  }
  const trimmed = pemOrBase64.trim();
  let body = trimmed;
  if (trimmed.includes('-----BEGIN PUBLIC KEY-----')) {
    const match = /-----BEGIN PUBLIC KEY-----([\s\S]+?)-----END PUBLIC KEY-----/u.exec(trimmed);
    if (!match?.[1]) {
      throw new TypeError('Malformed SPKI PEM public key');
    }
    body = match[1];
  }
  const decoded = decodeBase64Any(body);
  const copy = new Uint8Array(new ArrayBuffer(decoded.byteLength));
  copy.set(decoded);
  return copy;
}

export async function importEd25519PublicKey(pemOrBase64: string): Promise<CryptoKey> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this runtime');
  }
  const spkiDer = extractSpkiDer(pemOrBase64);
  return subtle.importKey('spki', spkiDer, { name: 'Ed25519' }, true, ['verify']);
}

export async function computeEd25519KeyId(publicKey: CryptoKey): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this runtime');
  }
  const spki = await subtle.exportKey('spki', publicKey);
  const hash = new Uint8Array(await subtle.digest('SHA-256', spki));
  let hex = '';
  for (let index = 0; index < hash.length; index++) {
    hex += hash[index]!.toString(16).padStart(2, '0');
  }
  return `ed25519:${hex.slice(0, 32)}`;
}

export async function parseTrustedPublicKeysJson(raw: string | undefined): Promise<Map<string, CryptoKey>> {
  const keys = new Map<string, CryptoKey>();
  if (raw === undefined || raw.trim().length === 0) {
    return keys;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch (error) {
    throw new TypeError(
      `TRUSTED_PUBLIC_KEYS_JSON is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new TypeError('TRUSTED_PUBLIC_KEYS_JSON must be a JSON object mapping keyId to SPKI public key');
  }
  for (const [keyId, pemOrBase64] of Object.entries(parsed as Record<string, unknown>)) {
    if (keyId.trim().length === 0) {
      throw new TypeError('TRUSTED_PUBLIC_KEYS_JSON contains an empty keyId');
    }
    if (typeof pemOrBase64 !== 'string') {
      throw new TypeError(`TRUSTED_PUBLIC_KEYS_JSON entry for ${keyId} must be a string`);
    }
    const cryptoKey = await importEd25519PublicKey(pemOrBase64);
    keys.set(keyId, cryptoKey);
  }
  return keys;
}

export interface ManifestTrustConfig {
  readonly requireSignature: boolean;
  readonly publicKeys?: ReadonlyMap<string, CryptoKey>;
}

export function resolveReceiptTrustPolicy(
  env: RegistryWorkerEnv,
  trustedKeys: ReadonlyMap<string, CryptoKey>,
): RemoteReceiptTrustPolicy {
  const allowUnsigned = env.ALLOW_UNSIGNED_RECEIPTS === 'true';
  if (allowUnsigned) {
    if (trustedKeys.size > 0) {
      throw new TypeError('Cannot combine ALLOW_UNSIGNED_RECEIPTS="true" with TRUSTED_PUBLIC_KEYS_JSON');
    }
    return { allowUnsigned: true };
  }
  if (trustedKeys.size === 0) {
    throw new TypeError(
      'TRUSTED_PUBLIC_KEYS_JSON must provide at least one Ed25519 verification key (or explicitly set ALLOW_UNSIGNED_RECEIPTS="true" for dev)',
    );
  }
  return { publicKeys: trustedKeys };
}

export function resolveManifestTrustPolicy(
  env: RegistryWorkerEnv,
  trustedKeys: ReadonlyMap<string, CryptoKey>,
): ManifestTrustConfig {
  const allowUnsigned = env.ALLOW_UNSIGNED_MANIFESTS === 'true';
  if (allowUnsigned) {
    if (trustedKeys.size > 0) {
      throw new TypeError('Cannot combine ALLOW_UNSIGNED_MANIFESTS="true" with TRUSTED_PUBLIC_KEYS_JSON');
    }
    return { requireSignature: false };
  }
  if (trustedKeys.size === 0) {
    throw new TypeError(
      'TRUSTED_PUBLIC_KEYS_JSON must provide at least one Ed25519 verification key (or explicitly set ALLOW_UNSIGNED_MANIFESTS="true" for dev)',
    );
  }
  return { requireSignature: true, publicKeys: trustedKeys };
}

/**
 * Constant-time UTF-8 string comparison for optional Bearer token authentication.
 */
export function constantTimeEqual(left: string, right: string): boolean {
  const leftBytes = utf8Encoder.encode(left);
  const rightBytes = utf8Encoder.encode(right);
  const maxLen = Math.max(leftBytes.byteLength, rightBytes.byteLength);
  let diff = leftBytes.byteLength ^ rightBytes.byteLength;
  for (let index = 0; index < maxLen; index++) {
    diff |= (leftBytes[index] ?? 0) ^ (rightBytes[index] ?? 0);
  }
  return diff === 0;
}
