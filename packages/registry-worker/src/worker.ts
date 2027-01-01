import {
  DEFAULT_R2_RECEIPT_MAX_BYTES,
  R2ReceiptStore,
  ReceiptConflictError,
  ReceiptIntegrityError,
  ReceiptTransportError,
  canonicalJson,
  normalizeReceiptKeyPrefix,
  normalizeRemoteReceiptTrustPolicy,
  trustPolicyVerifyOptions,
  verifyVerificationReceipt,
} from '@typicalday/owenbound/verification';
import type {
  ReceiptCrypto,
  Sha256Digest,
} from '@typicalday/owenbound/verification';
import type {
  DurableObjectStubLike,
  ExecutionContextLike,
  R2ObjectBodyLike,
  RegistryWorkerEnv,
} from './cloudflare-types.ts';
import type {
  CatalogManifestRow,
  CatalogReverseEdgesResponse,
} from './catalog-do.ts';
import {
  ReverseDepCycleError,
  isSha256Hex,
  manifestObjectKey,
  manifestsEquivalentForPut,
  resolveVerifiedReverseDeps,
  validateModuleId,
  validateModuleRevision,
  verifyModuleManifest,
} from './contracts.ts';
import type { ModuleManifestV1 } from './contracts.ts';
import {
  constantTimeEqual,
  createWorkerCrypto,
  parseTrustedPublicKeysJson,
  resolveManifestTrustPolicy,
  resolveReceiptTrustPolicy,
} from './crypto.ts';

const RECEIPT_SHARD_ROUTE = /^\/v1\/([0-9a-f]{2})\/([0-9a-f]{64})\.json$/u;
const RECEIPT_ALIAS_ROUTE = /^\/v1\/receipts\/([0-9a-f]{64})$/u;
const MANIFEST_ROUTE = /^\/v1\/manifests\/([0-9a-f]{64})$/u;
const DEFAULT_CATALOG_OBJECT_NAME = 'default';
const utf8Encoder = new TextEncoder();

class BodyTooLargeError extends Error {
  readonly maxBytes: number;
  constructor(maxBytes: number, message: string) {
    super(message);
    this.name = 'BodyTooLargeError';
    this.maxBytes = maxBytes;
  }
}

class InvalidUtf8Error extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidUtf8Error';
  }
}

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Readonly<Record<string, string>>,
): Response {
  const headers = new Headers({
    'content-type': 'application/json',
    'cache-control': 'private, no-store',
  });
  if (extraHeaders !== undefined) {
    for (const [name, value] of Object.entries(extraHeaders)) {
      headers.set(name, value);
    }
  }
  return new Response(`${canonicalJson(body)}\n`, { status, headers });
}

function parseMaxBodyBytes(raw: string | undefined): number {
  if (raw === undefined || raw.trim().length === 0) {
    return DEFAULT_R2_RECEIPT_MAX_BYTES;
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isInteger(parsed) || parsed <= 0 || String(parsed) !== raw.trim()) {
    throw new TypeError('MAX_BODY_BYTES must be a positive integer');
  }
  return parsed;
}

async function cancelStreamSafely(stream: ReadableStream<Uint8Array> | null | undefined): Promise<void> {
  try {
    await stream?.cancel();
  } catch {
    // Best-effort cancellation.
  }
}

async function readRequestTextBounded(request: Request, maxBytes: number): Promise<string> {
  const contentLength = request.headers.get('content-length');
  if (contentLength !== null) {
    const declared = Number.parseInt(contentLength.trim(), 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await cancelStreamSafely(request.body);
      throw new BodyTooLargeError(maxBytes, `Request body exceeds maximum size (${declared} > ${maxBytes} bytes)`);
    }
  }

  const decoder = new TextDecoder('utf-8', { fatal: true });
  if (request.body !== null && typeof request.body.getReader === 'function') {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value === undefined) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel();
          throw new BodyTooLargeError(maxBytes, `Request body stream exceeded maximum size (${maxBytes} bytes)`);
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    try {
      return decoder.decode(merged);
    } catch (error) {
      throw new InvalidUtf8Error(`Request body is not valid UTF-8: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  const buffer = await request.arrayBuffer();
  if (buffer.byteLength > maxBytes) {
    throw new BodyTooLargeError(maxBytes, `Request body exceeds maximum size (${buffer.byteLength} > ${maxBytes} bytes)`);
  }
  try {
    return decoder.decode(new Uint8Array(buffer));
  } catch (error) {
    throw new InvalidUtf8Error(`Request body is not valid UTF-8: ${error instanceof Error ? error.message : String(error)}`);
  }
}

async function readR2ObjectTextBounded(
  object: R2ObjectBodyLike,
  maxBytes: number,
  key: string,
): Promise<string> {
  if (typeof object.size === 'number' && object.size > maxBytes) {
    await cancelStreamSafely(object.body);
    throw new BodyTooLargeError(maxBytes, `R2 object ${key} exceeds maxBytes (${object.size} > ${maxBytes})`);
  }

  const decoder = new TextDecoder('utf-8', { fatal: true });
  if (object.body !== null && object.body !== undefined && typeof object.body.getReader === 'function') {
    const reader = object.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value === undefined) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel();
          throw new BodyTooLargeError(maxBytes, `R2 object stream ${key} exceeded maxBytes (${maxBytes})`);
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    try {
      return decoder.decode(merged);
    } catch (error) {
      throw new InvalidUtf8Error(`R2 object ${key} is not valid UTF-8: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  if (typeof object.arrayBuffer === 'function') {
    const buffer = await object.arrayBuffer();
    if (buffer.byteLength > maxBytes) {
      throw new BodyTooLargeError(maxBytes, `R2 object ${key} exceeds maxBytes (${buffer.byteLength} > ${maxBytes})`);
    }
    try {
      return decoder.decode(new Uint8Array(buffer));
    } catch (error) {
      throw new InvalidUtf8Error(`R2 object ${key} is not valid UTF-8: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  if (typeof object.text === 'function') {
    const text = await object.text();
    const byteLength = utf8Encoder.encode(text).byteLength;
    if (byteLength > maxBytes) {
      throw new BodyTooLargeError(maxBytes, `R2 object ${key} exceeds maxBytes (${byteLength} > ${maxBytes})`);
    }
    return text;
  }

  throw new Error(`R2 object ${key} has no readable body`);
}

function checkWriteAuthorization(request: Request, env: RegistryWorkerEnv): Response | null {
  const expectedToken = env.WRITE_AUTH_TOKEN;
  if (expectedToken === undefined || expectedToken.length === 0) {
    return null;
  }
  const authHeader = request.headers.get('authorization');
  if (authHeader === null || !authHeader.startsWith('Bearer ')) {
    return jsonResponse(
      { error: 'UNAUTHORIZED', message: 'Missing or malformed Bearer authorization header' },
      401,
      { 'www-authenticate': 'Bearer realm="owenbound-registry"' },
    );
  }
  const supplied = authHeader.slice('Bearer '.length);
  if (!constantTimeEqual(supplied, expectedToken)) {
    return jsonResponse(
      { error: 'UNAUTHORIZED', message: 'Invalid Bearer authorization token' },
      401,
      { 'www-authenticate': 'Bearer realm="owenbound-registry"' },
    );
  }
  return null;
}

function getCatalogStub(env: RegistryWorkerEnv): DurableObjectStubLike {
  const objectName = env.CATALOG_OBJECT_NAME && env.CATALOG_OBJECT_NAME.trim().length > 0
    ? env.CATALOG_OBJECT_NAME.trim()
    : DEFAULT_CATALOG_OBJECT_NAME;
  const id = env.REGISTRY_CATALOG.idFromName(objectName);
  return env.REGISTRY_CATALOG.get(id);
}

function parseOptionalExpectedEpoch(request: Request, url: URL): { readonly ok: true; readonly value?: number } | { readonly ok: false; readonly response: Response } {
  const headerValue = request.headers.get('x-catalog-expected-epoch');
  const queryValue = url.searchParams.get('expectedEpoch');
  if (headerValue !== null && queryValue !== null && headerValue.trim() !== queryValue.trim()) {
    return {
      ok: false,
      response: jsonResponse({
        error: 'INVALID_REQUEST',
        message: 'Conflicting X-Catalog-Expected-Epoch header and expectedEpoch query parameter',
      }, 400),
    };
  }
  const raw = headerValue ?? queryValue;
  if (raw === null || raw.trim().length === 0) {
    return { ok: true };
  }
  const trimmed = raw.trim();
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isInteger(parsed) || parsed < 0 || String(parsed) !== trimmed) {
    return {
      ok: false,
      response: jsonResponse({
        error: 'INVALID_REQUEST',
        message: 'expectedEpoch must be a non-negative integer',
      }, 400),
    };
  }
  return { ok: true, value: parsed };
}

function verificationStatusForCode(code: string): number {
  if (code === 'missing-signature' || code === 'unknown-key' || code === 'invalid-signature') {
    return 403;
  }
  if (code === 'crypto-unavailable') {
    return 500;
  }
  return 400;
}

async function handleReceiptRequest(
  request: Request,
  identityHex: string,
  env: RegistryWorkerEnv,
  crypto: ReceiptCrypto,
  trustedKeys: ReadonlyMap<string, CryptoKey>,
  maxBytes: number,
  prefix: string,
): Promise<Response> {
  const digest = `sha256:${identityHex}` as Sha256Digest;
  const trust = resolveReceiptTrustPolicy(env, trustedKeys);
  const normalizedTrust = normalizeRemoteReceiptTrustPolicy(trust, crypto);
  const receiptStore = new R2ReceiptStore({
    bucket: env.REGISTRY_BUCKET,
    crypto,
    trust,
    prefix,
    maxBytes,
  });

  if (request.method === 'HEAD') {
    try {
      const exists = await receiptStore.has(digest);
      if (!exists) {
        return new Response(null, { status: 404, headers: { 'cache-control': 'private, no-store' } });
      }
      return new Response(null, {
        status: 200,
        headers: {
          'cache-control': 'private, no-store',
          'x-owenbound-identity-digest': digest,
        },
      });
    } catch (error) {
      return jsonResponse({
        error: 'STORAGE_ERROR',
        message: error instanceof Error ? error.message : String(error),
      }, 502);
    }
  }

  if (request.method === 'GET') {
    try {
      const receipt = await receiptStore.get(digest);
      if (receipt === null) {
        return jsonResponse({ error: 'NOT_FOUND', message: `No receipt found for ${digest}` }, 404);
      }
      return jsonResponse(receipt, 200, { 'x-owenbound-identity-digest': digest });
    } catch (error) {
      if (error instanceof ReceiptIntegrityError) {
        return jsonResponse({
          error: 'RECEIPT_INTEGRITY_ERROR',
          code: error.code,
          message: error.message,
        }, 502);
      }
      if (error instanceof ReceiptTransportError) {
        return jsonResponse({
          error: 'STORAGE_ERROR',
          code: error.code,
          message: error.message,
        }, 502);
      }
      return jsonResponse({
        error: 'INTERNAL_ERROR',
        message: error instanceof Error ? error.message : String(error),
      }, 500);
    }
  }

  if (request.method === 'PUT') {
    const authFailure = checkWriteAuthorization(request, env);
    if (authFailure !== null) return authFailure;

    let rawText: string;
    try {
      rawText = await readRequestTextBounded(request, maxBytes);
    } catch (error) {
      if (error instanceof BodyTooLargeError) {
        return jsonResponse({ error: 'PAYLOAD_TOO_LARGE', message: error.message }, 413);
      }
      return jsonResponse({
        error: 'INVALID_BODY',
        message: error instanceof Error ? error.message : String(error),
      }, 400);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText) as unknown;
    } catch (error) {
      return jsonResponse({
        error: 'INVALID_JSON',
        message: `Malformed receipt JSON: ${error instanceof Error ? error.message : String(error)}`,
      }, 400);
    }

    const verified = await verifyVerificationReceipt(parsed, {
      ...trustPolicyVerifyOptions(normalizedTrust),
      crypto,
      expectedIdentityDigest: digest,
    });
    if (!verified.ok) {
      return jsonResponse({
        error: 'RECEIPT_VERIFICATION_FAILED',
        code: verified.code,
        message: verified.message,
      }, verificationStatusForCode(verified.code));
    }

    try {
      const result = await receiptStore.put(verified.receipt);
      const status = result.status === 'written' ? 201 : 200;
      return jsonResponse(result, status, { 'x-owenbound-identity-digest': digest });
    } catch (error) {
      if (error instanceof ReceiptConflictError) {
        return jsonResponse({
          error: 'RECEIPT_CONFLICT',
          identityDigest: digest,
          message: error.message,
        }, 409);
      }
      if (error instanceof ReceiptIntegrityError) {
        return jsonResponse({
          error: 'RECEIPT_VERIFICATION_FAILED',
          code: error.code,
          message: error.message,
        }, verificationStatusForCode(error.code));
      }
      return jsonResponse({
        error: 'STORAGE_ERROR',
        message: error instanceof Error ? error.message : String(error),
      }, 502);
    }
  }

  return jsonResponse({ error: 'METHOD_NOT_ALLOWED', message: 'Use GET, HEAD, or PUT' }, 405, {
    allow: 'GET, HEAD, PUT',
  });
}

async function loadAndVerifyManifestBlob(
  env: RegistryWorkerEnv,
  crypto: ReceiptCrypto,
  manifestDigest: Sha256Digest,
  trustedKeys: ReadonlyMap<string, CryptoKey>,
  maxBytes: number,
  prefix: string,
): Promise<
  | { readonly status: 'ok'; readonly manifest: ModuleManifestV1; readonly r2Key: string }
  | { readonly status: 'missing'; readonly r2Key: string }
  | { readonly status: 'invalid'; readonly code: string; readonly message: string; readonly r2Key: string }
> {
  const r2Key = manifestObjectKey(manifestDigest, prefix);
  let object: R2ObjectBodyLike | null;
  try {
    object = await env.REGISTRY_BUCKET.get(r2Key);
  } catch (error) {
    return {
      status: 'invalid',
      code: 'storage-error',
      message: `R2 GET failed for ${r2Key}: ${error instanceof Error ? error.message : String(error)}`,
      r2Key,
    };
  }
  if (object === null) {
    return { status: 'missing', r2Key };
  }

  let text: string;
  try {
    text = await readR2ObjectTextBounded(object, maxBytes, r2Key);
  } catch (error) {
    return {
      status: 'invalid',
      code: error instanceof BodyTooLargeError ? 'response-too-large' : 'corrupt-utf8',
      message: error instanceof Error ? error.message : String(error),
      r2Key,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (error) {
    return {
      status: 'invalid',
      code: 'corrupt-json',
      message: `Malformed manifest JSON at ${r2Key}: ${error instanceof Error ? error.message : String(error)}`,
      r2Key,
    };
  }

  const trust = resolveManifestTrustPolicy(env, trustedKeys);
  const verified = await verifyModuleManifest(parsed, {
    crypto,
    expectedDigest: manifestDigest,
    requireSignature: trust.requireSignature,
    ...(trust.publicKeys !== undefined ? { publicKeys: trust.publicKeys } : {}),
  });
  if (!verified.ok) {
    return { status: 'invalid', code: verified.code, message: verified.message, r2Key };
  }
  return { status: 'ok', manifest: verified.manifest, r2Key };
}

async function handleManifestRequest(
  request: Request,
  url: URL,
  manifestHex: string,
  env: RegistryWorkerEnv,
  crypto: ReceiptCrypto,
  trustedKeys: ReadonlyMap<string, CryptoKey>,
  maxBytes: number,
  prefix: string,
): Promise<Response> {
  const digest = `sha256:${manifestHex}` as Sha256Digest;
  const manifestTrust = resolveManifestTrustPolicy(env, trustedKeys);

  if (request.method === 'GET') {
    const loaded = await loadAndVerifyManifestBlob(env, crypto, digest, trustedKeys, maxBytes, prefix);
    if (loaded.status === 'missing') {
      return jsonResponse({ error: 'NOT_FOUND', message: `No manifest found for ${digest}` }, 404);
    }
    if (loaded.status === 'invalid') {
      return jsonResponse({
        error: 'MANIFEST_INTEGRITY_ERROR',
        code: loaded.code,
        message: loaded.message,
      }, 502);
    }
    return jsonResponse(loaded.manifest, 200, { 'x-owenbound-manifest-digest': digest });
  }

  if (request.method === 'PUT') {
    const authFailure = checkWriteAuthorization(request, env);
    if (authFailure !== null) return authFailure;

    const epochCheck = parseOptionalExpectedEpoch(request, url);
    if (!epochCheck.ok) return epochCheck.response;

    let rawText: string;
    try {
      rawText = await readRequestTextBounded(request, maxBytes);
    } catch (error) {
      if (error instanceof BodyTooLargeError) {
        return jsonResponse({ error: 'PAYLOAD_TOO_LARGE', message: error.message }, 413);
      }
      return jsonResponse({
        error: 'INVALID_BODY',
        message: error instanceof Error ? error.message : String(error),
      }, 400);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText) as unknown;
    } catch (error) {
      return jsonResponse({
        error: 'INVALID_JSON',
        message: `Malformed manifest JSON: ${error instanceof Error ? error.message : String(error)}`,
      }, 400);
    }

    const verified = await verifyModuleManifest(parsed, {
      crypto,
      expectedDigest: digest,
      requireSignature: manifestTrust.requireSignature,
      ...(manifestTrust.publicKeys !== undefined ? { publicKeys: manifestTrust.publicKeys } : {}),
    });
    if (!verified.ok) {
      return jsonResponse({
        error: 'MANIFEST_VERIFICATION_FAILED',
        code: verified.code,
        message: verified.message,
      }, verificationStatusForCode(verified.code));
    }

    const clean = verified.manifest;
    const r2Key = manifestObjectKey(digest, prefix);

    // Split-plane write-ahead invariant: store immutable R2 manifest blob BEFORE committing catalog pointer.
    let saved: object | null;
    try {
      saved = await env.REGISTRY_BUCKET.put(r2Key, `${canonicalJson(clean)}\n`, {
        onlyIf: new Headers({ 'If-None-Match': '*' }),
        httpMetadata: {
          contentType: 'application/json',
          cacheControl: 'private, no-store',
        },
      });
    } catch (error) {
      return jsonResponse({
        error: 'STORAGE_ERROR',
        message: `R2 manifest PUT failed for ${r2Key}: ${error instanceof Error ? error.message : String(error)}`,
      }, 502);
    }

    if (saved === null) {
      const existing = await loadAndVerifyManifestBlob(env, crypto, digest, trustedKeys, maxBytes, prefix);
      if (existing.status !== 'ok' || !manifestsEquivalentForPut(existing.manifest, clean)) {
        return jsonResponse({
          error: 'MANIFEST_CONFLICT',
          manifestDigest: digest,
          message: `Existing immutable R2 manifest at ${r2Key} differs or failed verification and will not be overwritten`,
        }, 409);
      }
    }

    const stub = getCatalogStub(env);
    let doResponse: Response;
    try {
      doResponse = await stub.fetch('https://catalog.internal/internal/catalog/manifests', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          moduleId: clean.moduleId,
          moduleRevision: clean.moduleRevision,
          kind: clean.kind,
          ...(clean.workflowId !== undefined ? { workflowId: clean.workflowId } : {}),
          manifestDigest: digest,
          r2Key,
          dependencies: clean.dependencies,
          ...(epochCheck.value !== undefined ? { expectedEpoch: epochCheck.value } : {}),
        }),
      });
    } catch (error) {
      return jsonResponse({
        error: 'CATALOG_ERROR',
        message: `Catalog commit failed: ${error instanceof Error ? error.message : String(error)}`,
      }, 502);
    }

    let doPayload: Record<string, unknown>;
    try {
      doPayload = (await doResponse.json()) as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: 'CATALOG_ERROR', message: 'Invalid JSON returned by RegistryCatalogDO' }, 502);
    }

    if (doResponse.status === 409) {
      return jsonResponse(doPayload, 409);
    }
    if (doResponse.status !== 200 && doResponse.status !== 201) {
      return jsonResponse(doPayload, doResponse.status >= 400 ? doResponse.status : 502);
    }

    const catalogEpoch = Number(doPayload['epoch']);
    return jsonResponse(
      {
        status: doPayload['status'] === 'existing' ? 'existing' : 'written',
        manifestDigest: digest,
        moduleId: clean.moduleId,
        moduleRevision: clean.moduleRevision,
        catalogEpoch,
        r2Key,
      },
      doResponse.status,
      {
        'x-owenbound-manifest-digest': digest,
        'x-owenbound-catalog-epoch': String(catalogEpoch),
      },
    );
  }

  return jsonResponse({ error: 'METHOD_NOT_ALLOWED', message: 'Use GET or PUT' }, 405, {
    allow: 'GET, PUT',
  });
}

function manifestMatchesCatalogRow(manifest: ModuleManifestV1, row: CatalogManifestRow): boolean {
  return (
    manifest.integrity.digest === row.manifestDigest &&
    manifest.moduleId === row.moduleId &&
    manifest.moduleRevision === row.moduleRevision &&
    manifest.kind === row.kind &&
    manifest.workflowId === row.workflowId
  );
}

async function handleReverseDepsRequest(
  request: Request,
  url: URL,
  env: RegistryWorkerEnv,
  crypto: ReceiptCrypto,
  trustedKeys: ReadonlyMap<string, CryptoKey>,
  maxBytes: number,
  prefix: string,
): Promise<Response> {
  if (request.method !== 'GET') {
    return jsonResponse({ error: 'METHOD_NOT_ALLOWED', message: 'Use GET' }, 405, { allow: 'GET' });
  }

  let moduleId: string;
  let moduleRevision: string | undefined;
  try {
    moduleId = validateModuleId(url.searchParams.get('moduleId'), 'moduleId');
    const rawRev = url.searchParams.get('moduleRevision');
    if (rawRev !== null && rawRev !== '') {
      moduleRevision = validateModuleRevision(rawRev, 'moduleRevision');
    }
  } catch (error) {
    return jsonResponse({
      error: 'INVALID_QUERY',
      message: error instanceof Error ? error.message : String(error),
    }, 400);
  }

  // Ensure trust policy is valid before serving query (fail closed if misconfigured).
  resolveManifestTrustPolicy(env, trustedKeys);

  const queryParams = new URLSearchParams({ moduleId });
  if (moduleRevision !== undefined) {
    queryParams.set('moduleRevision', moduleRevision);
  }

  const stub = getCatalogStub(env);
  let doResponse: Response;
  try {
    doResponse = await stub.fetch(
      `https://catalog.internal/internal/catalog/reverse-edges?${queryParams.toString()}`,
      { method: 'GET' },
    );
  } catch (error) {
    return jsonResponse({
      error: 'CATALOG_ERROR',
      message: `Catalog reverse-edges query failed: ${error instanceof Error ? error.message : String(error)}`,
    }, 502);
  }

  let doBody: unknown;
  try {
    doBody = await doResponse.json();
  } catch {
    return jsonResponse({ error: 'CATALOG_ERROR', message: 'Invalid JSON returned by RegistryCatalogDO' }, 502);
  }

  if (doResponse.status === 409) {
    return jsonResponse(doBody, 409);
  }
  if (doResponse.status !== 200) {
    return jsonResponse(
      typeof doBody === 'object' && doBody !== null
        ? doBody
        : { error: 'CATALOG_ERROR', message: `Catalog returned HTTP ${doResponse.status}` },
      doResponse.status >= 400 ? doResponse.status : 502,
    );
  }

  const catalogData = doBody as CatalogReverseEdgesResponse;
  const verifiedByDigest = new Map<Sha256Digest, ModuleManifestV1>();

  // Split-plane fail-closed verification: every catalog-referenced R2 manifest blob MUST exist,
  // pass RFC 8785 SHA-256 + Ed25519 signature verification, and match the catalog index row.
  for (const row of catalogData.manifests) {
    const expectedR2Key = manifestObjectKey(row.manifestDigest, prefix);
    if (row.r2Key !== expectedR2Key) {
      return jsonResponse({
        error: 'STALE_CATALOG_INDEX',
        message: `Catalog R2 key ${row.r2Key} does not match expected canonical key ${expectedR2Key}`,
        manifestDigest: row.manifestDigest,
      }, 502);
    }

    const loaded = await loadAndVerifyManifestBlob(env, crypto, row.manifestDigest, trustedKeys, maxBytes, prefix);
    if (loaded.status === 'missing') {
      return jsonResponse({
        error: 'MISSING_MANIFEST_BLOB',
        message: `Catalog references missing R2 manifest blob ${loaded.r2Key}`,
        manifestDigest: row.manifestDigest,
      }, 502);
    }
    if (loaded.status === 'invalid') {
      return jsonResponse({
        error: 'UNVERIFIED_MANIFEST_BLOB',
        code: loaded.code,
        message: `Catalog references tampered or unverified R2 manifest blob ${loaded.r2Key}: ${loaded.message}`,
        manifestDigest: row.manifestDigest,
      }, 502);
    }
    if (!manifestMatchesCatalogRow(loaded.manifest, row)) {
      return jsonResponse({
        error: 'STALE_CATALOG_INDEX',
        message: `Verified R2 manifest ${row.manifestDigest} does not match catalog metadata for ${row.moduleId}@${row.moduleRevision}`,
        manifestDigest: row.manifestDigest,
      }, 502);
    }
    verifiedByDigest.set(row.manifestDigest, loaded.manifest);
  }

  // Cross-check every traversed reverse_edges row against the verified consumer manifest's dependencies.
  for (const edge of catalogData.edges) {
    const consumer = verifiedByDigest.get(edge.consumerManifestDigest);
    if (consumer === undefined) {
      return jsonResponse({
        error: 'STALE_CATALOG_INDEX',
        message: `Reverse edge references unverified consumer manifest ${edge.consumerManifestDigest}`,
      }, 502);
    }
    const edgeDeclared = consumer.dependencies.some(
      (dep) =>
        dep.moduleId === edge.depModuleId &&
        dep.moduleRevision === edge.depModuleRevision &&
        dep.role === edge.depRole &&
        dep.targetId === edge.depTargetId &&
        dep.contractDigest === edge.contractDigest,
    );
    if (!edgeDeclared) {
      return jsonResponse({
        error: 'STALE_REVERSE_EDGE',
        message: `Catalog reverse edge ${edge.depModuleId}@${edge.depModuleRevision} -> ${edge.consumerModuleId}@${edge.consumerModuleRevision} is not declared in verified manifest ${edge.consumerManifestDigest}`,
      }, 502);
    }
  }

  try {
    const result = resolveVerifiedReverseDeps(
      { moduleId, ...(moduleRevision !== undefined ? { moduleRevision } : {}) },
      catalogData.catalogEpoch,
      [...verifiedByDigest.values()],
    );
    return jsonResponse(result, 200, {
      'x-owenbound-catalog-epoch': String(result.catalogEpoch),
    });
  } catch (error) {
    if (error instanceof ReverseDepCycleError) {
      return jsonResponse({
        error: 'DEPENDENCY_CYCLE',
        message: error.message,
        cycle: error.cycle,
        catalogEpoch: catalogData.catalogEpoch,
      }, 409);
    }
    return jsonResponse({
      error: 'INTERNAL_ERROR',
      message: error instanceof Error ? error.message : String(error),
    }, 500);
  }
}

export interface RegistryWorkerHandler {
  fetch(request: Request, env: RegistryWorkerEnv, ctx?: ExecutionContextLike): Promise<Response>;
}

export function createRegistryWorkerHandler(): RegistryWorkerHandler {
  return {
    async fetch(request: Request, env: RegistryWorkerEnv, _ctx?: ExecutionContextLike): Promise<Response> {
      const url = new URL(request.url);
      const { pathname } = url;

      if (pathname === '/healthz') {
        if (request.method !== 'GET') {
          return jsonResponse({ error: 'METHOD_NOT_ALLOWED', message: 'Use GET' }, 405, { allow: 'GET' });
        }
        return jsonResponse({ ok: true, service: 'owenbound-registry-worker' }, 200);
      }

      let maxBytes: number;
      let prefix: string;
      let trustedKeys: Map<string, CryptoKey>;
      let crypto: ReceiptCrypto;
      try {
        maxBytes = parseMaxBodyBytes(env.MAX_BODY_BYTES);
        prefix = normalizeReceiptKeyPrefix(env.RECEIPT_KEY_PREFIX);
        trustedKeys = await parseTrustedPublicKeysJson(env.TRUSTED_PUBLIC_KEYS_JSON);
        crypto = createWorkerCrypto();
      } catch (error) {
        return jsonResponse({
          error: 'MISCONFIGURED_WORKER',
          message: error instanceof Error ? error.message : String(error),
        }, 500);
      }

      if (pathname === '/v1/catalog/epoch') {
        if (request.method !== 'GET') {
          return jsonResponse({ error: 'METHOD_NOT_ALLOWED', message: 'Use GET' }, 405, { allow: 'GET' });
        }
        const stub = getCatalogStub(env);
        return stub.fetch('https://catalog.internal/internal/catalog/epoch', { method: 'GET' });
      }

      const shardMatch = RECEIPT_SHARD_ROUTE.exec(pathname);
      if (shardMatch) {
        const shard = shardMatch[1]!;
        const hex = shardMatch[2]!;
        if (shard !== hex.slice(0, 2)) {
          return jsonResponse({
            error: 'INVALID_SHARD_PREFIX',
            message: `Shard prefix ${shard} does not match receipt digest prefix ${hex.slice(0, 2)}`,
          }, 400);
        }
        try {
          return await handleReceiptRequest(request, hex, env, crypto, trustedKeys, maxBytes, prefix);
        } catch (error) {
          return jsonResponse({
            error: 'MISCONFIGURED_WORKER',
            message: error instanceof Error ? error.message : String(error),
          }, 500);
        }
      }

      const aliasMatch = RECEIPT_ALIAS_ROUTE.exec(pathname);
      if (aliasMatch) {
        const hex = aliasMatch[1]!;
        try {
          return await handleReceiptRequest(request, hex, env, crypto, trustedKeys, maxBytes, prefix);
        } catch (error) {
          return jsonResponse({
            error: 'MISCONFIGURED_WORKER',
            message: error instanceof Error ? error.message : String(error),
          }, 500);
        }
      }

      const manifestMatch = MANIFEST_ROUTE.exec(pathname);
      if (manifestMatch) {
        const hex = manifestMatch[1]!;
        if (!isSha256Hex(hex)) {
          return jsonResponse({ error: 'INVALID_DIGEST', message: 'Expected 64-character lowercase SHA-256 hex' }, 400);
        }
        try {
          return await handleManifestRequest(request, url, hex, env, crypto, trustedKeys, maxBytes, prefix);
        } catch (error) {
          return jsonResponse({
            error: 'MISCONFIGURED_WORKER',
            message: error instanceof Error ? error.message : String(error),
          }, 500);
        }
      }

      if (pathname === '/v1/reverse-deps') {
        try {
          return await handleReverseDepsRequest(request, url, env, crypto, trustedKeys, maxBytes, prefix);
        } catch (error) {
          return jsonResponse({
            error: 'MISCONFIGURED_WORKER',
            message: error instanceof Error ? error.message : String(error),
          }, 500);
        }
      }

      return jsonResponse({ error: 'NOT_FOUND', message: `Unknown route: ${pathname}` }, 404);
    },
  };
}
