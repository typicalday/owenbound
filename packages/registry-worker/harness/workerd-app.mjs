import registryWorker, { RegistryCatalogDO } from '../src/index.ts';

export { RegistryCatalogDO };

const objects = new Map();
let trustedPublicKeysJson = '';
let writeAuthToken = '';
const encoder = new TextEncoder();

const memoryBucket = {
  async head(key) {
    const value = objects.get(key);
    if (value === undefined) return null;
    return { size: encoder.encode(value).byteLength, etag: `"${value.length}"` };
  },
  async get(key) {
    const value = objects.get(key);
    if (value === undefined) return null;
    const bytes = encoder.encode(value);
    return {
      size: bytes.byteLength,
      body: new ReadableStream({
        start(controller) {
          controller.enqueue(bytes);
          controller.close();
        },
      }),
      async text() {
        return value;
      },
      async arrayBuffer() {
        return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
      },
    };
  },
  async put(key, value, options) {
    if (options?.onlyIf?.get('If-None-Match') === '*' && objects.has(key)) {
      return null;
    }
    objects.set(key, String(value));
    return { key };
  },
};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    // Test-only harness controls for exercising fail-closed R2 negative controls inside workerd.
    if (url.pathname === '/__test/config' && request.method === 'POST') {
      const cfg = await request.json();
      if (typeof cfg.trustedPublicKeysJson === 'string') {
        trustedPublicKeysJson = cfg.trustedPublicKeysJson;
      }
      if (typeof cfg.writeAuthToken === 'string') {
        writeAuthToken = cfg.writeAuthToken;
      }
      return new Response(JSON.stringify({ ok: true }), {
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url.pathname === '/__test/r2' && request.method === 'PUT') {
      const { key, value } = await request.json();
      const previous = objects.get(key) ?? null;
      objects.set(key, value);
      return new Response(JSON.stringify({ previous }), {
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url.pathname === '/__test/r2' && request.method === 'DELETE') {
      const { key } = await request.json();
      const previous = objects.get(key) ?? null;
      objects.delete(key);
      return new Response(JSON.stringify({ previous }), {
        headers: { 'content-type': 'application/json' },
      });
    }

    const wrappedEnv = {
      REGISTRY_BUCKET: memoryBucket,
      REGISTRY_CATALOG: env.REGISTRY_CATALOG,
      TRUSTED_PUBLIC_KEYS_JSON: trustedPublicKeysJson,
      ...(writeAuthToken ? { WRITE_AUTH_TOKEN: writeAuthToken } : {}),
    };
    return registryWorker.fetch(request, wrappedEnv, ctx);
  },
};
