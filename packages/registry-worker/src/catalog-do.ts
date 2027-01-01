import { assertSha256Digest } from '@typicalday/owenbound/verification';
import type { Sha256Digest } from '@typicalday/owenbound/verification';
import type {
  DurableObjectStateLike,
  RegistryWorkerEnv,
  SqlStorageLike,
} from './cloudflare-types.ts';
import {
  compareCodeUnits,
  moduleCoordinateKey,
  validateModuleId,
  validateModuleRevision,
} from './contracts.ts';
import type {
  ModuleDependencyRole,
  ModuleManifestDependencyV1,
  ModuleManifestKind,
} from './contracts.ts';

export interface CatalogCommitRequest {
  readonly moduleId: string;
  readonly moduleRevision: string;
  readonly kind: ModuleManifestKind;
  readonly workflowId?: string;
  readonly manifestDigest: Sha256Digest;
  readonly r2Key: string;
  readonly dependencies: readonly ModuleManifestDependencyV1[];
  readonly expectedEpoch?: number;
}

export interface CatalogManifestRow {
  readonly moduleId: string;
  readonly moduleRevision: string;
  readonly kind: ModuleManifestKind;
  readonly workflowId?: string;
  readonly manifestDigest: Sha256Digest;
  readonly r2Key: string;
  readonly publishedEpoch: number;
}

export interface CatalogReverseEdgeRow {
  readonly depModuleId: string;
  readonly depModuleRevision: string;
  readonly depRole: ModuleDependencyRole;
  readonly depTargetId: string;
  readonly contractDigest?: Sha256Digest;
  readonly consumerModuleId: string;
  readonly consumerModuleRevision: string;
  readonly consumerManifestDigest: Sha256Digest;
}

export interface CatalogReverseEdgesResponse {
  readonly catalogEpoch: number;
  readonly manifests: readonly CatalogManifestRow[];
  readonly edges: readonly CatalogReverseEdgeRow[];
}

const MAX_TRAVERSAL_NODES = 4096;

interface SqlEpochRow extends Record<string, unknown> {
  readonly epoch: number;
}

interface SqlManifestRow extends Record<string, unknown> {
  readonly module_id: string;
  readonly module_revision: string;
  readonly kind: string;
  readonly workflow_id: string | null;
  readonly manifest_digest: string;
  readonly r2_key: string;
  readonly published_epoch: number;
}

interface SqlReverseEdgeRow extends Record<string, unknown> {
  readonly dep_module_id: string;
  readonly dep_module_revision: string;
  readonly dep_role: string;
  readonly dep_target_id: string;
  readonly contract_digest: string | null;
  readonly consumer_module_id: string;
  readonly consumer_module_revision: string;
  readonly consumer_manifest_digest: string;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'private, no-store',
    },
  });
}

function toManifestRow(row: SqlManifestRow): CatalogManifestRow {
  return {
    moduleId: row.module_id,
    moduleRevision: row.module_revision,
    kind: row.kind as ModuleManifestKind,
    ...(row.workflow_id !== null ? { workflowId: row.workflow_id } : {}),
    manifestDigest: row.manifest_digest as Sha256Digest,
    r2Key: row.r2_key,
    publishedEpoch: Number(row.published_epoch),
  };
}

function toReverseEdgeRow(row: SqlReverseEdgeRow): CatalogReverseEdgeRow {
  return {
    depModuleId: row.dep_module_id,
    depModuleRevision: row.dep_module_revision,
    depRole: row.dep_role as ModuleDependencyRole,
    depTargetId: row.dep_target_id,
    ...(row.contract_digest !== null ? { contractDigest: row.contract_digest as Sha256Digest } : {}),
    consumerModuleId: row.consumer_module_id,
    consumerModuleRevision: row.consumer_module_revision,
    consumerManifestDigest: row.consumer_manifest_digest as Sha256Digest,
  };
}

function readCurrentEpoch(sql: SqlStorageLike): number {
  const rows = sql.exec<SqlEpochRow>('SELECT epoch FROM catalog_meta WHERE id = 1').toArray();
  const row = rows[0];
  if (!row || typeof row.epoch !== 'number' || !Number.isInteger(row.epoch) || row.epoch < 0) {
    throw new Error('catalog_meta epoch row is missing or invalid');
  }
  return row.epoch;
}

function initCatalogSchema(sql: SqlStorageLike): void {
  sql.exec(`
    CREATE TABLE IF NOT EXISTS catalog_meta (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      epoch INTEGER NOT NULL
    )
  `);
  sql.exec('INSERT OR IGNORE INTO catalog_meta (id, epoch) VALUES (1, 0)');
  sql.exec(`
    CREATE TABLE IF NOT EXISTS manifests (
      module_id TEXT NOT NULL,
      module_revision TEXT NOT NULL,
      kind TEXT NOT NULL,
      workflow_id TEXT,
      manifest_digest TEXT NOT NULL,
      r2_key TEXT NOT NULL,
      published_epoch INTEGER NOT NULL,
      PRIMARY KEY (module_id, module_revision)
    )
  `);
  sql.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_manifests_digest ON manifests (manifest_digest)');
  sql.exec(`
    CREATE TABLE IF NOT EXISTS reverse_edges (
      dep_module_id TEXT NOT NULL,
      dep_module_revision TEXT NOT NULL,
      dep_role TEXT NOT NULL,
      dep_target_id TEXT NOT NULL,
      contract_digest TEXT,
      consumer_module_id TEXT NOT NULL,
      consumer_module_revision TEXT NOT NULL,
      consumer_manifest_digest TEXT NOT NULL,
      PRIMARY KEY (
        dep_module_id,
        dep_module_revision,
        dep_role,
        dep_target_id,
        consumer_module_id,
        consumer_module_revision
      )
    )
  `);
  sql.exec('CREATE INDEX IF NOT EXISTS idx_reverse_edges_dep ON reverse_edges (dep_module_id, dep_module_revision)');
  sql.exec('CREATE INDEX IF NOT EXISTS idx_reverse_edges_dep_id ON reverse_edges (dep_module_id)');
}

/**
 * SQLite-backed Durable Object maintaining Owenbound's mutable catalog plane:
 * - `catalog_meta`: monotonic compare-and-swap epoch
 * - `manifests`: write-once `(module_id, module_revision)` -> immutable R2 manifest pointer
 * - `reverse_edges`: dependency reverse-index for deterministic reverse-dep queries
 */
export class RegistryCatalogDO {
  readonly #state: DurableObjectStateLike;
  #schemaReady = false;

  constructor(state: DurableObjectStateLike, _env?: RegistryWorkerEnv) {
    if (state === null || typeof state !== 'object' || typeof state.storage?.sql?.exec !== 'function') {
      throw new TypeError('RegistryCatalogDO requires state.storage.sql.exec()');
    }
    this.#state = state;
  }

  #ensureSchema(): SqlStorageLike {
    const sql = this.#state.storage.sql;
    if (!this.#schemaReady) {
      initCatalogSchema(sql);
      this.#schemaReady = true;
    }
    return sql;
  }

  #runAtomic<T>(fn: (sql: SqlStorageLike) => T): T {
    const sql = this.#ensureSchema();
    if (typeof this.#state.storage.transactionSync === 'function') {
      return this.#state.storage.transactionSync(() => fn(sql));
    }
    return fn(sql);
  }

  #handleCommitManifest(body: CatalogCommitRequest): Response {
    let moduleId: string;
    let moduleRevision: string;
    let manifestDigest: Sha256Digest;
    try {
      moduleId = validateModuleId(body.moduleId, 'moduleId');
      moduleRevision = validateModuleRevision(body.moduleRevision, 'moduleRevision');
      manifestDigest = assertSha256Digest(body.manifestDigest, 'manifestDigest');
      if (body.kind !== 'workflow' && body.kind !== 'module') {
        throw new TypeError('kind must be workflow or module');
      }
      if (body.kind === 'workflow') {
        validateModuleId(body.workflowId, 'workflowId');
      } else if (body.workflowId !== undefined) {
        throw new TypeError('workflowId is only permitted for kind=workflow');
      }
      if (typeof body.r2Key !== 'string' || body.r2Key.trim().length === 0) {
        throw new TypeError('r2Key must be a non-empty string');
      }
      if (!Array.isArray(body.dependencies)) {
        throw new TypeError('dependencies must be an array');
      }
      if (body.expectedEpoch !== undefined) {
        if (typeof body.expectedEpoch !== 'number' || !Number.isInteger(body.expectedEpoch) || body.expectedEpoch < 0) {
          throw new TypeError('expectedEpoch must be a non-negative integer');
        }
      }
    } catch (error) {
      return jsonResponse({
        error: 'INVALID_REQUEST',
        message: error instanceof Error ? error.message : String(error),
      }, 400);
    }

    const result = this.#runAtomic((sql) => {
      const currentEpoch = readCurrentEpoch(sql);

      const byCoord = sql.exec<SqlManifestRow>(
        'SELECT module_id, module_revision, kind, workflow_id, manifest_digest, r2_key, published_epoch FROM manifests WHERE module_id = ? AND module_revision = ?',
        moduleId,
        moduleRevision,
      ).toArray()[0];

      if (byCoord !== undefined) {
        const sameRecord =
          byCoord.manifest_digest === manifestDigest &&
          byCoord.r2_key === body.r2Key &&
          byCoord.kind === body.kind &&
          (byCoord.workflow_id ?? undefined) === body.workflowId;

        if (!sameRecord) {
          return {
            status: 409 as const,
            payload: {
              error: 'MANIFEST_CONFLICT',
              message: `Module ${moduleId}@${moduleRevision} is already published with a different manifest digest (${byCoord.manifest_digest})`,
              existingDigest: byCoord.manifest_digest,
              currentEpoch,
            },
          };
        }

        if (body.expectedEpoch !== undefined && body.expectedEpoch !== currentEpoch) {
          return {
            status: 409 as const,
            payload: {
              error: 'EPOCH_CONFLICT',
              message: `Expected catalog epoch ${body.expectedEpoch}, but current epoch is ${currentEpoch}`,
              expectedEpoch: body.expectedEpoch,
              currentEpoch,
            },
          };
        }

        return {
          status: 200 as const,
          payload: {
            status: 'existing',
            epoch: currentEpoch,
            publishedEpoch: Number(byCoord.published_epoch),
          },
        };
      }

      const byDigest = sql.exec<SqlManifestRow>(
        'SELECT module_id, module_revision, kind, workflow_id, manifest_digest, r2_key, published_epoch FROM manifests WHERE manifest_digest = ?',
        manifestDigest,
      ).toArray()[0];

      if (byDigest !== undefined) {
        return {
          status: 409 as const,
          payload: {
            error: 'MANIFEST_CONFLICT',
            message: `Manifest digest ${manifestDigest} is already bound to ${byDigest.module_id}@${byDigest.module_revision}`,
            currentEpoch,
          },
        };
      }

      if (body.expectedEpoch !== undefined && body.expectedEpoch !== currentEpoch) {
        return {
          status: 409 as const,
          payload: {
            error: 'EPOCH_CONFLICT',
            message: `Expected catalog epoch ${body.expectedEpoch}, but current epoch is ${currentEpoch}`,
            expectedEpoch: body.expectedEpoch,
            currentEpoch,
          },
        };
      }

      const nextEpoch = currentEpoch + 1;
      sql.exec(
        'UPDATE catalog_meta SET epoch = ? WHERE id = 1 AND epoch = ?',
        nextEpoch,
        currentEpoch,
      );
      const updatedEpoch = readCurrentEpoch(sql);
      if (updatedEpoch !== nextEpoch) {
        return {
          status: 409 as const,
          payload: {
            error: 'EPOCH_CONFLICT',
            message: `Catalog epoch CAS failed: expected ${currentEpoch}, observed ${updatedEpoch}`,
            expectedEpoch: currentEpoch,
            currentEpoch: updatedEpoch,
          },
        };
      }

      sql.exec(
        `INSERT INTO manifests (
          module_id, module_revision, kind, workflow_id, manifest_digest, r2_key, published_epoch
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        moduleId,
        moduleRevision,
        body.kind,
        body.workflowId ?? null,
        manifestDigest,
        body.r2Key,
        nextEpoch,
      );

      for (const dep of body.dependencies) {
        sql.exec(
          `INSERT OR IGNORE INTO reverse_edges (
            dep_module_id,
            dep_module_revision,
            dep_role,
            dep_target_id,
            contract_digest,
            consumer_module_id,
            consumer_module_revision,
            consumer_manifest_digest
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          dep.moduleId,
          dep.moduleRevision,
          dep.role,
          dep.targetId,
          dep.contractDigest ?? null,
          moduleId,
          moduleRevision,
          manifestDigest,
        );
      }

      return {
        status: 201 as const,
        payload: {
          status: 'committed',
          epoch: nextEpoch,
          publishedEpoch: nextEpoch,
        },
      };
    });

    return jsonResponse(result.payload, result.status);
  }

  #handleQueryReverseEdges(moduleIdRaw: string | null, moduleRevisionRaw: string | null): Response {
    let moduleId: string;
    let moduleRevision: string | undefined;
    try {
      moduleId = validateModuleId(moduleIdRaw, 'moduleId');
      if (moduleRevisionRaw !== null && moduleRevisionRaw !== '') {
        moduleRevision = validateModuleRevision(moduleRevisionRaw, 'moduleRevision');
      }
    } catch (error) {
      return jsonResponse({
        error: 'INVALID_QUERY',
        message: error instanceof Error ? error.message : String(error),
      }, 400);
    }

    const sql = this.#ensureSchema();
    const catalogEpoch = readCurrentEpoch(sql);

    const initialEdges = moduleRevision !== undefined
      ? sql.exec<SqlReverseEdgeRow>(
          `SELECT dep_module_id, dep_module_revision, dep_role, dep_target_id, contract_digest,
                  consumer_module_id, consumer_module_revision, consumer_manifest_digest
           FROM reverse_edges
           WHERE dep_module_id = ? AND dep_module_revision = ?`,
          moduleId,
          moduleRevision,
        ).toArray()
      : sql.exec<SqlReverseEdgeRow>(
          `SELECT dep_module_id, dep_module_revision, dep_role, dep_target_id, contract_digest,
                  consumer_module_id, consumer_module_revision, consumer_manifest_digest
           FROM reverse_edges
           WHERE dep_module_id = ?`,
          moduleId,
        ).toArray();

    const adjacency = new Map<string, CatalogReverseEdgeRow[]>();
    const seedKeys = new Set<string>();
    const queuedCoords = new Set<string>();
    const queue: { readonly moduleId: string; readonly moduleRevision: string }[] = [];
    const seenEdgeKeys = new Set<string>();
    const collectedEdges: CatalogReverseEdgeRow[] = [];
    const manifestDigests = new Set<Sha256Digest>();

    const recordEdge = (edge: CatalogReverseEdgeRow): void => {
      const edgeKey = [
        edge.depModuleId,
        edge.depModuleRevision,
        edge.depRole,
        edge.depTargetId,
        edge.consumerModuleId,
        edge.consumerModuleRevision,
        edge.consumerManifestDigest,
      ].join('\0');
      if (seenEdgeKeys.has(edgeKey)) return;
      seenEdgeKeys.add(edgeKey);
      collectedEdges.push(edge);
      manifestDigests.add(edge.consumerManifestDigest);

      const depCoord = moduleCoordinateKey(edge.depModuleId, edge.depModuleRevision);
      let list = adjacency.get(depCoord);
      if (!list) {
        list = [];
        adjacency.set(depCoord, list);
      }
      list.push(edge);

      const consumerCoord = moduleCoordinateKey(edge.consumerModuleId, edge.consumerModuleRevision);
      if (!queuedCoords.has(consumerCoord)) {
        queuedCoords.add(consumerCoord);
        queue.push({ moduleId: edge.consumerModuleId, moduleRevision: edge.consumerModuleRevision });
      }
    };

    if (moduleRevision !== undefined) {
      seedKeys.add(moduleCoordinateKey(moduleId, moduleRevision));
    }
    for (const rawEdge of initialEdges) {
      const edge = toReverseEdgeRow(rawEdge);
      seedKeys.add(moduleCoordinateKey(edge.depModuleId, edge.depModuleRevision));
      recordEdge(edge);
    }

    let head = 0;
    while (head < queue.length) {
      if (queuedCoords.size > MAX_TRAVERSAL_NODES) {
        return jsonResponse({
          error: 'GRAPH_TOO_LARGE',
          message: `Reverse-dependency closure exceeded safety limit of ${MAX_TRAVERSAL_NODES} nodes`,
          catalogEpoch,
        }, 502);
      }
      const next = queue[head++]!;
      const downstream = sql.exec<SqlReverseEdgeRow>(
        `SELECT dep_module_id, dep_module_revision, dep_role, dep_target_id, contract_digest,
                consumer_module_id, consumer_module_revision, consumer_manifest_digest
         FROM reverse_edges
         WHERE dep_module_id = ? AND dep_module_revision = ?`,
        next.moduleId,
        next.moduleRevision,
      ).toArray();
      for (const rawEdge of downstream) {
        recordEdge(toReverseEdgeRow(rawEdge));
      }
    }

    // Cycle check over the collected reverse-edge subgraph (diamonds allowed, directed cycles rejected fail-closed).
    const visitState = new Map<string, 1 | 2>();
    const activeStack: string[] = [];

    const checkCycles = (coord: string): readonly string[] | null => {
      visitState.set(coord, 1);
      activeStack.push(coord);
      const edges = adjacency.get(coord) ?? [];
      for (const edge of edges) {
        const nextCoord = moduleCoordinateKey(edge.consumerModuleId, edge.consumerModuleRevision);
        const state = visitState.get(nextCoord);
        if (state === 1) {
          const cycleStart = activeStack.indexOf(nextCoord);
          return [...activeStack.slice(cycleStart), nextCoord];
        }
        if (state === undefined) {
          const found = checkCycles(nextCoord);
          if (found !== null) return found;
        }
      }
      activeStack.pop();
      visitState.set(coord, 2);
      return null;
    };

    for (const seed of [...seedKeys].sort(compareCodeUnits)) {
      if (visitState.get(seed) === undefined) {
        const cycle = checkCycles(seed);
        if (cycle !== null) {
          return jsonResponse({
            error: 'DEPENDENCY_CYCLE',
            message: `Cyclic module dependency detected in catalog: ${cycle.join(' -> ')}`,
            cycle,
            catalogEpoch,
          }, 409);
        }
      }
    }

    // Load every referenced manifest metadata row; fail closed if any edge points to an unindexed digest.
    const manifests: CatalogManifestRow[] = [];
    for (const digest of [...manifestDigests].sort(compareCodeUnits)) {
      const row = sql.exec<SqlManifestRow>(
        'SELECT module_id, module_revision, kind, workflow_id, manifest_digest, r2_key, published_epoch FROM manifests WHERE manifest_digest = ?',
        digest,
      ).toArray()[0];
      if (!row) {
        return jsonResponse({
          error: 'STALE_CATALOG_INDEX',
          message: `Catalog reverse_edges references unindexed manifest digest ${digest}`,
          catalogEpoch,
        }, 502);
      }
      manifests.push(toManifestRow(row));
    }

    const response: CatalogReverseEdgesResponse = {
      catalogEpoch,
      manifests,
      edges: collectedEdges,
    };
    return jsonResponse(response, 200);
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const { pathname, searchParams } = url;

    if (pathname === '/internal/catalog/epoch') {
      if (request.method !== 'GET') {
        return jsonResponse({ error: 'METHOD_NOT_ALLOWED', message: 'Use GET' }, 405);
      }
      const sql = this.#ensureSchema();
      return jsonResponse({ epoch: readCurrentEpoch(sql) }, 200);
    }

    if (pathname === '/internal/catalog/manifests') {
      if (request.method !== 'POST') {
        return jsonResponse({ error: 'METHOD_NOT_ALLOWED', message: 'Use POST' }, 405);
      }
      let parsed: unknown;
      try {
        parsed = await request.json();
      } catch {
        return jsonResponse({ error: 'INVALID_JSON', message: 'Expected JSON request body' }, 400);
      }
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return jsonResponse({ error: 'INVALID_REQUEST', message: 'Expected JSON object body' }, 400);
      }
      return this.#handleCommitManifest(parsed as CatalogCommitRequest);
    }

    if (pathname === '/internal/catalog/reverse-edges') {
      if (request.method !== 'GET') {
        return jsonResponse({ error: 'METHOD_NOT_ALLOWED', message: 'Use GET' }, 405);
      }
      return this.#handleQueryReverseEdges(
        searchParams.get('moduleId'),
        searchParams.get('moduleRevision'),
      );
    }

    return jsonResponse({ error: 'NOT_FOUND', message: `Unknown catalog route: ${pathname}` }, 404);
  }
}
