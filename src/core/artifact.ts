import { declarationKinds, readDeclarationModule } from "./declaration.ts";
import type { DeclarationModule } from "./declaration.ts";
import { dataEntries, snapshotJson } from "./json.ts";

export type { DeclarationModule };

export type JsonValue = null | boolean | number | string | readonly JsonValue[] | {
  readonly [key: string]: JsonValue;
};
export type JsonSchema = boolean | { readonly [keyword: string]: JsonValue };

declare const payload: unique symbol;

export interface Artifact<T> extends DeclarationModule {
  readonly name: string;
  readonly schema: JsonSchema;
  readonly [payload]?: T;
}

function parseArtifactModule(metadata: DeclarationModule | undefined): DeclarationModule {
  if (metadata === undefined) return {};
  const fields = new Map(dataEntries(metadata, "artifact metadata"));
  for (const key of fields.keys()) {
    if (key !== "moduleId" && key !== "moduleRevision") {
      throw new TypeError("artifact metadata must declare only moduleId, moduleRevision");
    }
  }
  return readDeclarationModule(fields, "artifact");
}

export class ArtifactDefinition<T> implements Artifact<T> {
  declare readonly [payload]?: T;
  readonly name: string;
  readonly schema: JsonSchema;
  declare readonly moduleId?: string;
  declare readonly moduleRevision?: string;

  constructor(name: string, schema: JsonSchema, metadata?: DeclarationModule) {
    this.name = name;
    this.schema = snapshotJson(schema, "artifact schema") as JsonSchema;
    const { moduleId, moduleRevision } = parseArtifactModule(metadata);
    if (moduleId !== undefined) this.moduleId = moduleId;
    if (moduleRevision !== undefined) this.moduleRevision = moduleRevision;
    Object.freeze(this);
    declarationKinds.set(this, "artifact");
  }
}

export function defineArtifact<T>(
  name: string,
  schema: JsonSchema,
  metadata?: DeclarationModule,
): Artifact<T> {
  if (metadata === undefined) return { name, schema };
  return { name, schema, ...parseArtifactModule(metadata) };
}

export type ArtifactMap = Readonly<Record<string, Artifact<unknown>>>;

export type ArtifactValues<Ports extends ArtifactMap> = {
  readonly [Port in keyof Ports]: Ports[Port] extends Artifact<infer T> ? T : never;
};

export type DeepReadonly<T> = T extends object
  ? { readonly [K in keyof T]: DeepReadonly<T[K]> }
  : T;
