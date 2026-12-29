export type DeclarationKind = "artifact" | "step";

export interface DeclarationModule {
  readonly moduleId?: string;
  readonly moduleRevision?: string;
}

export const declarationKinds = new WeakMap<object, DeclarationKind>();

const moduleLabelPattern = /^[A-Za-z0-9@][A-Za-z0-9._:/@+-]{0,159}$/;

export function moduleLabel(value: unknown, context: string): string {
  if (typeof value !== "string" || !moduleLabelPattern.test(value) || value.includes("..")) {
    throw new TypeError(`${context} must be a static module label`);
  }
  return value;
}

export function readDeclarationModule(
  entries: ReadonlyMap<string, unknown>,
  context: string,
): DeclarationModule {
  const moduleId = entries.has("moduleId")
    ? moduleLabel(entries.get("moduleId"), `${context} moduleId`)
    : undefined;
  const moduleRevision = entries.has("moduleRevision")
    ? moduleLabel(entries.get("moduleRevision"), `${context} moduleRevision`)
    : undefined;
  return {
    ...(moduleId !== undefined ? { moduleId } : {}),
    ...(moduleRevision !== undefined ? { moduleRevision } : {}),
  };
}
