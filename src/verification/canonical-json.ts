const MIN_HIGH_SURROGATE = 0xd800;
const MAX_HIGH_SURROGATE = 0xdbff;
const MIN_LOW_SURROGATE = 0xdc00;
const MAX_LOW_SURROGATE = 0xdfff;

function assertWellFormedUnicode(value: string, path: string): void {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code >= MIN_HIGH_SURROGATE && code <= MAX_HIGH_SURROGATE) {
      const next = value.charCodeAt(index + 1);
      if (next >= MIN_LOW_SURROGATE && next <= MAX_LOW_SURROGATE) {
        index++;
        continue;
      }
      throw new TypeError(`${path} contains an unpaired UTF-16 surrogate`);
    }
    if (code >= MIN_LOW_SURROGATE && code <= MAX_LOW_SURROGATE) {
      throw new TypeError(`${path} contains an unpaired UTF-16 surrogate`);
    }
  }
}

function compareUtf16CodeUnits(left: string, right: string): number {
  const limit = Math.min(left.length, right.length);
  for (let index = 0; index < limit; index++) {
    const diff = left.charCodeAt(index) - right.charCodeAt(index);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
}

function serializeNumber(value: number, path: string): string {
  if (!Number.isFinite(value)) {
    throw new TypeError(`${path} must be a finite JSON number`);
  }
  if (value === 0) return '0';
  return String(value);
}

function serializeString(value: string, path: string): string {
  assertWellFormedUnicode(value, path);
  let out = '"';
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code === 0x22) out += '\\"';
    else if (code === 0x5c) out += '\\\\';
    else if (code === 0x08) out += '\\b';
    else if (code === 0x09) out += '\\t';
    else if (code === 0x0a) out += '\\n';
    else if (code === 0x0c) out += '\\f';
    else if (code === 0x0d) out += '\\r';
    else if (code < 0x20) out += `\\u${code.toString(16).padStart(4, '0')}`;
    else out += value.charAt(index);
  }
  return `${out}"`;
}

/**
 * Serialize a JSON value according to RFC 8785 (JSON Canonicalization Scheme).
 *
 * Accepts only strict JSON values: finite numbers (normalizing -0 to 0),
 * well-formed Unicode strings, dense arrays, and plain objects with enumerable
 * string data properties sorted by UTF-16 code units, with no cycles.
 */
export function canonicalJson(value: unknown): string {
  const ancestors = new Set<object>();

  function serialize(current: unknown, path: string): string {
    if (current === null) return 'null';
    switch (typeof current) {
      case 'boolean':
        return current ? 'true' : 'false';
      case 'number':
        return serializeNumber(current, path);
      case 'string':
        return serializeString(current, path);
      case 'object':
        break;
      default:
        throw new TypeError(`${path} must be a JSON value`);
    }

    if (ancestors.has(current)) {
      throw new TypeError(`${path} contains a cycle`);
    }
    ancestors.add(current);
    try {
      if (Array.isArray(current)) {
        if (Reflect.ownKeys(current).length !== current.length + 1) {
          throw new TypeError(`${path} must be a dense JSON array`);
        }
        const items: string[] = [];
        for (let index = 0; index < current.length; index++) {
          const slot = Object.getOwnPropertyDescriptor(current, index);
          if (!slot?.enumerable || !('value' in slot)) {
            throw new TypeError(`${path}/${index} must be a data property`);
          }
          items.push(serialize(slot.value, `${path}/${index}`));
        }
        return `[${items.join(',')}]`;
      }

      const prototype: unknown = Object.getPrototypeOf(current);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new TypeError(`${path} must be a plain object`);
      }

      const entries: [string, unknown][] = [];
      for (const key of Reflect.ownKeys(current)) {
        const property = Object.getOwnPropertyDescriptor(current, key);
        if (typeof key !== 'string' || !property?.enumerable || !('value' in property)) {
          throw new TypeError(`${path} must contain only enumerable string data properties`);
        }
        entries.push([key, property.value]);
      }
      entries.sort(([left], [right]) => compareUtf16CodeUnits(left, right));

      const members = entries.map(([key, child]) =>
        `${serializeString(key, `${path} key`)}:${serialize(child, `${path}/${key}`)}`,
      );
      return `{${members.join(',')}}`;
    } finally {
      ancestors.delete(current);
    }
  }

  return serialize(value, 'canonical JSON value');
}
