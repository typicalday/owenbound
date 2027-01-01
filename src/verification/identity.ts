import { canonicalJson } from './canonical-json.ts';

export const VERIFICATION_IDENTITY_SCHEMA = 'owenbound.verification-identity.v1' as const;

export type Sha256Digest = `sha256:${string}`;

export type VerificationIdentitySubjectKind = 'unit' | 'acceptance' | 'integration';

export interface VerificationIdentitySubject {
  readonly kind: VerificationIdentitySubjectKind;
  readonly suite: string;
  readonly owner?: string;
  readonly workflows?: readonly string[];
}

export interface VerificationInputFile {
  readonly path: string;
  readonly role: string;
  readonly digest: Sha256Digest;
}

export interface VerificationRuntimeIdentity {
  readonly node: string;
  readonly platform: string;
  readonly arch: string;
  readonly owenboundVersion: string;
  readonly owenboundDigest?: Sha256Digest;
  readonly runnerArgs: readonly string[];
}

export interface VerificationIdentityV1 {
  readonly schema: typeof VERIFICATION_IDENTITY_SCHEMA;
  readonly subject: VerificationIdentitySubject;
  readonly files: readonly VerificationInputFile[];
  readonly runtime: VerificationRuntimeIdentity;
  readonly policyDigest: Sha256Digest;
  readonly toolVersion: string;
}

export interface ReceiptHasher {
  sha256(bytes: Uint8Array): Promise<string> | string;
}

const SHA256_DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/u;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/u;
const RELATIVE_POSIX_PATH_PATTERN = /^(?:[A-Za-z0-9_.@-][A-Za-z0-9_.@-]*\/)*[A-Za-z0-9_.@-][A-Za-z0-9_.@-]*$/u;
const VALID_SUBJECT_KINDS = new Set<string>(['unit', 'acceptance', 'integration']);
const IDENTITY_KEYS = new Set(['schema', 'subject', 'files', 'runtime', 'policyDigest', 'toolVersion']);
const SUBJECT_KEYS = new Set(['kind', 'suite', 'owner', 'workflows']);
const FILE_KEYS = new Set(['path', 'role', 'digest']);
const RUNTIME_KEYS = new Set(['node', 'platform', 'arch', 'owenboundVersion', 'owenboundDigest', 'runnerArgs']);

function compareCodeUnits(left: string, right: string): number {
  const limit = Math.min(left.length, right.length);
  for (let index = 0; index < limit; index++) {
    const diff = left.charCodeAt(index) - right.charCodeAt(index);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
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

function assertRelativePosixPath(value: unknown, label: string): string {
  if (typeof value !== 'string' || !RELATIVE_POSIX_PATH_PATTERN.test(value)) {
    throw new TypeError(`${label} must be a clean relative POSIX path`);
  }
  if (value.split('/').some((segment) => segment === '.' || segment === '..')) {
    throw new TypeError(`${label} must not contain dot traversal segments`);
  }
  return value;
}

export function isSha256Digest(value: unknown): value is Sha256Digest {
  return typeof value === 'string' && SHA256_DIGEST_PATTERN.test(value);
}

export function assertSha256Digest(value: unknown, label = 'digest'): Sha256Digest {
  if (!isSha256Digest(value)) {
    throw new TypeError(`${label} must be a sha256:<64-hex> digest`);
  }
  return value;
}

export function extractSha256Hex(digest: Sha256Digest): string {
  assertSha256Digest(digest, 'digest');
  return digest.slice('sha256:'.length);
}

export function normalizeSha256Hex(hex: unknown, label = 'sha256 hex'): Sha256Digest {
  if (typeof hex !== 'string' || !SHA256_HEX_PATTERN.test(hex)) {
    throw new TypeError(`${label} must be 64 lowercase hexadecimal characters`);
  }
  return `sha256:${hex}`;
}

function validateSubject(input: unknown): VerificationIdentitySubject {
  const record = assertPlainRecord(input, 'identity.subject', SUBJECT_KEYS);
  if (typeof record['kind'] !== 'string' || !VALID_SUBJECT_KINDS.has(record['kind'])) {
    throw new TypeError('identity.subject.kind must be unit, acceptance, or integration');
  }
  const kind = record['kind'] as VerificationIdentitySubjectKind;
  const suite = assertRelativePosixPath(record['suite'], 'identity.subject.suite');
  let owner: string | undefined;
  if ('owner' in record) {
    owner = assertRelativePosixPath(record['owner'], 'identity.subject.owner');
  }
  let workflows: readonly string[] | undefined;
  if ('workflows' in record) {
    const rawWorkflows = record['workflows'];
    if (!Array.isArray(rawWorkflows) || rawWorkflows.length === 0) {
      throw new TypeError('identity.subject.workflows must be a non-empty array when provided');
    }
    const list: string[] = [];
    for (let index = 0; index < rawWorkflows.length; index++) {
      const wf = assertRelativePosixPath(rawWorkflows[index], `identity.subject.workflows[${index}]`);
      if (index > 0 && compareCodeUnits(list[index - 1]!, wf) >= 0) {
        throw new TypeError('identity.subject.workflows must be strictly sorted and unique');
      }
      list.push(wf);
    }
    workflows = Object.freeze(list);
  }
  if (kind === 'unit' && owner === undefined) {
    throw new TypeError('identity.subject.owner is required for unit subjects');
  }
  if ((kind === 'acceptance' || kind === 'integration') && workflows === undefined) {
    throw new TypeError(`identity.subject.workflows is required for ${kind} subjects`);
  }
  return Object.freeze({
    kind,
    suite,
    ...(owner !== undefined ? { owner } : {}),
    ...(workflows !== undefined ? { workflows } : {}),
  });
}

function validateFiles(input: unknown): readonly VerificationInputFile[] {
  if (!Array.isArray(input) || input.length === 0) {
    throw new TypeError('identity.files must be a non-empty array');
  }
  const files: VerificationInputFile[] = [];
  for (let index = 0; index < input.length; index++) {
    const record = assertPlainRecord(input[index], `identity.files[${index}]`, FILE_KEYS);
    const path = assertRelativePosixPath(record['path'], `identity.files[${index}].path`);
    const role = assertNonEmptyString(record['role'], `identity.files[${index}].role`);
    const digest = assertSha256Digest(record['digest'], `identity.files[${index}].digest`);
    if (index > 0 && compareCodeUnits(files[index - 1]!.path, path) >= 0) {
      throw new TypeError('identity.files must be strictly sorted by path with no duplicates');
    }
    files.push(Object.freeze({ path, role, digest }));
  }
  return Object.freeze(files);
}

function validateRuntime(input: unknown): VerificationRuntimeIdentity {
  const record = assertPlainRecord(input, 'identity.runtime', RUNTIME_KEYS);
  const node = assertNonEmptyString(record['node'], 'identity.runtime.node');
  const platform = assertNonEmptyString(record['platform'], 'identity.runtime.platform');
  const arch = assertNonEmptyString(record['arch'], 'identity.runtime.arch');
  const owenboundVersion = assertNonEmptyString(record['owenboundVersion'], 'identity.runtime.owenboundVersion');
  let owenboundDigest: Sha256Digest | undefined;
  if ('owenboundDigest' in record) {
    owenboundDigest = assertSha256Digest(record['owenboundDigest'], 'identity.runtime.owenboundDigest');
  }
  const rawArgs = record['runnerArgs'];
  if (!Array.isArray(rawArgs)) {
    throw new TypeError('identity.runtime.runnerArgs must be an array of strings');
  }
  const runnerArgs: string[] = [];
  for (let index = 0; index < rawArgs.length; index++) {
    const arg = rawArgs[index];
    if (typeof arg !== 'string') {
      throw new TypeError(`identity.runtime.runnerArgs[${index}] must be a string`);
    }
    runnerArgs.push(arg);
  }
  return Object.freeze({
    node,
    platform,
    arch,
    owenboundVersion,
    ...(owenboundDigest !== undefined ? { owenboundDigest } : {}),
    runnerArgs: Object.freeze(runnerArgs),
  });
}

export function validateVerificationIdentity(input: unknown): VerificationIdentityV1 {
  const record = assertPlainRecord(input, 'verification identity', IDENTITY_KEYS);
  if (record['schema'] !== VERIFICATION_IDENTITY_SCHEMA) {
    throw new TypeError(`verification identity schema must be ${VERIFICATION_IDENTITY_SCHEMA}`);
  }
  const subject = validateSubject(record['subject']);
  const files = validateFiles(record['files']);
  const runtime = validateRuntime(record['runtime']);
  const policyDigest = assertSha256Digest(record['policyDigest'], 'identity.policyDigest');
  const toolVersion = assertNonEmptyString(record['toolVersion'], 'identity.toolVersion');

  return Object.freeze({
    schema: VERIFICATION_IDENTITY_SCHEMA,
    subject,
    files,
    runtime,
    policyDigest,
    toolVersion,
  });
}

export interface VerificationIdentityInput {
  readonly subject: VerificationIdentitySubject;
  readonly files: readonly VerificationInputFile[];
  readonly runtime: VerificationRuntimeIdentity;
  readonly policyDigest: Sha256Digest;
  readonly toolVersion: string;
}

/**
 * Construct a normalized, validated, frozen `owenbound.verification-identity.v1` document.
 * Sorts `files` by path and `subject.workflows` by UTF-16 code units before validation.
 */
export function createVerificationIdentity(input: VerificationIdentityInput): VerificationIdentityV1 {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('verification identity input must be an object');
  }
  const rawSubject = input.subject;
  const sortedWorkflows = rawSubject?.workflows !== undefined
    ? [...rawSubject.workflows].sort(compareCodeUnits)
    : undefined;
  const subject: VerificationIdentitySubject = {
    kind: rawSubject.kind,
    suite: rawSubject.suite,
    ...(rawSubject.owner !== undefined ? { owner: rawSubject.owner } : {}),
    ...(sortedWorkflows !== undefined ? { workflows: sortedWorkflows } : {}),
  };
  const sortedFiles = Array.isArray(input.files)
    ? [...input.files].sort((left, right) => compareCodeUnits(left.path, right.path))
    : input.files;

  return validateVerificationIdentity({
    schema: VERIFICATION_IDENTITY_SCHEMA,
    subject,
    files: sortedFiles,
    runtime: input.runtime,
    policyDigest: input.policyDigest,
    toolVersion: input.toolVersion,
  });
}

export function canonicalizeVerificationIdentity(identity: VerificationIdentityV1): string {
  const validated = validateVerificationIdentity(identity);
  return canonicalJson(validated);
}

const utf8Encoder = new TextEncoder();

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let index = 0; index < bytes.length; index++) {
    hex += bytes[index]!.toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Compute the canonical RFC 8785 + SHA-256 digest (`sha256:<64-hex>`) of any strict JSON value.
 * Uses the supplied `ReceiptHasher` when provided, or WebCrypto `SubtleCrypto` (`SHA-256`) by default.
 */
export async function canonicalDigest(
  value: unknown,
  hasher?: ReceiptHasher,
): Promise<Sha256Digest> {
  const canonical = canonicalJson(value);
  const bytes = utf8Encoder.encode(canonical);
  if (hasher !== undefined) {
    if (hasher === null || typeof hasher !== 'object' || typeof hasher.sha256 !== 'function') {
      throw new TypeError('ReceiptHasher with sha256() is required');
    }
    const hex = await hasher.sha256(bytes);
    return normalizeSha256Hex(hex, 'canonical sha256 digest');
  }
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this runtime');
  }
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  const digest = await subtle.digest('SHA-256', copy);
  return normalizeSha256Hex(bytesToHex(new Uint8Array(digest)), 'canonical sha256 digest');
}

export async function computeIdentityDigest(
  identity: VerificationIdentityV1,
  hasher: ReceiptHasher,
): Promise<Sha256Digest> {
  if (hasher === null || typeof hasher !== 'object' || typeof hasher.sha256 !== 'function') {
    throw new TypeError('ReceiptHasher with sha256() is required');
  }
  const canonical = canonicalizeVerificationIdentity(identity);
  const hex = await hasher.sha256(utf8Encoder.encode(canonical));
  return normalizeSha256Hex(hex, 'identity sha256 digest');
}
