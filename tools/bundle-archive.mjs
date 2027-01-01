import { createHash } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';

const TAR_BLOCK_SIZE = 512;
const DEFAULT_MAX_FILES = 2_000;
const DEFAULT_MAX_UNCOMPRESSED_BYTES = 25 * 1024 * 1024; // 25 MiB
const DEFAULT_IGNORED_NAMES = new Set([
  '.git',
  '.DS_Store',
  '.turbo',
  'node_modules',
]);

export class BundleArchiveError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BundleArchiveError';
    this.code = code;
  }
}

function normalizePosixPath(relPath) {
  return relPath.split(sep).join('/');
}

function assertSafeArchiveEntryPath(rawPath) {
  if (typeof rawPath !== 'string' || rawPath.length === 0) {
    throw new BundleArchiveError('invalid-entry-path', 'Archive entry path must be non-empty');
  }
  if (rawPath.includes('\0')) {
    throw new BundleArchiveError('invalid-entry-path', 'Archive entry path contains NUL byte');
  }
  if (rawPath.includes('\\')) {
    throw new BundleArchiveError('invalid-entry-path', `Archive entry path must use POSIX slashes: ${rawPath}`);
  }
  let normalized = rawPath.replace(/^\.\//u, '').replace(/\/+$/u, '');
  if (normalized === '' || normalized === '.') return null;
  if (normalized.startsWith('/') || /^[A-Za-z]:/u.test(normalized)) {
    throw new BundleArchiveError('unsafe-entry-path', `Refusing absolute archive entry path: ${rawPath}`);
  }
  const segments = normalized.split('/');
  for (const seg of segments) {
    if (seg === '' || seg === '.' || seg === '..') {
      throw new BundleArchiveError('unsafe-entry-path', `Refusing traversal archive entry path: ${rawPath}`);
    }
  }
  return normalized;
}

function writeOctalField(header, offset, length, value) {
  const octal = Math.max(0, Math.floor(value)).toString(8);
  const padded = octal.padStart(length - 1, '0');
  if (padded.length > length - 1) {
    throw new BundleArchiveError('field-overflow', `Value ${value} overflows tar octal field of length ${length}`);
  }
  header.write(padded, offset, length - 1, 'ascii');
  header[offset + length - 1] = 0;
}

function splitUstarPath(posixPath) {
  const bytes = Buffer.from(posixPath, 'utf8');
  if (bytes.byteLength <= 100) {
    return { name: posixPath, prefix: '' };
  }
  // Split at a '/' boundary so prefix <= 155 bytes and name <= 100 bytes.
  let splitIdx = posixPath.lastIndexOf('/');
  while (splitIdx > 0) {
    const prefix = posixPath.slice(0, splitIdx);
    const name = posixPath.slice(splitIdx + 1);
    if (Buffer.byteLength(prefix, 'utf8') <= 155 && Buffer.byteLength(name, 'utf8') <= 100) {
      return { name, prefix };
    }
    splitIdx = posixPath.lastIndexOf('/', splitIdx - 1);
  }
  throw new BundleArchiveError('path-too-long', `File path exceeds USTAR tar limit (255 bytes): ${posixPath}`);
}

function createUstarHeader(posixPath, sizeBytes) {
  const { name, prefix } = splitUstarPath(posixPath);
  const header = Buffer.alloc(TAR_BLOCK_SIZE, 0);
  header.write(name, 0, 100, 'utf8');
  writeOctalField(header, 100, 8, 0o644); // mode
  writeOctalField(header, 108, 8, 0); // uid
  writeOctalField(header, 116, 8, 0); // gid
  writeOctalField(header, 124, 12, sizeBytes); // size
  writeOctalField(header, 136, 12, 0); // deterministic mtime = 0
  header.fill(0x20, 148, 156); // checksum placeholder (spaces)
  header[156] = 0x30; // '0' regular file
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  if (prefix) {
    header.write(prefix, 345, 155, 'utf8');
  }
  let checksum = 0;
  for (let i = 0; i < TAR_BLOCK_SIZE; i += 1) {
    checksum += header[i];
  }
  const chkStr = checksum.toString(8).padStart(6, '0');
  header.write(chkStr, 148, 6, 'ascii');
  header[154] = 0;
  header[155] = 0x20;
  return header;
}

function readTarString(buf, offset, length) {
  const slice = buf.subarray(offset, offset + length);
  const nul = slice.indexOf(0);
  return (nul === -1 ? slice : slice.subarray(0, nul)).toString('utf8');
}

function readTarOctal(buf, offset, length) {
  const raw = readTarString(buf, offset, length).trim();
  if (!raw) return 0;
  if (!/^[0-7]+$/u.test(raw)) {
    throw new BundleArchiveError('corrupt-archive', `Invalid tar octal value: ${JSON.stringify(raw)}`);
  }
  return Number.parseInt(raw, 8);
}

function verifyTarChecksum(header) {
  const expected = readTarOctal(header, 148, 8);
  let unsignedSum = 0;
  for (let i = 0; i < TAR_BLOCK_SIZE; i += 1) {
    unsignedSum += i >= 148 && i < 156 ? 0x20 : header[i];
  }
  if (unsignedSum !== expected) {
    throw new BundleArchiveError('corrupt-archive', 'Tar header checksum mismatch');
  }
}

function collectFilesDeterministic(rootDir, currentDir, files, options) {
  const entries = readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );
  for (const entry of entries) {
    if (DEFAULT_IGNORED_NAMES.has(entry.name)) continue;
    if (entry.name.endsWith('.log')) continue;
    const absPath = join(currentDir, entry.name);
    const stat = lstatSync(absPath);
    if (stat.isSymbolicLink()) {
      throw new BundleArchiveError('symlink-forbidden', `Refusing symbolic link inside bundle directory: ${absPath}`);
    }
    if (stat.isDirectory()) {
      collectFilesDeterministic(rootDir, absPath, files, options);
    } else if (stat.isFile()) {
      if (files.length >= options.maxFiles) {
        throw new BundleArchiveError('too-many-files', `Bundle directory exceeds maximum file count (${options.maxFiles})`);
      }
      const rel = normalizePosixPath(relative(rootDir, absPath));
      const safeRel = assertSafeArchiveEntryPath(rel);
      if (!safeRel) continue;
      let fd;
      try {
        fd = openSync(absPath, constants.O_RDONLY | constants.O_NOFOLLOW);
        const opened = fstatSync(fd);
        if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino) {
          throw new BundleArchiveError('file-changed', `File changed while packing: ${absPath}`);
        }
        const bytes = readFileSync(fd);
        files.push({ path: safeRel, bytes });
      } finally {
        if (fd !== undefined) closeSync(fd);
      }
    }
  }
}

/**
 * Deterministically pack a directory into a reproducible POSIX USTAR `.tgz` archive.
 * Identical file contents produce the exact same SHA-256 digest across machines and runs.
 */
export function packDirectoryToTgz(dirPath, options = {}) {
  const rootDir = resolve(dirPath);
  const rootStat = lstatSync(rootDir, { throwIfNoEntry: false });
  if (!rootStat || rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new BundleArchiveError('invalid-source-dir', `Bundle source must be a real directory: ${rootDir}`);
  }
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const maxUncompressedBytes = options.maxUncompressedBytes ?? DEFAULT_MAX_UNCOMPRESSED_BYTES;

  const files = [];
  collectFilesDeterministic(rootDir, rootDir, files, { maxFiles });
  if (files.length === 0) {
    throw new BundleArchiveError('empty-bundle', `Bundle directory contains no packable files: ${rootDir}`);
  }
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const chunks = [];
  let totalUncompressed = 0;
  for (const file of files) {
    totalUncompressed += file.bytes.byteLength;
    if (totalUncompressed > maxUncompressedBytes) {
      throw new BundleArchiveError(
        'bundle-too-large',
        `Uncompressed bundle exceeds limit (${totalUncompressed} > ${maxUncompressedBytes} bytes)`,
      );
    }
    chunks.push(createUstarHeader(file.path, file.bytes.byteLength));
    chunks.push(file.bytes);
    const remainder = file.bytes.byteLength % TAR_BLOCK_SIZE;
    if (remainder !== 0) {
      chunks.push(Buffer.alloc(TAR_BLOCK_SIZE - remainder, 0));
    }
  }
  // Standard two zero blocks terminate a tar archive.
  chunks.push(Buffer.alloc(TAR_BLOCK_SIZE * 2, 0));

  const tarBytes = Buffer.concat(chunks);
  // Zero OS byte (header[9] = 3 -> 0) and mtime (header[4..7] = 0) for full cross-platform determinism.
  const gzipped = Buffer.from(gzipSync(tarBytes, { level: 9, mtime: 0 }));
  if (gzipped.byteLength >= 10) {
    gzipped[4] = 0;
    gzipped[5] = 0;
    gzipped[6] = 0;
    gzipped[7] = 0;
    gzipped[9] = 0xff; // RFC 1952 unknown OS
  }
  const sha256 = `sha256:${createHash('sha256').update(gzipped).digest('hex')}`;
  return {
    bytes: new Uint8Array(gzipped),
    sha256,
    fileCount: files.length,
    uncompressedBytes: totalUncompressed,
    files: files.map((f) => f.path),
  };
}

/**
 * Parse a `.tgz` archive in memory with strict safety checks (rejects symlinks, hardlinks,
 * traversal paths, absolute paths, duplicate entries, and decompression bombs).
 */
export function parseTgzArchive(tgzBytes, options = {}) {
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const maxUncompressedBytes = options.maxUncompressedBytes ?? DEFAULT_MAX_UNCOMPRESSED_BYTES;
  let tarBytes;
  try {
    tarBytes = gunzipSync(Buffer.from(tgzBytes), { maxOutputLength: maxUncompressedBytes + TAR_BLOCK_SIZE * 4096 });
  } catch (error) {
    throw new BundleArchiveError('corrupt-archive', `Failed to decompress bundle archive: ${error.message}`);
  }
  if (tarBytes.byteLength % TAR_BLOCK_SIZE !== 0) {
    throw new BundleArchiveError('corrupt-archive', 'Decompressed tar stream is not aligned to 512-byte blocks');
  }

  const files = [];
  const seen = new Set();
  let offset = 0;
  let totalFileBytes = 0;
  let pendingPaxPath = null;

  while (offset + TAR_BLOCK_SIZE <= tarBytes.byteLength) {
    const header = tarBytes.subarray(offset, offset + TAR_BLOCK_SIZE);
    offset += TAR_BLOCK_SIZE;

    let allZero = true;
    for (let i = 0; i < TAR_BLOCK_SIZE; i += 1) {
      if (header[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) break;

    verifyTarChecksum(header);
    const typeFlag = String.fromCharCode(header[156] || 0x30);
    const size = readTarOctal(header, 124, 12);
    const paddedSize = Math.ceil(size / TAR_BLOCK_SIZE) * TAR_BLOCK_SIZE;
    if (offset + paddedSize > tarBytes.byteLength) {
      throw new BundleArchiveError('corrupt-archive', 'Tar entry payload extends past end of archive');
    }
    const payload = tarBytes.subarray(offset, offset + size);
    offset += paddedSize;

    // Support PAX extended path header ('x') safely for standard npm pack archives.
    if (typeFlag === 'x') {
      const paxText = payload.toString('utf8');
      const match = /\d+ path=([^\n]+)\n/u.exec(paxText);
      if (match) pendingPaxPath = match[1];
      continue;
    }
    if (typeFlag === 'g') {
      continue;
    }

    const prefix = readTarString(header, 345, 155);
    const name = readTarString(header, 0, 100);
    const rawPath = pendingPaxPath ?? (prefix ? `${prefix}/${name}` : name);
    pendingPaxPath = null;

    if (typeFlag === '5') {
      assertSafeArchiveEntryPath(rawPath);
      continue;
    }
    if (typeFlag !== '0' && typeFlag !== '\0') {
      throw new BundleArchiveError(
        'unsafe-entry-type',
        `Refusing non-regular tar entry (type "${typeFlag}") for ${rawPath}`,
      );
    }

    const safePath = assertSafeArchiveEntryPath(rawPath);
    if (!safePath) continue;
    if (seen.has(safePath)) {
      throw new BundleArchiveError('duplicate-entry', `Archive contains duplicate entry: ${safePath}`);
    }
    seen.add(safePath);

    if (files.length >= maxFiles) {
      throw new BundleArchiveError('too-many-files', `Archive exceeds maximum file count (${maxFiles})`);
    }
    totalFileBytes += size;
    if (totalFileBytes > maxUncompressedBytes) {
      throw new BundleArchiveError(
        'bundle-too-large',
        `Archive uncompressed size exceeds limit (${totalFileBytes} > ${maxUncompressedBytes} bytes)`,
      );
    }
    files.push({ path: safePath, bytes: new Uint8Array(payload) });
  }

  return files;
}

function ensureSafeDirNoSymlink(rootDir, targetDir) {
  const rel = relative(rootDir, targetDir);
  if (rel.startsWith('..') || resolve(rootDir, rel) !== resolve(targetDir)) {
    throw new BundleArchiveError('unsafe-entry-path', `Target directory escapes root: ${targetDir}`);
  }
  const parts = rel ? rel.split(sep).filter(Boolean) : [];
  let cursor = rootDir;
  for (const part of parts) {
    cursor = join(cursor, part);
    const st = lstatSync(cursor, { throwIfNoEntry: false });
    if (!st) {
      mkdirSync(cursor, { mode: 0o700 });
      chmodSync(cursor, 0o700);
    } else if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new BundleArchiveError('symlink-forbidden', `Refusing non-directory or symlink path: ${cursor}`);
    }
  }
}

/**
 * Extract a verified `.tgz` archive into `destDir` with strict traversal, symlink, and size checks.
 */
export function extractTgzArchiveSafely(tgzBytes, destDir, options = {}) {
  const rootDir = resolve(destDir);
  const files = parseTgzArchive(tgzBytes, options);
  const rootStat = lstatSync(rootDir, { throwIfNoEntry: false });
  if (!rootStat) {
    mkdirSync(rootDir, { recursive: true, mode: 0o700 });
  } else if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new BundleArchiveError('symlink-forbidden', `Extraction target must be a real directory: ${rootDir}`);
  }

  const extracted = [];
  for (const entry of files) {
    const absTarget = resolve(rootDir, entry.path);
    const relCheck = relative(rootDir, absTarget);
    if (!relCheck || relCheck.startsWith('..') || absTarget === rootDir) {
      throw new BundleArchiveError('unsafe-entry-path', `Entry escapes destination directory: ${entry.path}`);
    }
    ensureSafeDirNoSymlink(rootDir, dirname(absTarget));
    const existing = lstatSync(absTarget, { throwIfNoEntry: false });
    if (existing && (existing.isSymbolicLink() || !existing.isFile())) {
      throw new BundleArchiveError('symlink-forbidden', `Refusing to overwrite non-regular file: ${absTarget}`);
    }
    const fd = openSync(absTarget, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | constants.O_NOFOLLOW, 0o600);
    try {
      fchmodSync(fd, 0o600);
      writeFileSync(fd, entry.bytes);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    extracted.push(entry.path);
  }
  return { fileCount: extracted.length, files: extracted };
}
