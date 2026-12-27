import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { TextDecoder } from 'node:util';
import zlib from 'node:zlib';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');

export const SEMVER_REGEX = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
export const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;
export const UPSTREAM_REPO = 'Xpt0xZv/tvek';
export const NOTICES_FILENAME = 'THIRD-PARTY-NOTICES.txt';
export const MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024; // 64 MiB
export const MAX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024; // 128 MiB
export const MAX_NOTICES_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DOWNLOAD_TIMEOUT_MS = 30_000;
export const MAX_REDIRECTS = 5;

export const TARGETS = Object.freeze({
  'win32-x64': Object.freeze({
    target: 'win32-x64',
    triple: 'x86_64-pc-windows-msvc',
    archive: 'tvek-x86_64-pc-windows-msvc.zip',
    entry: 'tvek-x86_64-pc-windows-msvc/tvek.exe',
    binaryName: 'tvek.exe',
    format: 'zip',
    isWindows: true,
  }),
  'win32-arm64': Object.freeze({
    target: 'win32-arm64',
    triple: 'aarch64-pc-windows-msvc',
    archive: 'tvek-aarch64-pc-windows-msvc.zip',
    entry: 'tvek-aarch64-pc-windows-msvc/tvek.exe',
    binaryName: 'tvek.exe',
    format: 'zip',
    isWindows: true,
  }),
  'darwin-x64': Object.freeze({
    target: 'darwin-x64',
    triple: 'x86_64-apple-darwin',
    archive: 'tvek-x86_64-apple-darwin.tar.gz',
    entry: 'tvek-x86_64-apple-darwin/tvek',
    binaryName: 'tvek',
    format: 'tar.gz',
    isWindows: false,
  }),
  'darwin-arm64': Object.freeze({
    target: 'darwin-arm64',
    triple: 'aarch64-apple-darwin',
    archive: 'tvek-aarch64-apple-darwin.tar.gz',
    entry: 'tvek-aarch64-apple-darwin/tvek',
    binaryName: 'tvek',
    format: 'tar.gz',
    isWindows: false,
  }),
  'linux-x64': Object.freeze({
    target: 'linux-x64',
    triple: 'x86_64-unknown-linux-gnu',
    archive: 'tvek-x86_64-unknown-linux-gnu.tar.gz',
    entry: 'tvek-x86_64-unknown-linux-gnu/tvek',
    binaryName: 'tvek',
    format: 'tar.gz',
    isWindows: false,
  }),
  'linux-arm64': Object.freeze({
    target: 'linux-arm64',
    triple: 'aarch64-unknown-linux-gnu',
    archive: 'tvek-aarch64-unknown-linux-gnu.tar.gz',
    entry: 'tvek-aarch64-unknown-linux-gnu/tvek',
    binaryName: 'tvek',
    format: 'tar.gz',
    isWindows: false,
  }),
  'alpine-x64': Object.freeze({
    target: 'alpine-x64',
    triple: 'x86_64-unknown-linux-musl',
    archive: 'tvek-x86_64-unknown-linux-musl.tar.gz',
    entry: 'tvek-x86_64-unknown-linux-musl/tvek',
    binaryName: 'tvek',
    format: 'tar.gz',
    isWindows: false,
  }),
});

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function computeCrc32(buffer) {
  let crc = 0xffffffff;
  for (let i = 0; i < buffer.length; i++) {
    crc = CRC32_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function detectAlpineLinux() {
  if (process.platform !== 'linux') {
    return false;
  }
  try {
    return fs.existsSync('/etc/alpine-release');
  } catch {
    return false;
  }
}

export function validateVersion(rawVersion) {
  if (typeof rawVersion !== 'string') {
    throw new Error('Invalid tvek version: expected string.');
  }
  const normalized = rawVersion.replace(/^v/, '');
  if (!SEMVER_REGEX.test(normalized)) {
    throw new Error(
      `Invalid tvek SemVer version "${sanitizeLogText(rawVersion)}": expected X.Y.Z or X.Y.Z-prerelease.`,
    );
  }
  return normalized;
}

export function resolveVersion({
  cliVersion,
  envVersion = process.env.TVEK_VERSION,
  packageJsonPath = path.join(REPO_ROOT, 'package.json'),
} = {}) {
  if (cliVersion !== undefined && cliVersion !== null && cliVersion !== '') {
    return validateVersion(cliVersion);
  }
  if (envVersion !== undefined && envVersion !== null && envVersion.trim() !== '') {
    return validateVersion(envVersion);
  }
  if (fs.existsSync(packageJsonPath)) {
    const pkg = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
    if (typeof pkg.tvekVersion === 'string' && pkg.tvekVersion.trim() !== '') {
      return validateVersion(pkg.tvekVersion);
    }
  }
  throw new Error(
    `Missing pinned "tvekVersion" in "${packageJsonPath}" and no --version or TVEK_VERSION was provided.`,
  );
}

export function resolveTarget(
  explicitTarget,
  platform = process.platform,
  arch = process.arch,
  isAlpine = detectAlpineLinux(),
) {
  if (explicitTarget) {
    if (typeof explicitTarget !== 'string' || !Object.hasOwn(TARGETS, explicitTarget)) {
      throw new Error(
        `Unsupported target "${explicitTarget}". Supported targets: ${Object.keys(TARGETS).join(', ')}`,
      );
    }
    return TARGETS[explicitTarget];
  }

  let inferredKey;
  if (platform === 'linux' && isAlpine) {
    inferredKey = `alpine-${arch}`;
  } else {
    inferredKey = `${platform}-${arch}`;
  }

  if (!Object.hasOwn(TARGETS, inferredKey)) {
    throw new Error(
      `Unsupported host platform/arch "${inferredKey}". Supported targets: ${Object.keys(TARGETS).join(', ')}`,
    );
  }
  return TARGETS[inferredKey];
}

export function validateArchiveEntryPath(entryPath) {
  if (typeof entryPath !== 'string' || entryPath.length === 0) {
    throw new Error('Invalid archive entry path: empty path.');
  }
  if (entryPath.includes('\0')) {
    throw new Error('Unsafe archive entry path: null byte detected.');
  }
  if (entryPath.includes('\\')) {
    throw new Error(`Unsafe archive entry path "${entryPath}": backslashes are disallowed.`);
  }
  if (entryPath.startsWith('/')) {
    throw new Error(`Unsafe archive entry path "${entryPath}": leading slash is disallowed.`);
  }
  if (/^[A-Za-z]:/.test(entryPath)) {
    throw new Error(`Unsafe archive entry path "${entryPath}": Windows drive prefix is disallowed.`);
  }

  const trimmed = entryPath.endsWith('/') ? entryPath.slice(0, -1) : entryPath;
  if (trimmed.length === 0) {
    throw new Error(`Unsafe archive entry path "${entryPath}": root directory entry is disallowed.`);
  }

  const segments = trimmed.split('/');
  for (const segment of segments) {
    if (segment.length === 0 || segment === '.' || segment === '..') {
      throw new Error(
        `Unsafe archive entry path "${entryPath}": path traversal or empty segment "${segment}" is disallowed.`,
      );
    }
  }
  return trimmed;
}

export function parseSha256Sums(content) {
  if (typeof content !== 'string') {
    throw new Error('SHA256SUMS content must be a string.');
  }
  const digests = new Map();
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line.length === 0 || line.startsWith('#')) {
      continue;
    }
    if (line.length > 4096) {
      throw new Error(`Malformed SHA256SUMS entry at line ${i + 1}: exceeds maximum line length.`);
    }
    const match = /^([0-9a-fA-F]{64})\s+\*?([^\s/\\]+)$/.exec(line);
    if (!match) {
      throw new Error(`Malformed SHA256SUMS entry at line ${i + 1}: "${line}"`);
    }
    const hash = match[1].toLowerCase();
    const filename = match[2];
    const existing = digests.get(filename);
    if (existing !== undefined && existing !== hash) {
      throw new Error(`Conflicting SHA-256 digests in SHA256SUMS for "${filename}".`);
    }
    digests.set(filename, hash);
  }

  if (digests.size === 0) {
    throw new Error('SHA256SUMS did not contain any valid digest entries.');
  }
  return digests;
}

export function digestsEqual(hexA, hexB) {
  if (
    typeof hexA !== 'string' ||
    typeof hexB !== 'string' ||
    !/^[0-9a-fA-F]{64}$/.test(hexA) ||
    !/^[0-9a-fA-F]{64}$/.test(hexB)
  ) {
    return false;
  }
  const bufA = Buffer.from(hexA.toLowerCase(), 'hex');
  const bufB = Buffer.from(hexB.toLowerCase(), 'hex');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

export function validateTvekSha256Map(shaMap) {
  if (typeof shaMap !== 'object' || shaMap === null || Array.isArray(shaMap)) {
    throw new Error(
      'Invalid "tvekSha256" in package.json: expected an object mapping all 7 supported targets to 64-char lowercase hex SHA-256 digests.',
    );
  }

  const expectedKeys = Object.keys(TARGETS);
  const actualKeys = Object.keys(shaMap);

  for (const key of actualKeys) {
    if (!Object.hasOwn(TARGETS, key)) {
      throw new Error(
        `Invalid "tvekSha256" in package.json: unexpected extra target key "${key}".`,
      );
    }
  }

  const validated = Object.create(null);
  for (const targetKey of expectedKeys) {
    if (!Object.hasOwn(shaMap, targetKey)) {
      throw new Error(
        `Invalid "tvekSha256" in package.json: missing pinned digest for target "${targetKey}".`,
      );
    }
    const digest = shaMap[targetKey];
    if (typeof digest !== 'string' || !SHA256_HEX_REGEX.test(digest)) {
      throw new Error(
        `Invalid "tvekSha256" digest for "${targetKey}" in package.json: expected 64 lowercase hexadecimal characters.`,
      );
    }
    validated[targetKey] = digest;
  }

  return Object.freeze(validated);
}

export function validateNoticesSha256(rawValue, { required = false } = {}) {
  if (rawValue === null || rawValue === undefined) {
    if (required) {
      throw new Error(
        `Missing pinned digest for upstream ${NOTICES_FILENAME}: package.json "tvekNoticesSha256" is ${rawValue === null ? 'null' : 'missing'}. Pin the SHA-256 of upstream ${NOTICES_FILENAME} before running with --require-notices.`,
      );
    }
    return null;
  }
  if (typeof rawValue !== 'string' || !SHA256_HEX_REGEX.test(rawValue)) {
    throw new Error(
      `Invalid "tvekNoticesSha256" in package.json for upstream ${NOTICES_FILENAME}: expected null or 64 lowercase hexadecimal characters.`,
    );
  }
  return rawValue;
}

export function loadPackagePins(
  packageJsonPath = path.join(REPO_ROOT, 'package.json'),
  { requireNotices = false } = {},
) {
  if (!fs.existsSync(packageJsonPath)) {
    throw new Error(`Cannot load pinned tvek digests: "${packageJsonPath}" does not exist.`);
  }
  let pkg;
  try {
    pkg = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
  } catch (err) {
    throw new Error(`Failed to parse "${packageJsonPath}" as JSON.`, { cause: err });
  }
  if (typeof pkg !== 'object' || pkg === null || Array.isArray(pkg)) {
    throw new Error(`Invalid package.json at "${packageJsonPath}": expected JSON object.`);
  }

  const sha256Map = validateTvekSha256Map(pkg.tvekSha256);

  if (typeof pkg.tvekVersion !== 'string' || pkg.tvekVersion.trim() === '') {
    throw new Error(
      'Invalid or missing "tvekVersion" in package.json: no pinned digest; bump pins or use TVEK_LOCAL_BIN.',
    );
  }
  const pinnedVersion = validateVersion(pkg.tvekVersion);
  const noticesSha256 = validateNoticesSha256(pkg.tvekNoticesSha256, { required: requireNotices });

  return {
    pinnedVersion,
    sha256Map,
    noticesSha256,
  };
}

export function verifySha256(buffer, expectedHex) {
  if (!Buffer.isBuffer(buffer)) {
    throw new Error('verifySha256 expects a Buffer.');
  }
  if (typeof expectedHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(expectedHex)) {
    throw new Error(`Invalid expected SHA-256 hex digest: "${expectedHex}".`);
  }

  const actualDigest = crypto.createHash('sha256').update(buffer).digest();
  const expectedDigest = Buffer.from(expectedHex.toLowerCase(), 'hex');

  if (
    actualDigest.length !== expectedDigest.length ||
    !crypto.timingSafeEqual(actualDigest, expectedDigest)
  ) {
    throw new Error(
      `SHA-256 verification failed: expected ${expectedHex.toLowerCase()}, got ${actualDigest.toString('hex')}.`,
    );
  }
  return true;
}

function readTarString(buf, start, length) {
  const end = start + length;
  let nul = start;
  while (nul < end && buf[nul] !== 0) {
    nul++;
  }
  return buf.subarray(start, nul).toString('utf8');
}

function parseTarOctal(buf, start, length, fieldName) {
  const raw = readTarString(buf, start, length).trim();
  if (raw.length === 0) {
    return 0;
  }
  if (!/^[0-7]+$/.test(raw)) {
    throw new Error(`Invalid octal value "${raw}" in tar header field "${fieldName}".`);
  }
  const value = Number.parseInt(raw, 8);
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Out-of-range octal value "${raw}" in tar header field "${fieldName}".`);
  }
  return value;
}

function isZeroBlock(block) {
  for (let i = 0; i < block.length; i++) {
    if (block[i] !== 0) {
      return false;
    }
  }
  return true;
}

function verifyTarHeaderChecksum(header) {
  const expected = parseTarOctal(header, 148, 8, 'chksum');
  let unsignedSum = 0;
  let signedSum = 0;
  for (let i = 0; i < 512; i++) {
    const byte = i >= 148 && i < 156 ? 0x20 : header[i];
    unsignedSum += byte;
    signedSum += byte > 127 ? byte - 256 : byte;
  }
  if (unsignedSum !== expected && signedSum !== expected) {
    throw new Error(
      `Corrupt tar header checksum: expected ${expected}, computed ${unsignedSum}.`,
    );
  }
}

function parsePaxRecords(buffer) {
  const records = new Map();
  let offset = 0;
  const text = buffer.toString('utf8');
  while (offset < text.length) {
    const spaceIdx = text.indexOf(' ', offset);
    if (spaceIdx === -1) {
      break;
    }
    const lenStr = text.slice(offset, spaceIdx);
    const recordByteLen = Number.parseInt(lenStr, 10);
    if (!Number.isSafeInteger(recordByteLen) || recordByteLen <= 0) {
      throw new Error(`Invalid PAX extended header record length: "${lenStr}".`);
    }
    const slice = buffer.subarray(
      Buffer.byteLength(text.slice(0, offset), 'utf8'),
      Buffer.byteLength(text.slice(0, offset), 'utf8') + recordByteLen,
    );
    const recordStr = slice.toString('utf8');
    const eqOffset = recordStr.indexOf('=');
    const spOffset = recordStr.indexOf(' ');
    if (spOffset !== -1 && eqOffset > spOffset) {
      const key = recordStr.slice(spOffset + 1, eqOffset);
      const val = recordStr.endsWith('\n')
        ? recordStr.slice(eqOffset + 1, -1)
        : recordStr.slice(eqOffset + 1);
      records.set(key, val);
    }
    offset += recordStr.length;
  }
  return records;
}

function isNoticesEntryPath(normalizedEntryPath) {
  return path.posix.basename(normalizedEntryPath) === NOTICES_FILENAME;
}

function scanTarGzEntries(
  gzBuffer,
  {
    targetEntry,
    includeNotices = false,
    maxUncompressedBytes = MAX_UNCOMPRESSED_BYTES,
    maxNoticesBytes = MAX_NOTICES_BYTES,
  } = {},
) {
  if (!Buffer.isBuffer(gzBuffer)) {
    throw new Error('extractTarGzEntry expects a Buffer.');
  }
  const normalizedTarget =
    targetEntry !== undefined ? validateArchiveEntryPath(targetEntry) : undefined;
  const effectiveMaxNotices = Math.min(maxNoticesBytes, maxUncompressedBytes);
  const tarBuffer = zlib.gunzipSync(gzBuffer, { maxOutputLength: maxUncompressedBytes });

  let offset = 0;
  let pendingPaxPath = null;
  let pendingLongName = null;
  let binaryBytes = null;
  let noticesBytes = null;

  while (offset + 512 <= tarBuffer.length) {
    const header = tarBuffer.subarray(offset, offset + 512);
    if (isZeroBlock(header)) {
      break;
    }

    verifyTarHeaderChecksum(header);

    const size = parseTarOctal(header, 124, 12, 'size');
    if (size > maxUncompressedBytes) {
      throw new Error(`Tar entry exceeds maximum allowed uncompressed size (${size} bytes).`);
    }

    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    const paddedSize = Math.ceil(size / 512) * 512;
    const nextHeaderOffset = dataStart + paddedSize;

    if (dataEnd > tarBuffer.length || nextHeaderOffset > tarBuffer.length) {
      throw new Error('Truncated tar archive: entry payload exceeds archive length.');
    }

    const typeflagByte = header[156];
    const typeflag = typeflagByte === 0 ? '0' : String.fromCharCode(typeflagByte);

    if (typeflag === 'x') {
      const pax = parsePaxRecords(tarBuffer.subarray(dataStart, dataEnd));
      if (pax.has('path')) {
        pendingPaxPath = pax.get('path');
      }
      offset = nextHeaderOffset;
      continue;
    }

    if (typeflag === 'g') {
      offset = nextHeaderOffset;
      continue;
    }

    if (typeflag === 'L') {
      pendingLongName = readTarString(tarBuffer, dataStart, size);
      offset = nextHeaderOffset;
      continue;
    }

    if (
      typeflag === '1' ||
      typeflag === '2' ||
      typeflag === '3' ||
      typeflag === '4' ||
      typeflag === '6'
    ) {
      throw new Error(
        `Unsafe tar entry typeflag "${typeflag}" (links and special device nodes are forbidden).`,
      );
    }

    const magic = readTarString(header, 257, 6);
    const nameField = readTarString(header, 0, 100);
    const prefixField = magic.startsWith('ustar') ? readTarString(header, 345, 155) : '';
    const ustarPath = prefixField ? `${prefixField}/${nameField}` : nameField;

    const rawEntryPath = pendingPaxPath ?? pendingLongName ?? ustarPath;
    pendingPaxPath = null;
    pendingLongName = null;

    const normalizedEntryPath = validateArchiveEntryPath(rawEntryPath);

    if (typeflag === '0') {
      if (normalizedTarget !== undefined && normalizedEntryPath === normalizedTarget) {
        if (binaryBytes !== null) {
          throw new Error(`Duplicate binary entry "${normalizedTarget}" in tar archive.`);
        }
        binaryBytes = Buffer.from(tarBuffer.subarray(dataStart, dataEnd));
      } else if (includeNotices && isNoticesEntryPath(normalizedEntryPath)) {
        if (noticesBytes !== null) {
          throw new Error(`Duplicate notices entry "${NOTICES_FILENAME}" in tar archive.`);
        }
        if (size === 0) {
          throw new Error(
            `Empty notices entry "${sanitizeLogText(normalizedEntryPath)}" in tar archive.`,
          );
        }
        if (size > effectiveMaxNotices) {
          throw new Error(
            `Notices entry "${sanitizeLogText(normalizedEntryPath)}" exceeds maximum allowed size (${size} bytes).`,
          );
        }
        noticesBytes = Buffer.from(tarBuffer.subarray(dataStart, dataEnd));
      }
    } else if (typeflag !== '5') {
      throw new Error(`Unsupported tar entry typeflag "${typeflag}" for "${rawEntryPath}".`);
    }

    offset = nextHeaderOffset;
  }

  return { binaryBytes, noticesBytes };
}

export function extractTarGzEntry(
  gzBuffer,
  expectedEntry,
  maxUncompressedBytes = MAX_UNCOMPRESSED_BYTES,
) {
  const normalizedTarget = validateArchiveEntryPath(expectedEntry);
  const { binaryBytes } = scanTarGzEntries(gzBuffer, {
    targetEntry: normalizedTarget,
    includeNotices: false,
    maxUncompressedBytes,
  });
  if (binaryBytes === null) {
    throw new Error(`Expected binary entry "${normalizedTarget}" not found in tar.gz archive.`);
  }
  return binaryBytes;
}

export function parseZipCentralDirectoryBounds(zipBuffer, archiveLabel = 'zip archive') {
  if (!Buffer.isBuffer(zipBuffer)) {
    throw new Error(`Expected a Buffer for ${archiveLabel}.`);
  }
  if (zipBuffer.length < 22) {
    throw new Error(`Invalid ${archiveLabel}: buffer shorter than End of Central Directory record.`);
  }

  const minEocdOffset = Math.max(0, zipBuffer.length - 22 - 0xffff);
  let eocdOffset = -1;
  for (let i = zipBuffer.length - 22; i >= minEocdOffset; i--) {
    if (zipBuffer.readUInt32LE(i) === 0x06054b50) {
      const commentLen = zipBuffer.readUInt16LE(i + 20);
      if (i + 22 + commentLen === zipBuffer.length) {
        eocdOffset = i;
        break;
      }
    }
  }

  if (eocdOffset === -1) {
    throw new Error(`Invalid ${archiveLabel}: End of Central Directory signature not found.`);
  }

  const diskNumber = zipBuffer.readUInt16LE(eocdOffset + 4);
  const cdStartDisk = zipBuffer.readUInt16LE(eocdOffset + 6);
  const diskEntries = zipBuffer.readUInt16LE(eocdOffset + 8);
  const totalEntries = zipBuffer.readUInt16LE(eocdOffset + 10);
  const cdSize = zipBuffer.readUInt32LE(eocdOffset + 12);
  const cdOffset = zipBuffer.readUInt32LE(eocdOffset + 16);

  if (diskNumber !== 0 || cdStartDisk !== 0 || diskEntries !== totalEntries) {
    throw new Error(`Unsupported multi-disk ${archiveLabel}.`);
  }
  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new Error(`Unsupported ZIP64 ${archiveLabel}.`);
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new Error(`Corrupt ${archiveLabel}: Central Directory bounds exceed EOCD offset.`);
  }

  return {
    totalEntries,
    cdSize,
    cdOffset,
    cdEnd: cdOffset + cdSize,
  };
}

export function parseZipEntryMetadata(
  zipBuffer,
  cursor,
  cdEnd,
  entryIndex,
  archiveLabel = 'zip',
) {
  if (cursor + 46 > cdEnd || zipBuffer.readUInt32LE(cursor) !== 0x02014b50) {
    throw new Error(`Invalid Central Directory header at entry ${entryIndex}.`);
  }

  const flags = zipBuffer.readUInt16LE(cursor + 8);
  const compressionMethod = zipBuffer.readUInt16LE(cursor + 10);
  const expectedCrc32 = zipBuffer.readUInt32LE(cursor + 16);
  const compressedSize = zipBuffer.readUInt32LE(cursor + 20);
  const uncompressedSize = zipBuffer.readUInt32LE(cursor + 24);
  const fileNameLen = zipBuffer.readUInt16LE(cursor + 28);
  const extraLen = zipBuffer.readUInt16LE(cursor + 30);
  const commentLen = zipBuffer.readUInt16LE(cursor + 32);
  const externalAttrs = zipBuffer.readUInt32LE(cursor + 38);
  const localHeaderOffset = zipBuffer.readUInt32LE(cursor + 42);

  const headerEnd = cursor + 46 + fileNameLen + extraLen + commentLen;
  if (headerEnd > cdEnd) {
    throw new Error(`Truncated Central Directory entry at index ${entryIndex}.`);
  }

  if ((flags & 0x01) !== 0) {
    throw new Error(`Encrypted ${archiveLabel} entries are not supported.`);
  }

  const unixModeType = (externalAttrs >>> 16) & 0o170000;
  if (unixModeType === 0o120000) {
    throw new Error(`Unsafe ${archiveLabel} entry: symbolic links are forbidden.`);
  }
  if (unixModeType !== 0 && unixModeType !== 0o100000 && unixModeType !== 0o040000) {
    throw new Error(
      `Unsafe ${archiveLabel} entry: unsupported Unix file type 0o${unixModeType.toString(8)}.`,
    );
  }

  const rawNameBytes = zipBuffer.subarray(cursor + 46, cursor + 46 + fileNameLen);
  const rawName = rawNameBytes.toString('utf8');
  const normalizedName = validateArchiveEntryPath(rawName);
  const safeName = sanitizeLogText(rawName);

  if (unixModeType === 0o040000 && !rawName.endsWith('/')) {
    throw new Error(
      `Invalid ${archiveLabel} directory entry "${safeName}": directory mode requires a trailing "/".`,
    );
  }

  const isDirectory = rawName.endsWith('/');
  if (isDirectory && (compressedSize !== 0 || uncompressedSize !== 0)) {
    throw new Error(
      `Invalid ${archiveLabel} directory entry "${safeName}": directory entries must have zero size.`,
    );
  }

  return {
    headerEnd,
    compressionMethod,
    expectedCrc32,
    compressedSize,
    uncompressedSize,
    localHeaderOffset,
    rawNameBytes,
    rawName,
    normalizedName,
    isDirectory,
  };
}

export function readValidatedZipLocalPayload(
  zipBuffer,
  cdOffset,
  entry,
  archiveLabel = 'zip',
) {
  const {
    rawName,
    rawNameBytes,
    compressionMethod,
    compressedSize,
    localHeaderOffset,
    isDirectory,
  } = entry;
  const safeName = sanitizeLogText(rawName);

  if (
    localHeaderOffset + 30 > cdOffset ||
    zipBuffer.readUInt32LE(localHeaderOffset) !== 0x04034b50
  ) {
    throw new Error(`Invalid Local File Header for ${archiveLabel} entry "${safeName}".`);
  }

  const localFlags = zipBuffer.readUInt16LE(localHeaderOffset + 6);
  if ((localFlags & 0x01) !== 0) {
    throw new Error(`Encrypted ${archiveLabel} entries are not supported.`);
  }

  const localCompressionMethod = zipBuffer.readUInt16LE(localHeaderOffset + 8);
  if (localCompressionMethod !== compressionMethod) {
    throw new Error(
      `Local File Header compression method mismatch for ${archiveLabel} entry "${safeName}": CD=${compressionMethod}, LFH=${localCompressionMethod}.`,
    );
  }

  const localNameLen = zipBuffer.readUInt16LE(localHeaderOffset + 26);
  const localExtraLen = zipBuffer.readUInt16LE(localHeaderOffset + 28);
  const localNameStart = localHeaderOffset + 30;
  const localNameEnd = localNameStart + localNameLen;
  const dataStart = localNameEnd + localExtraLen;
  const dataEnd = dataStart + compressedSize;

  if (dataEnd > cdOffset) {
    throw new Error(
      `${archiveLabel} entry "${safeName}" payload overflows Central Directory.`,
    );
  }

  const localNameBytes = zipBuffer.subarray(localNameStart, localNameEnd);
  if (!rawNameBytes.equals(localNameBytes)) {
    const safeLocalName = sanitizeLogText(localNameBytes.toString('utf8'));
    throw new Error(
      `Local File Header filename mismatch for ${archiveLabel} entry "${safeName}": LFH specifies "${safeLocalName}".`,
    );
  }

  if (isDirectory && (localFlags & 0x08) === 0) {
    const localCompressedSize = zipBuffer.readUInt32LE(localHeaderOffset + 18);
    const localUncompressedSize = zipBuffer.readUInt32LE(localHeaderOffset + 22);
    if (localCompressedSize !== 0 || localUncompressedSize !== 0) {
      throw new Error(
        `Invalid ${archiveLabel} directory entry "${safeName}": Local File Header declares non-zero size.`,
      );
    }
  }

  return zipBuffer.subarray(dataStart, dataEnd);
}

export function inflateAndVerifyZipPayload(
  compressedSlice,
  entry,
  maxOutputLength,
  archiveLabel = 'zip',
) {
  const { rawName, compressionMethod, uncompressedSize, expectedCrc32 } = entry;
  const safeName = sanitizeLogText(rawName);

  let payload;
  if (compressionMethod === 0) {
    payload = compressedSlice;
  } else if (compressionMethod === 8) {
    payload = zlib.inflateRawSync(compressedSlice, {
      maxOutputLength: Math.max(1, maxOutputLength),
    });
  } else {
    throw new Error(
      `Unsupported ${archiveLabel} compression method ${compressionMethod} for "${safeName}".`,
    );
  }

  if (payload.length !== uncompressedSize) {
    throw new Error(
      `Uncompressed size mismatch for "${safeName}": expected ${uncompressedSize}, got ${payload.length}.`,
    );
  }

  if (payload.length > maxOutputLength) {
    throw new Error(
      `${archiveLabel} entry "${safeName}" exceeds maximum uncompressed size (${payload.length} bytes).`,
    );
  }

  const actualCrc32 = computeCrc32(payload);
  if (actualCrc32 !== expectedCrc32) {
    throw new Error(
      `CRC-32 mismatch for "${safeName}": expected 0x${expectedCrc32.toString(16)}, got 0x${actualCrc32.toString(16)}.`,
    );
  }

  return payload;
}

function scanZipEntries(
  zipBuffer,
  {
    targetEntry,
    includeNotices = false,
    maxUncompressedBytes = MAX_UNCOMPRESSED_BYTES,
    maxNoticesBytes = MAX_NOTICES_BYTES,
  } = {},
) {
  if (!Buffer.isBuffer(zipBuffer)) {
    throw new Error('extractZipEntry expects a Buffer.');
  }
  const normalizedTarget =
    targetEntry !== undefined ? validateArchiveEntryPath(targetEntry) : undefined;
  const effectiveMaxNotices = Math.min(maxNoticesBytes, maxUncompressedBytes);
  const { totalEntries, cdOffset, cdEnd } = parseZipCentralDirectoryBounds(
    zipBuffer,
    'zip archive',
  );

  let cursor = cdOffset;
  let binaryBytes = null;
  let noticesBytes = null;

  for (let i = 0; i < totalEntries; i++) {
    const entry = parseZipEntryMetadata(zipBuffer, cursor, cdEnd, i, 'zip');
    const compressedSlice = readValidatedZipLocalPayload(zipBuffer, cdOffset, entry, 'zip');

    if (!entry.isDirectory) {
      if (normalizedTarget !== undefined && entry.normalizedName === normalizedTarget) {
        if (binaryBytes !== null) {
          throw new Error(`Duplicate binary entry "${normalizedTarget}" in zip archive.`);
        }
        if (entry.uncompressedSize > maxUncompressedBytes) {
          throw new Error(
            `Zip entry "${sanitizeLogText(entry.rawName)}" exceeds maximum uncompressed size (${entry.uncompressedSize} bytes).`,
          );
        }

        const payload = inflateAndVerifyZipPayload(
          compressedSlice,
          entry,
          maxUncompressedBytes,
          'zip',
        );
        binaryBytes = entry.compressionMethod === 0 ? Buffer.from(payload) : payload;
      } else if (includeNotices && isNoticesEntryPath(entry.normalizedName)) {
        if (noticesBytes !== null) {
          throw new Error(`Duplicate notices entry "${NOTICES_FILENAME}" in zip archive.`);
        }
        if (entry.uncompressedSize === 0) {
          throw new Error(
            `Empty notices entry "${sanitizeLogText(entry.normalizedName)}" in zip archive.`,
          );
        }
        if (entry.uncompressedSize > effectiveMaxNotices) {
          throw new Error(
            `Notices entry "${sanitizeLogText(entry.normalizedName)}" exceeds maximum allowed size (${entry.uncompressedSize} bytes).`,
          );
        }

        const payload = inflateAndVerifyZipPayload(
          compressedSlice,
          entry,
          effectiveMaxNotices,
          'zip',
        );
        if (payload.length === 0) {
          throw new Error(
            `Empty notices entry "${sanitizeLogText(entry.normalizedName)}" in zip archive.`,
          );
        }
        noticesBytes = entry.compressionMethod === 0 ? Buffer.from(payload) : payload;
      }
    }

    cursor = entry.headerEnd;
  }

  if (cursor !== cdEnd) {
    throw new Error('Corrupt zip archive: Central Directory size does not match parsed entries.');
  }

  return { binaryBytes, noticesBytes };
}

export function extractZipEntry(
  zipBuffer,
  expectedEntry,
  maxUncompressedBytes = MAX_UNCOMPRESSED_BYTES,
) {
  const normalizedTarget = validateArchiveEntryPath(expectedEntry);
  const { binaryBytes } = scanZipEntries(zipBuffer, {
    targetEntry: normalizedTarget,
    includeNotices: false,
    maxUncompressedBytes,
  });
  if (binaryBytes === null) {
    throw new Error(`Expected binary entry "${normalizedTarget}" not found in zip archive.`);
  }
  return binaryBytes;
}

export function extractOptionalNotices(
  archiveBuffer,
  format,
  {
    maxUncompressedBytes = MAX_UNCOMPRESSED_BYTES,
    maxNoticesBytes = MAX_NOTICES_BYTES,
  } = {},
) {
  if (format === 'zip') {
    return scanZipEntries(archiveBuffer, {
      includeNotices: true,
      maxUncompressedBytes,
      maxNoticesBytes,
    }).noticesBytes;
  }
  if (format === 'tar.gz') {
    return scanTarGzEntries(archiveBuffer, {
      includeNotices: true,
      maxUncompressedBytes,
      maxNoticesBytes,
    }).noticesBytes;
  }
  throw new Error(`Unsupported archive format "${sanitizeLogText(format)}".`);
}

export function extractArchiveBundle(
  archiveBuffer,
  targetInfo,
  {
    includeNotices = false,
    maxUncompressedBytes = MAX_UNCOMPRESSED_BYTES,
    maxNoticesBytes = MAX_NOTICES_BYTES,
  } = {},
) {
  const normalizedTarget = validateArchiveEntryPath(targetInfo.entry);
  let result;
  if (targetInfo.format === 'zip') {
    result = scanZipEntries(archiveBuffer, {
      targetEntry: normalizedTarget,
      includeNotices,
      maxUncompressedBytes,
      maxNoticesBytes,
    });
  } else if (targetInfo.format === 'tar.gz') {
    result = scanTarGzEntries(archiveBuffer, {
      targetEntry: normalizedTarget,
      includeNotices,
      maxUncompressedBytes,
      maxNoticesBytes,
    });
  } else {
    throw new Error(`Unsupported archive format "${sanitizeLogText(targetInfo.format)}".`);
  }

  if (result.binaryBytes === null) {
    throw new Error(
      `Expected binary entry "${normalizedTarget}" not found in ${targetInfo.format} archive.`,
    );
  }
  return result;
}

export function isAllowedDownloadUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:') {
    return false;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return false;
  }
  const host = parsed.hostname.toLowerCase();
  return host === 'github.com' || host.endsWith('.githubusercontent.com');
}

export function downloadHttpsBuffer(
  rawUrl,
  {
    maxBytes = MAX_DOWNLOAD_BYTES,
    timeoutMs = DOWNLOAD_TIMEOUT_MS,
    maxRedirects = MAX_REDIRECTS,
  } = {},
) {
  return new Promise((resolve, reject) => {
    const requestUrl = (currentUrl, redirectsRemaining) => {
      if (!isAllowedDownloadUrl(currentUrl)) {
        reject(
          new Error(
            `Blocked download URL "${currentUrl}": only HTTPS github.com and *.githubusercontent.com are permitted.`,
          ),
        );
        return;
      }

      const req = https.get(
        currentUrl,
        {
          minVersion: 'TLSv1.2',
          headers: {
            'User-Agent': 'tvek-vscode-binary-fetcher/0.1.0',
            Accept: 'application/octet-stream, text/plain, */*',
          },
        },
        (res) => {
          const status = res.statusCode ?? 0;

          if (status === 301 || status === 302 || status === 303 || status === 307 || status === 308) {
            res.resume();
            if (redirectsRemaining <= 0) {
              reject(new Error(`Exceeded maximum redirect count (${maxRedirects}) for "${rawUrl}".`));
              return;
            }
            const location = res.headers.location;
            if (!location) {
              reject(new Error(`Redirect response (${status}) missing Location header.`));
              return;
            }
            const nextUrl = new URL(location, currentUrl).toString();
            requestUrl(nextUrl, redirectsRemaining - 1);
            return;
          }

          if (status !== 200) {
            res.resume();
            reject(new Error(`HTTP ${status} while fetching "${currentUrl}".`));
            return;
          }

          const contentLengthHeader = res.headers['content-length'];
          if (contentLengthHeader !== undefined) {
            const declaredLength = Number.parseInt(String(contentLengthHeader), 10);
            if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
              res.destroy();
              reject(
                new Error(
                  `Response Content-Length (${declaredLength} bytes) exceeds ceiling (${maxBytes} bytes).`,
                ),
              );
              return;
            }
          }

          const chunks = [];
          let totalBytes = 0;

          res.on('data', (chunk) => {
            totalBytes += chunk.length;
            if (totalBytes > maxBytes) {
              res.destroy(
                new Error(`Download exceeded maximum allowed size (${maxBytes} bytes).`),
              );
              return;
            }
            chunks.push(chunk);
          });

          res.on('end', () => {
            resolve(Buffer.concat(chunks, totalBytes));
          });

          res.on('error', (err) => {
            reject(err);
          });
        },
      );

      req.setTimeout(timeoutMs, () => {
        req.destroy(new Error(`HTTPS request timed out after ${timeoutMs} ms: "${currentUrl}".`));
      });

      req.on('error', (err) => {
        reject(err);
      });
    };

    requestUrl(rawUrl, maxRedirects);
  });
}

function writeFileAtomically(payload, destPath, mode, { chmodAfterRename = false } = {}) {
  const dir = path.dirname(destPath);
  const baseName = path.basename(destPath);
  fs.mkdirSync(dir, { recursive: true });

  const tmpName = `.${baseName}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const tmpPath = path.join(dir, tmpName);

  try {
    const fd = fs.openSync(tmpPath, 'wx', mode);
    try {
      fs.writeFileSync(fd, payload);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }

    if (chmodAfterRename) {
      fs.chmodSync(tmpPath, mode);
    }

    fs.renameSync(tmpPath, destPath);

    if (chmodAfterRename) {
      fs.chmodSync(destPath, mode);
    }
  } catch (err) {
    fs.rmSync(tmpPath, { force: true });
    throw err;
  }

  return destPath;
}

function stageBinaryBufferAtomically(payload, outDir, targetInfo) {
  fs.mkdirSync(outDir, { recursive: true });

  const staleSibling = path.join(outDir, targetInfo.isWindows ? 'tvek' : 'tvek.exe');
  fs.rmSync(staleSibling, { force: true });

  const destPath = path.join(outDir, targetInfo.binaryName);
  const mode = targetInfo.isWindows ? 0o666 : 0o755;
  return writeFileAtomically(payload, destPath, mode, {
    chmodAfterRename: !targetInfo.isWindows,
  });
}

function readLocalBinaryPayload(localBin) {
  const resolvedLocal = path.resolve(localBin.trim());
  let fd;
  try {
    fd = fs.openSync(resolvedLocal, fs.constants.O_RDONLY);
  } catch (err) {
    if (err && typeof err === 'object' && 'code' in err && err.code === 'EISDIR') {
      throw new Error(`TVEK_LOCAL_BIN is not a regular file: "${resolvedLocal}".`, {
        cause: err,
      });
    }
    throw new Error(`TVEK_LOCAL_BIN does not exist: "${resolvedLocal}".`, {
      cause: err,
    });
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error(`TVEK_LOCAL_BIN is not a regular file: "${resolvedLocal}".`);
    }
    if (stat.size === 0 || stat.size > MAX_UNCOMPRESSED_BYTES) {
      throw new Error(`TVEK_LOCAL_BIN has invalid file size (${stat.size} bytes).`);
    }
    const payload = Buffer.allocUnsafe(stat.size);
    let totalRead = 0;
    while (totalRead < stat.size) {
      const bytesRead = fs.readSync(fd, payload, totalRead, stat.size - totalRead, totalRead);
      if (bytesRead === 0) {
        break;
      }
      totalRead += bytesRead;
    }
    if (totalRead !== stat.size) {
      throw new Error(
        `TVEK_LOCAL_BIN truncated during read: expected ${stat.size} bytes, got ${totalRead} bytes.`,
      );
    }
    return payload;
  } finally {
    fs.closeSync(fd);
  }
}

export function normalizeNoticesBuffer(rawBytes) {
  if (!Buffer.isBuffer(rawBytes) || rawBytes.length === 0) {
    throw new Error(`Upstream ${NOTICES_FILENAME} is empty or invalid.`);
  }
  if (rawBytes.length > MAX_NOTICES_BYTES) {
    throw new Error(
      `Upstream ${NOTICES_FILENAME} exceeds maximum allowed size (${rawBytes.length} bytes).`,
    );
  }
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(rawBytes);
  } catch (err) {
    throw new Error(`Upstream ${NOTICES_FILENAME} is not valid UTF-8.`, { cause: err });
  }
  if (text.includes('\0')) {
    throw new Error(`Upstream ${NOTICES_FILENAME} contains a disallowed NUL byte.`);
  }
  return Buffer.from(text.replace(/\r\n/g, '\n'), 'utf8');
}

function verifyNoticesBuffer(rawNoticesBytes, noticesSha256, sumsMap, resolvedVer) {
  if (!Buffer.isBuffer(rawNoticesBytes) || rawNoticesBytes.length === 0) {
    throw new Error(
      `Upstream ${NOTICES_FILENAME} for v${resolvedVer} is empty or invalid.`,
    );
  }
  if (rawNoticesBytes.length > MAX_NOTICES_BYTES) {
    throw new Error(
      `Upstream ${NOTICES_FILENAME} for v${resolvedVer} exceeds maximum allowed size (${rawNoticesBytes.length} bytes).`,
    );
  }
  const normalizedBytes = normalizeNoticesBuffer(rawNoticesBytes);
  verifySha256(normalizedBytes, noticesSha256);
  const sumsNoticesSha = sumsMap.get(NOTICES_FILENAME);
  if (sumsNoticesSha !== undefined) {
    const rawSha = crypto.createHash('sha256').update(rawNoticesBytes).digest('hex');
    const normalizedSha = crypto.createHash('sha256').update(normalizedBytes).digest('hex');
    if (
      !digestsEqual(sumsNoticesSha, rawSha) &&
      !digestsEqual(sumsNoticesSha, normalizedSha)
    ) {
      throw new Error(
        `SHA256SUMS digest drift for "${NOTICES_FILENAME}" (v${resolvedVer}): SHA256SUMS lists ${sumsNoticesSha}, expected pinned ${noticesSha256}.`,
      );
    }
  }
  return normalizedBytes;
}

function verifyDownloadedArchive(archiveBytes, sumsBytes, targetInfo, pinnedArchiveSha256, resolvedVer) {
  verifySha256(archiveBytes, pinnedArchiveSha256);
  const sumsMap = parseSha256Sums(sumsBytes.toString('utf8'));
  const sumsArchiveSha256 = sumsMap.get(targetInfo.archive);
  if (!sumsArchiveSha256) {
    throw new Error(
      `Archive "${targetInfo.archive}" was not listed in SHA256SUMS for v${resolvedVer}.`,
    );
  }
  if (!digestsEqual(sumsArchiveSha256, pinnedArchiveSha256)) {
    throw new Error(
      `SHA256SUMS digest drift for "${targetInfo.archive}" (v${resolvedVer}): SHA256SUMS lists ${sumsArchiveSha256}, expected pinned ${pinnedArchiveSha256}.`,
    );
  }
  return sumsMap;
}

function assertPinnedVersionMatches(resolvedVer, pinnedVersion) {
  if (resolvedVer !== pinnedVersion) {
    throw new Error(
      `Requested tvek version "${resolvedVer}" does not match package.json tvekVersion "${pinnedVersion}": no pinned digest; bump pins or use TVEK_LOCAL_BIN.`,
    );
  }
}

export async function fetchOrStageBinary({
  target,
  version,
  envVersion = process.env.TVEK_VERSION,
  outDir = path.join(REPO_ROOT, 'bundled', 'bin'),
  noticesPath,
  requireNotices = false,
  packageJsonPath = path.join(REPO_ROOT, 'package.json'),
  localBin = process.env.TVEK_LOCAL_BIN,
  downloadFn = downloadHttpsBuffer,
} = {}) {
  const targetInfo = resolveTarget(target);
  const resolvedOutDir = path.resolve(outDir);
  const resolvedNoticesPath = noticesPath
    ? path.resolve(noticesPath)
    : path.join(path.dirname(resolvedOutDir), NOTICES_FILENAME);

  if (typeof localBin === 'string' && localBin.trim() !== '') {
    const payload = readLocalBinaryPayload(localBin);
    if (!requireNotices) {
      const destPath = stageBinaryBufferAtomically(payload, resolvedOutDir, targetInfo);
      return {
        destPath,
        target: targetInfo.target,
        version: 'local',
        source: 'local',
      };
    }

    const { pinnedVersion, sha256Map, noticesSha256 } = loadPackagePins(packageJsonPath, {
      requireNotices: true,
    });
    const resolvedVer = resolveVersion({ cliVersion: version, envVersion, packageJsonPath });
    assertPinnedVersionMatches(resolvedVer, pinnedVersion);

    const pinnedArchiveSha256 = sha256Map[targetInfo.target];
    const baseUrl = `https://github.com/${UPSTREAM_REPO}/releases/download/v${resolvedVer}`;
    const [sumsBytes, archiveBytes] = await Promise.all([
      downloadFn(`${baseUrl}/SHA256SUMS`),
      downloadFn(`${baseUrl}/${targetInfo.archive}`),
    ]);
    const sumsMap = verifyDownloadedArchive(
      archiveBytes,
      sumsBytes,
      targetInfo,
      pinnedArchiveSha256,
      resolvedVer,
    );

    let noticesBytes = extractOptionalNotices(archiveBytes, targetInfo.format);
    if (noticesBytes === null) {
      noticesBytes = await downloadFn(`${baseUrl}/${NOTICES_FILENAME}`);
    }
    const normalizedNoticesBytes = verifyNoticesBuffer(
      noticesBytes,
      noticesSha256,
      sumsMap,
      resolvedVer,
    );

    const destPath = stageBinaryBufferAtomically(payload, resolvedOutDir, targetInfo);
    writeFileAtomically(normalizedNoticesBytes, resolvedNoticesPath, 0o644);
    return {
      destPath,
      target: targetInfo.target,
      version: 'local',
      source: 'local',
      noticesPath: resolvedNoticesPath,
      noticesSha256,
    };
  }

  // (1) Load and validate ENTIRE tvekSha256 map + tvekVersion + tvekNoticesSha256 before any network call
  const { pinnedVersion, sha256Map, noticesSha256 } = loadPackagePins(packageJsonPath, {
    requireNotices,
  });

  // (2) Reject any version override not matching pkg.tvekVersion before any network call
  const resolvedVer = resolveVersion({ cliVersion: version, envVersion, packageJsonPath });
  assertPinnedVersionMatches(resolvedVer, pinnedVersion);

  const pinnedArchiveSha256 = sha256Map[targetInfo.target];
  const shouldFetchNotices = Boolean(requireNotices) || noticesSha256 !== null;

  // (3) Download SHA256SUMS and target archive
  const baseUrl = `https://github.com/${UPSTREAM_REPO}/releases/download/v${resolvedVer}`;
  const sumsUrl = `${baseUrl}/SHA256SUMS`;
  const archiveUrl = `${baseUrl}/${targetInfo.archive}`;

  const [sumsBytes, archiveBytes] = await Promise.all([
    downloadFn(sumsUrl),
    downloadFn(archiveUrl),
  ]);

  // (4) Verify archive digest against pinned tvekSha256[target] and SHA256SUMS (fail closed on drift)
  const sumsMap = verifyDownloadedArchive(
    archiveBytes,
    sumsBytes,
    targetInfo,
    pinnedArchiveSha256,
    resolvedVer,
  );

  // (5) Extract binary (and bundled notices if needed) in memory in a single pass
  const { binaryBytes, noticesBytes: archiveNoticesBytes } = extractArchiveBundle(
    archiveBytes,
    targetInfo,
    { includeNotices: shouldFetchNotices },
  );

  let noticesBytes = archiveNoticesBytes;
  if (shouldFetchNotices) {
    if (noticesBytes === null) {
      noticesBytes = await downloadFn(`${baseUrl}/${NOTICES_FILENAME}`);
    }
    noticesBytes = verifyNoticesBuffer(noticesBytes, noticesSha256, sumsMap, resolvedVer);
  }

  // (6) Only then atomically stage outputs
  const destPath = stageBinaryBufferAtomically(binaryBytes, resolvedOutDir, targetInfo);
  if (shouldFetchNotices) {
    writeFileAtomically(noticesBytes, resolvedNoticesPath, 0o644);
  }

  return {
    destPath,
    target: targetInfo.target,
    version: resolvedVer,
    sha256: pinnedArchiveSha256,
    source: 'release',
    ...(shouldFetchNotices
      ? { noticesPath: resolvedNoticesPath, noticesSha256 }
      : {}),
  };
}

function parseCliArgs(argv) {
  let target;
  let version;
  let outDir;
  let requireNotices = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--target') {
      target = argv[++i];
      if (!target) {
        throw new Error('Missing value for --target.');
      }
    } else if (arg.startsWith('--target=')) {
      target = arg.slice('--target='.length);
    } else if (arg === '--version') {
      version = argv[++i];
      if (!version) {
        throw new Error('Missing value for --version.');
      }
    } else if (arg.startsWith('--version=')) {
      version = arg.slice('--version='.length);
    } else if (arg === '--out-dir') {
      outDir = argv[++i];
      if (!outDir) {
        throw new Error('Missing value for --out-dir.');
      }
    } else if (arg.startsWith('--out-dir=')) {
      outDir = arg.slice('--out-dir='.length);
    } else if (arg === '--require-notices') {
      requireNotices = true;
    } else {
      throw new Error(`Unknown CLI argument: "${arg}".`);
    }
  }

  return {
    target,
    version,
    outDir: outDir ? path.resolve(outDir) : undefined,
    requireNotices,
  };
}

export function sanitizeLogText(value) {
  const crlfFree = String(value).replace(/[\r\n]/g, ' ');
  let cleanStart = 0;
  let parts = null;

  for (let i = 0; i < crlfFree.length; i++) {
    const code = crlfFree.charCodeAt(i);
    if (
      code < 0x20 ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      if (parts === null) {
        parts = [];
      }
      if (i > cleanStart) {
        parts.push(crlfFree.slice(cleanStart, i));
      }
      cleanStart = i + 1;
    }
  }

  if (parts === null) {
    return crlfFree;
  }
  if (cleanStart < crlfFree.length) {
    parts.push(crlfFree.slice(cleanStart));
  }
  return parts.join('');
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isMainModule) {
  try {
    const cliOptions = parseCliArgs(process.argv.slice(2));
    const result = await fetchOrStageBinary(cliOptions);
    const safeVersion = sanitizeLogText(result.version);
    const safeTarget = sanitizeLogText(result.target);
    const safeSource = sanitizeLogText(result.source);
    const safeDestPath = sanitizeLogText(result.destPath);
    console.log(
      `Staged tvek (${safeVersion}, target=${safeTarget}, source=${safeSource}) -> ${safeDestPath}`,
    );
  } catch (err) {
    const message = sanitizeLogText(err instanceof Error ? err.message : String(err)).replace(
      /[\r\n]/g,
      ' ',
    );
    console.error(`[fetch-binary] ERROR: ${message}`);
    process.exitCode = 1;
  }
}
