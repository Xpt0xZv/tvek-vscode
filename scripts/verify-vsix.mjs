import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  inflateAndVerifyZipPayload,
  parseZipCentralDirectoryBounds,
  parseZipEntryMetadata,
  readValidatedZipLocalPayload,
  resolveTarget,
  sanitizeLogText,
  validateArchiveEntryPath,
} from './fetch-binary.mjs';

export const MAX_VSIX_FILE_BYTES = 256 * 1024 * 1024;
export const MAX_VSIX_UNCOMPRESSED_BYTES = 256 * 1024 * 1024;
export const NOTICES_VSIX_ENTRY = 'extension/bundled/THIRD-PARTY-NOTICES.txt';
export const LICENSE_ENTRY_REGEX = /^extension\/license[^/]*$/i;
export const REQUIRED_CORE_ENTRIES = Object.freeze([
  '[Content_Types].xml',
  'extension.vsixmanifest',
  'extension/package.json',
  'extension/dist/extension.js',
]);

const FORBIDDEN_SEGMENTS = new Set(['node_modules', 'src', 'test', 'out-test', 'scripts']);
const TMP_ARTIFACT_REGEX = /\.tvek.*\.tmp-/;
const ALLOWED_DIR_PREFIXES = new Set([
  'extension',
  'extension/dist',
  'extension/bundled',
  'extension/bundled/bin',
  'extension/images',
]);

function assertNoForbiddenPathPattern(normalizedName) {
  if (TMP_ARTIFACT_REGEX.test(normalizedName)) {
    throw new Error(`Forbidden temporary artifact in VSIX: "${normalizedName}".`);
  }
  const segments = normalizedName.split('/');
  for (const segment of segments) {
    if (FORBIDDEN_SEGMENTS.has(segment)) {
      throw new Error(
        `Forbidden directory segment "${segment}" in VSIX entry "${normalizedName}".`,
      );
    }
  }
}

function isAllowedDirectoryEntry(normalizedName) {
  if (ALLOWED_DIR_PREFIXES.has(normalizedName)) {
    return true;
  }
  return normalizedName.startsWith('extension/dist/');
}

function isAllowedFileEntry(normalizedName, expectedBinaryEntry) {
  if (
    normalizedName === '[Content_Types].xml' ||
    normalizedName === 'extension.vsixmanifest' ||
    normalizedName === 'extension/package.json' ||
    normalizedName === 'extension/images/icon.png' ||
    normalizedName === NOTICES_VSIX_ENTRY ||
    normalizedName === expectedBinaryEntry
  ) {
    return true;
  }
  if (/^extension\/readme\.md$/i.test(normalizedName)) {
    return true;
  }
  if (/^extension\/changelog\.md$/i.test(normalizedName)) {
    return true;
  }
  if (LICENSE_ENTRY_REGEX.test(normalizedName)) {
    return true;
  }
  if (normalizedName.startsWith('extension/dist/') && normalizedName.length > 'extension/dist/'.length) {
    return true;
  }
  return false;
}

export function parseZipCentralDirectory(
  zipBuffer,
  { maxUncompressedBytes = MAX_VSIX_UNCOMPRESSED_BYTES } = {},
) {
  if (!Buffer.isBuffer(zipBuffer)) {
    throw new Error('parseZipCentralDirectory expects a Buffer.');
  }

  const { totalEntries, cdOffset, cdEnd } = parseZipCentralDirectoryBounds(
    zipBuffer,
    'VSIX zip',
  );

  let cursor = cdOffset;
  let totalUncompressed = 0;
  const entries = [];

  for (let i = 0; i < totalEntries; i++) {
    const entry = parseZipEntryMetadata(zipBuffer, cursor, cdEnd, i, 'VSIX zip');
    const compressedSlice = readValidatedZipLocalPayload(zipBuffer, cdOffset, entry, 'VSIX zip');

    if (entry.isDirectory) {
      entries.push({
        name: entry.normalizedName,
        isDirectory: true,
        uncompressedSize: 0,
      });
      cursor = entry.headerEnd;
      continue;
    }

    const remainingBytes = maxUncompressedBytes - totalUncompressed;
    if (entry.uncompressedSize > remainingBytes) {
      throw new Error(
        `VSIX uncompressed contents exceed maximum allowed budget (${maxUncompressedBytes} bytes).`,
      );
    }

    const payload = inflateAndVerifyZipPayload(
      compressedSlice,
      entry,
      remainingBytes,
      'VSIX zip',
    );
    if (totalUncompressed + payload.length > maxUncompressedBytes) {
      throw new Error(
        `VSIX uncompressed contents exceed maximum allowed budget (${maxUncompressedBytes} bytes).`,
      );
    }

    totalUncompressed += payload.length;
    entries.push({
      name: entry.normalizedName,
      isDirectory: false,
      uncompressedSize: payload.length,
    });

    cursor = entry.headerEnd;
  }

  if (cursor !== cdEnd) {
    throw new Error('Corrupt VSIX zip: Central Directory size does not match parsed entries.');
  }

  return entries;
}

export function verifyVsixEntries(entries, { target, release = false } = {}) {
  const targetInfo = resolveTarget(target);
  const expectedBinaryEntry = `extension/bundled/bin/${targetInfo.binaryName}`;

  if (!Array.isArray(entries)) {
    throw new Error('verifyVsixEntries expects an array of entries.');
  }

  const seenFiles = new Set();
  const bundledBinEntries = [];
  let hasLicense = false;

  for (const rawEntry of entries) {
    const rawName = typeof rawEntry === 'string' ? rawEntry : rawEntry?.name;
    const isDirectory =
      typeof rawEntry === 'string'
        ? rawEntry.endsWith('/')
        : Boolean(rawEntry?.isDirectory);
    const uncompressedSize =
      typeof rawEntry === 'string' ? undefined : rawEntry?.uncompressedSize;

    const normalizedName = validateArchiveEntryPath(rawName);
    assertNoForbiddenPathPattern(normalizedName);

    if (isDirectory) {
      if (!isAllowedDirectoryEntry(normalizedName)) {
        throw new Error(`Disallowed VSIX directory entry outside allowlist: "${normalizedName}".`);
      }
      continue;
    }

    if (seenFiles.has(normalizedName)) {
      throw new Error(`Duplicate VSIX entry "${normalizedName}".`);
    }
    seenFiles.add(normalizedName);

    if (normalizedName.startsWith('extension/bundled/bin/')) {
      bundledBinEntries.push(normalizedName);
      if (normalizedName !== expectedBinaryEntry) {
        throw new Error(
          `Unexpected bundled binary entry "${normalizedName}" for target "${targetInfo.target}" (expected only "${expectedBinaryEntry}").`,
        );
      }
    } else if (!isAllowedFileEntry(normalizedName, expectedBinaryEntry)) {
      throw new Error(`Disallowed VSIX entry outside allowlist: "${normalizedName}".`);
    }

    const isLicense = LICENSE_ENTRY_REGEX.test(normalizedName);
    if (isLicense) {
      hasLicense = true;
    }

    if (
      uncompressedSize !== undefined &&
      uncompressedSize === 0 &&
      (REQUIRED_CORE_ENTRIES.includes(normalizedName) ||
        normalizedName === expectedBinaryEntry ||
        normalizedName === NOTICES_VSIX_ENTRY ||
        isLicense)
    ) {
      throw new Error(`Required VSIX entry "${normalizedName}" must not be empty.`);
    }
  }

  for (const requiredEntry of REQUIRED_CORE_ENTRIES) {
    if (!seenFiles.has(requiredEntry)) {
      throw new Error(`Missing required VSIX entry: "${requiredEntry}".`);
    }
  }

  if (bundledBinEntries.length === 0) {
    throw new Error(`Missing required target binary in VSIX: "${expectedBinaryEntry}".`);
  }
  if (bundledBinEntries.length !== 1 || bundledBinEntries[0] !== expectedBinaryEntry) {
    throw new Error(
      `Expected exactly one bundled binary "${expectedBinaryEntry}", found: ${bundledBinEntries.join(', ')}.`,
    );
  }

  if (!hasLicense) {
    throw new Error(
      'Missing required license file in VSIX (expected at least one non-empty "extension/LICENSE*" entry).',
    );
  }

  const hasNotices = seenFiles.has(NOTICES_VSIX_ENTRY);
  if (release && !hasNotices) {
    throw new Error(`Missing required release notices file in VSIX: "${NOTICES_VSIX_ENTRY}".`);
  }

  return {
    target: targetInfo.target,
    release: Boolean(release),
    entryCount: seenFiles.size,
    entries: [...seenFiles],
    binaryEntry: expectedBinaryEntry,
    hasNotices,
  };
}

export function verifyVsixBuffer(vsixBuffer, { target, release = false } = {}) {
  const parsedEntries = parseZipCentralDirectory(vsixBuffer);
  return verifyVsixEntries(parsedEntries, { target, release });
}

export function verifyVsixFile(vsixPath, { target, release = false } = {}) {
  resolveTarget(target);
  if (typeof vsixPath !== 'string' || vsixPath.trim() === '') {
    throw new Error('Missing VSIX file path.');
  }
  const resolvedPath = path.resolve(vsixPath);

  let fd;
  try {
    fd = fs.openSync(resolvedPath, fs.constants.O_RDONLY);
  } catch (err) {
    throw new Error(`Cannot open VSIX file "${resolvedPath}": ${err instanceof Error ? err.message : String(err)}`, {
      cause: err,
    });
  }

  let buffer;
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error(`VSIX path is not a regular file: "${resolvedPath}".`);
    }
    if (stat.size === 0 || stat.size > MAX_VSIX_FILE_BYTES) {
      throw new Error(`VSIX file has invalid size (${stat.size} bytes): "${resolvedPath}".`);
    }
    buffer = Buffer.allocUnsafe(stat.size);
    let totalRead = 0;
    while (totalRead < stat.size) {
      const n = fs.readSync(fd, buffer, totalRead, stat.size - totalRead, totalRead);
      if (n === 0) {
        break;
      }
      totalRead += n;
    }
    if (totalRead !== stat.size) {
      throw new Error(`VSIX file truncated during read: expected ${stat.size} bytes, got ${totalRead}.`);
    }
  } finally {
    fs.closeSync(fd);
  }

  return verifyVsixBuffer(buffer, { target, release });
}

export function parseCliArgs(argv) {
  let vsixPath;
  let target;
  let release = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--vsix') {
      if (vsixPath !== undefined) {
        throw new Error('Multiple VSIX paths specified.');
      }
      vsixPath = argv[++i];
      if (!vsixPath) {
        throw new Error('Missing value for --vsix.');
      }
    } else if (arg.startsWith('--vsix=')) {
      if (vsixPath !== undefined) {
        throw new Error('Multiple VSIX paths specified.');
      }
      vsixPath = arg.slice('--vsix='.length);
    } else if (arg === '--target') {
      target = argv[++i];
      if (!target) {
        throw new Error('Missing value for --target.');
      }
    } else if (arg.startsWith('--target=')) {
      target = arg.slice('--target='.length);
    } else if (arg === '--release') {
      release = true;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown CLI argument: "${arg}".`);
    } else if (vsixPath !== undefined) {
      throw new Error(`Unexpected extra positional argument: "${arg}".`);
    } else {
      vsixPath = arg;
    }
  }

  if (!vsixPath) {
    throw new Error('Missing required VSIX path (pass --vsix <path> or positional <path>).');
  }
  if (!target) {
    throw new Error('Missing required argument: --target <target>.');
  }

  return {
    vsixPath: path.resolve(vsixPath),
    target,
    release,
  };
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isMainModule) {
  try {
    const cliOptions = parseCliArgs(process.argv.slice(2));
    const summary = verifyVsixFile(cliOptions.vsixPath, {
      target: cliOptions.target,
      release: cliOptions.release,
    });
    const safeTarget = sanitizeLogText(summary.target);
    const safePath = sanitizeLogText(cliOptions.vsixPath);
    console.log(
      `Verified VSIX (${summary.entryCount} entries, target=${safeTarget}, release=${summary.release}, notices=${summary.hasNotices}) -> ${safePath}`,
    );
  } catch (err) {
    const message = sanitizeLogText(err instanceof Error ? err.message : String(err)).replace(
      /[\r\n]/g,
      ' ',
    );
    console.error(`[verify-vsix] ERROR: ${message}`);
    process.exitCode = 1;
  }
}
