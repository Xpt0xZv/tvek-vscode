import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import https from 'node:https';
import type { ClientRequest, IncomingMessage } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it, mock } from 'node:test';
import { pathToFileURL } from 'node:url';
import zlib from 'node:zlib';

interface TargetMetadata {
  readonly target: string;
  readonly triple: string;
  readonly archive: string;
  readonly entry: string;
  readonly binaryName: string;
  readonly format: 'zip' | 'tar.gz';
  readonly isWindows: boolean;
}

interface FetchBinaryModule {
  TARGETS: Record<string, TargetMetadata>;
  MAX_NOTICES_BYTES: number;
  computeCrc32(buf: Buffer): number;
  resolveTarget(
    explicitTarget?: string,
    platform?: string,
    arch?: string,
    isAlpine?: boolean,
  ): TargetMetadata;
  validateVersion(ver: unknown): string;
  resolveVersion(opts?: {
    cliVersion?: string;
    envVersion?: string;
    packageJsonPath?: string;
  }): string;
  validateArchiveEntryPath(entryPath: string): string;
  parseSha256Sums(content: string): Map<string, string>;
  verifySha256(buffer: Buffer, expectedHex: string): boolean;
  extractTarGzEntry(
    gzBuffer: Buffer,
    expectedEntry: string,
    maxUncompressedBytes?: number,
  ): Buffer;
  extractZipEntry(
    zipBuffer: Buffer,
    expectedEntry: string,
    maxUncompressedBytes?: number,
  ): Buffer;
  extractOptionalNotices(
    archiveBuffer: Buffer,
    format: 'zip' | 'tar.gz',
    options?: { maxUncompressedBytes?: number; maxNoticesBytes?: number },
  ): Buffer | null;
  extractArchiveBundle(
    archiveBuffer: Buffer,
    targetInfo: TargetMetadata,
    options?: {
      includeNotices?: boolean;
      maxUncompressedBytes?: number;
      maxNoticesBytes?: number;
    },
  ): { binaryBytes: Buffer; noticesBytes: Buffer | null };
  normalizeNoticesBuffer(rawBytes: Buffer): Buffer;
  isAllowedDownloadUrl(rawUrl: string): boolean;
  downloadHttpsBuffer(
    rawUrl: string,
    options?: {
      maxBytes?: number;
      timeoutMs?: number;
      maxRedirects?: number;
    },
  ): Promise<Buffer>;
  fetchOrStageBinary(options: {
    target?: string;
    version?: string;
    envVersion?: string;
    outDir?: string;
    noticesPath?: string;
    requireNotices?: boolean;
    packageJsonPath?: string;
    localBin?: string;
    downloadFn?: (url: string) => Promise<Buffer>;
  }): Promise<{
    destPath: string;
    target: string;
    version: string;
    sha256?: string;
    source: string;
    noticesPath?: string;
    noticesSha256?: string;
  }>;
  validateTvekSha256Map(shaMap: unknown): Readonly<Record<string, string>>;
  validateNoticesSha256(
    rawValue: unknown,
    options?: { required?: boolean },
  ): string | null;
  loadPackagePins(
    packageJsonPath?: string,
    options?: { requireNotices?: boolean },
  ): {
    pinnedVersion: string;
    sha256Map: Readonly<Record<string, string>>;
    noticesSha256: string | null;
  };
  sanitizeLogText(value: unknown): string;
}

interface PinTvekModule {
  LATEST_RELEASE_API_URL: string;
  MAX_RELEASE_JSON_BYTES: number;
  fetchGithubApiJson(
    rawUrl?: string,
    options?: {
      maxBytes?: number;
      timeoutMs?: number;
      token?: string;
    },
  ): Promise<unknown>;
  resolveLatestRelease(options?: {
    fetchJsonFn?: (url: string) => Promise<unknown>;
    currentVersion?: string | null;
  }): Promise<string>;
  generatePins(options: {
    version: string;
    downloadFn?: (url: string) => Promise<Buffer>;
    spawnFn?: (
      cmd: string,
      args: ReadonlyArray<string>,
      opts: unknown,
    ) => { status: number | null; stdout?: string; stderr?: string; error?: Error };
    skipAttestation?: boolean;
    warnFn?: (msg: string) => void;
  }): Promise<{
    tvekVersion: string;
    tvekSha256: Record<string, string>;
    tvekNoticesSha256: string | null;
  }>;
  parseCliArgs(argv: ReadonlyArray<string>): {
    version: string | undefined;
    skipAttestation: boolean;
  };
}

async function loadFetchModule(): Promise<FetchBinaryModule> {
  const scriptPath = path.resolve(
    __dirname,
    '..',
    '..',
    '..',
    'scripts',
    'fetch-binary.mjs',
  );
  return (await import(pathToFileURL(scriptPath).href)) as FetchBinaryModule;
}

async function loadPinModule(): Promise<PinTvekModule> {
  const scriptPath = path.resolve(
    __dirname,
    '..',
    '..',
    '..',
    'scripts',
    'pin-tvek.mjs',
  );
  return (await import(pathToFileURL(scriptPath).href)) as PinTvekModule;
}

function createPinMap(
  overrides: Partial<Record<string, unknown>> = {},
): Record<string, unknown> {
  return {
    'win32-x64': '1'.repeat(64),
    'win32-arm64': '2'.repeat(64),
    'darwin-x64': '3'.repeat(64),
    'darwin-arm64': '4'.repeat(64),
    'linux-x64': '5'.repeat(64),
    'linux-arm64': '6'.repeat(64),
    'alpine-x64': '7'.repeat(64),
    ...overrides,
  };
}

function writeTempPkg(
  dir: string,
  filename: string,
  pkgObj: Record<string, unknown>,
): string {
  const filePath = path.join(dir, filename);
  fs.writeFileSync(filePath, JSON.stringify(pkgObj, null, 2), 'utf8');
  return filePath;
}

function buildTarGz(
  entries: ReadonlyArray<{
    readonly name: string;
    readonly prefix?: string;
    readonly typeflag?: string;
    readonly data?: Buffer;
    readonly corruptChecksum?: boolean;
  }>,
): Buffer {
  const blocks: Buffer[] = [];

  for (const entry of entries) {
    const header = Buffer.alloc(512, 0);
    const payload = entry.data ?? Buffer.alloc(0);
    const typeChar = entry.typeflag ?? '0';

    header.write(entry.name, 0, Math.min(100, Buffer.byteLength(entry.name)), 'utf8');
    header.write('0000755\0', 100, 8, 'ascii');
    header.write('0000000\0', 108, 8, 'ascii');
    header.write('0000000\0', 116, 8, 'ascii');
    header.write(`${payload.length.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
    header.write('00000000000\0', 136, 12, 'ascii');
    header.fill(0x20, 148, 156);
    header[156] = typeChar.charCodeAt(0);
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');
    if (entry.prefix) {
      header.write(
        entry.prefix,
        345,
        Math.min(155, Buffer.byteLength(entry.prefix)),
        'utf8',
      );
    }

    let sum = 0;
    for (let i = 0; i < 512; i++) {
      sum += header[i]!;
    }
    header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');

    if (entry.corruptChecksum) {
      // Mutate a byte in mtime AFTER computing header checksum
      header[136] = header[136] === 0x30 ? 0x31 : 0x30;
    }

    blocks.push(header);
    if (payload.length > 0) {
      blocks.push(payload);
      const remainder = payload.length % 512;
      if (remainder !== 0) {
        blocks.push(Buffer.alloc(512 - remainder, 0));
      }
    }
  }

  blocks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(blocks));
}

function buildPaxRecord(key: string, value: string): Buffer {
  const tail = ` ${key}=${value}\n`;
  let len = Buffer.byteLength(tail, 'utf8') + 1;
  while (true) {
    const candidate = `${len}${tail}`;
    const actualBytes = Buffer.byteLength(candidate, 'utf8');
    if (actualBytes === len) {
      return Buffer.from(candidate, 'utf8');
    }
    len = actualBytes;
  }
}

function buildZip(
  computeCrc32: (buf: Buffer) => number,
  entries: ReadonlyArray<{
    readonly name: string;
    readonly localName?: string;
    readonly data: Buffer;
    readonly corruptCrc?: boolean;
    readonly unixMode?: number;
    readonly flags?: number;
    readonly compressionMethod?: 0 | 8;
  }>,
): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, 'utf8');
    const localNameBytes = Buffer.from(entry.localName ?? entry.name, 'utf8');
    const method = entry.compressionMethod ?? 8;
    const compressed = method === 0 ? entry.data : zlib.deflateRawSync(entry.data);
    const crc = entry.corruptCrc
      ? (computeCrc32(entry.data) ^ 0x00000001) >>> 0
      : computeCrc32(entry.data);
    const flags = entry.flags ?? 0;

    const localHeader = Buffer.alloc(30 + localNameBytes.length);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(flags, 6);
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(entry.data.length, 22);
    localHeader.writeUInt16LE(localNameBytes.length, 26);
    localHeader.writeUInt16LE(0, 28);
    localNameBytes.copy(localHeader, 30);

    const centralHeader = Buffer.alloc(46 + nameBytes.length);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(flags, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(entry.data.length, 24);
    centralHeader.writeUInt16LE(nameBytes.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(((entry.unixMode ?? 0o100755) << 16) >>> 0, 38);
    centralHeader.writeUInt32LE(offset, 42);
    nameBytes.copy(centralHeader, 46);

    localParts.push(localHeader, compressed);
    centralParts.push(centralHeader);
    offset += localHeader.length + compressed.length;
  }

  const cdBuffer = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuffer.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuffer, eocd]);
}

function buildTargetArchive(
  computeCrc32: (buf: Buffer) => number,
  info: TargetMetadata,
  {
    binaryData = Buffer.from(`archive-${info.target}`, 'utf8'),
    noticesData,
    noticesEntryName,
  }: {
    binaryData?: Buffer;
    noticesData?: Buffer;
    noticesEntryName?: string;
  } = {},
): Buffer {
  const entries: Array<{ name: string; data: Buffer }> = [
    { name: info.entry, data: binaryData },
  ];
  if (noticesData !== undefined) {
    const dir = path.posix.dirname(info.entry);
    entries.push({
      name: noticesEntryName ?? `${dir}/THIRD-PARTY-NOTICES.txt`,
      data: noticesData,
    });
  }
  return info.format === 'zip' ? buildZip(computeCrc32, entries) : buildTarGz(entries);
}

describe('fetch-binary supply-chain & archive security invariants', () => {
  it('maps all 7 VSCE targets accurately and rejects unknown targets', async () => {
    const mod = await loadFetchModule();

    const expectedTargets: Record<string, TargetMetadata> = {
      'win32-x64': {
        target: 'win32-x64',
        triple: 'x86_64-pc-windows-msvc',
        archive: 'tvek-x86_64-pc-windows-msvc.zip',
        entry: 'tvek-x86_64-pc-windows-msvc/tvek.exe',
        binaryName: 'tvek.exe',
        format: 'zip',
        isWindows: true,
      },
      'win32-arm64': {
        target: 'win32-arm64',
        triple: 'aarch64-pc-windows-msvc',
        archive: 'tvek-aarch64-pc-windows-msvc.zip',
        entry: 'tvek-aarch64-pc-windows-msvc/tvek.exe',
        binaryName: 'tvek.exe',
        format: 'zip',
        isWindows: true,
      },
      'darwin-x64': {
        target: 'darwin-x64',
        triple: 'x86_64-apple-darwin',
        archive: 'tvek-x86_64-apple-darwin.tar.gz',
        entry: 'tvek-x86_64-apple-darwin/tvek',
        binaryName: 'tvek',
        format: 'tar.gz',
        isWindows: false,
      },
      'darwin-arm64': {
        target: 'darwin-arm64',
        triple: 'aarch64-apple-darwin',
        archive: 'tvek-aarch64-apple-darwin.tar.gz',
        entry: 'tvek-aarch64-apple-darwin/tvek',
        binaryName: 'tvek',
        format: 'tar.gz',
        isWindows: false,
      },
      'linux-x64': {
        target: 'linux-x64',
        triple: 'x86_64-unknown-linux-gnu',
        archive: 'tvek-x86_64-unknown-linux-gnu.tar.gz',
        entry: 'tvek-x86_64-unknown-linux-gnu/tvek',
        binaryName: 'tvek',
        format: 'tar.gz',
        isWindows: false,
      },
      'linux-arm64': {
        target: 'linux-arm64',
        triple: 'aarch64-unknown-linux-gnu',
        archive: 'tvek-aarch64-unknown-linux-gnu.tar.gz',
        entry: 'tvek-aarch64-unknown-linux-gnu/tvek',
        binaryName: 'tvek',
        format: 'tar.gz',
        isWindows: false,
      },
      'alpine-x64': {
        target: 'alpine-x64',
        triple: 'x86_64-unknown-linux-musl',
        archive: 'tvek-x86_64-unknown-linux-musl.tar.gz',
        entry: 'tvek-x86_64-unknown-linux-musl/tvek',
        binaryName: 'tvek',
        format: 'tar.gz',
        isWindows: false,
      },
    };

    assert.deepEqual(Object.keys(mod.TARGETS).sort(), Object.keys(expectedTargets).sort());
    for (const [key, expected] of Object.entries(expectedTargets)) {
      assert.deepEqual(mod.resolveTarget(key), expected);
    }

    // Host auto-detection across platforms including Alpine musl
    assert.equal(mod.resolveTarget(undefined, 'win32', 'x64', false).target, 'win32-x64');
    assert.equal(mod.resolveTarget(undefined, 'win32', 'arm64', false).target, 'win32-arm64');
    assert.equal(mod.resolveTarget(undefined, 'darwin', 'x64', false).target, 'darwin-x64');
    assert.equal(mod.resolveTarget(undefined, 'darwin', 'arm64', false).target, 'darwin-arm64');
    assert.equal(mod.resolveTarget(undefined, 'linux', 'x64', false).target, 'linux-x64');
    assert.equal(mod.resolveTarget(undefined, 'linux', 'arm64', false).target, 'linux-arm64');
    assert.equal(mod.resolveTarget(undefined, 'linux', 'x64', true).target, 'alpine-x64');

    assert.throws(() => mod.resolveTarget('freebsd-x64'), /Unsupported target/);
    for (const protoKey of ['constructor', '__proto__', 'toString', 'valueOf', 'hasOwnProperty']) {
      assert.throws(() => mod.resolveTarget(protoKey), /Unsupported target/);
      assert.throws(
        () => mod.resolveTarget(undefined, protoKey, 'x64', false),
        /Unsupported host platform\/arch/,
      );
    }
    assert.throws(
      () => mod.resolveTarget({} as unknown as string),
      /Unsupported target/,
    );
    assert.throws(
      () => mod.resolveTarget(undefined, 'linux', 'arm64', true),
      /Unsupported host platform\/arch "alpine-arm64"/,
    );
  });

  it('validates SemVer versions strictly and rejects traversal or injection strings', async () => {
    const mod = await loadFetchModule();
    assert.equal(mod.validateVersion('0.1.4'), '0.1.4');
    assert.equal(mod.validateVersion('v0.1.4-rc.1'), '0.1.4-rc.1');
    assert.equal(mod.resolveVersion({ cliVersion: 'v1.2.3' }), '1.2.3');

    for (const bad of [
      '',
      'latest',
      '1.2',
      '1.2.3.4',
      '1.2.3+build1',
      '1.2.3/../../evil',
      '0.1.4?token=leak',
      '0.1.4;rm -rf /',
      'v0.1.6\r\n',
      '0.1.6\n',
      ' 0.1.6',
      '0.1.6 ',
      ' v0.1.6',
      'v0.1.6\t',
      '0.1.6\0',
      null,
      123,
    ]) {
      assert.throws(() => mod.validateVersion(bad), /Invalid tvek/);
    }
    assert.throws(() => mod.resolveVersion({ cliVersion: 'v0.1.6\r\n' }), /Invalid tvek/);
    const pinMod = await loadPinModule();
    assert.throws(() => pinMod.parseCliArgs(['--version', 'v0.1.6\r\n']), /Invalid tvek/);
  });

  it('enforces HTTPS github.com / *.githubusercontent.com URL allowlist and blocks disallowed redirects', async () => {
    const mod = await loadFetchModule();
    assert.equal(
      mod.isAllowedDownloadUrl(
        'https://github.com/Xpt0xZv/tvek/releases/download/v0.1.4/SHA256SUMS',
      ),
      true,
    );
    assert.equal(
      mod.isAllowedDownloadUrl(
        'https://objects.githubusercontent.com/github-production-release-asset/123',
      ),
      true,
    );
    assert.equal(
      mod.isAllowedDownloadUrl(
        'http://github.com/Xpt0xZv/tvek/releases/download/v0.1.4/SHA256SUMS',
      ),
      false,
    );
    assert.equal(mod.isAllowedDownloadUrl('https://evil.example.com/tvek.zip'), false);
    assert.equal(mod.isAllowedDownloadUrl('https://github.com.evil.example.com/tvek.zip'), false);
    assert.equal(
      mod.isAllowedDownloadUrl('https://evil.example.com/https://github.com/tvek.zip'),
      false,
    );
    assert.equal(mod.isAllowedDownloadUrl('https://evilgithub.com/payload.zip'), false);
    assert.equal(mod.isAllowedDownloadUrl('https://notgithubusercontent.com/payload.zip'), false);
    assert.equal(mod.isAllowedDownloadUrl('https://githubusercontent.com/payload.zip'), false);
    assert.equal(mod.isAllowedDownloadUrl('https://user:pass@github.com/Xpt0xZv/tvek'), false);

    // Non-HTTPS URL rejected immediately without network socket
    await assert.rejects(
      () =>
        mod.downloadHttpsBuffer(
          'http://github.com/Xpt0xZv/tvek/releases/download/v0.1.4/SHA256SUMS',
        ),
      /Blocked download URL/,
    );

    // Disallowed redirect host (evil.example.com) and HTTP downgrade redirect blocked without following
    const requestedUrls: string[] = [];
    const getMock = mock.method(
      https,
      'get',
      (
        url: string | URL,
        _opts: unknown,
        cb: (res: IncomingMessage) => void,
      ): ClientRequest => {
        const urlStr = String(url);
        requestedUrls.push(urlStr);

        const reqEmitter = new EventEmitter() as ClientRequest;
        reqEmitter.setTimeout = () => reqEmitter;
        reqEmitter.destroy = () => reqEmitter;

        const resEmitter = new EventEmitter() as IncomingMessage;
        resEmitter.resume = () => resEmitter;
        resEmitter.destroy = () => resEmitter;

        if (urlStr.includes('/redirect-to-evil')) {
          resEmitter.statusCode = 302;
          resEmitter.headers = { location: 'https://evil.example.com/malicious.zip' };
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.includes('/redirect-to-http')) {
          resEmitter.statusCode = 302;
          resEmitter.headers = {
            location: 'http://objects.githubusercontent.com/downgrade.zip',
          };
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.includes('/redirect-to-allowed')) {
          resEmitter.statusCode = 302;
          resEmitter.headers = {
            location: 'https://objects.githubusercontent.com/asset-ok',
          };
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr === 'https://objects.githubusercontent.com/asset-ok') {
          resEmitter.statusCode = 200;
          resEmitter.headers = { 'content-length': '2' };
          queueMicrotask(() => {
            cb(resEmitter);
            resEmitter.emit('data', Buffer.from('OK', 'utf8'));
            resEmitter.emit('end');
          });
        }

        return reqEmitter;
      },
    );

    try {
      await assert.rejects(
        () => mod.downloadHttpsBuffer('https://github.com/redirect-to-evil'),
        /Blocked download URL "https:\/\/evil\.example\.com\/malicious\.zip"/,
      );
      assert.ok(
        !requestedUrls.some((u) => new URL(u).hostname === 'evil.example.com'),
        'Must never connect to disallowed redirect host',
      );

      await assert.rejects(
        () => mod.downloadHttpsBuffer('https://github.com/redirect-to-http'),
        /Blocked download URL "http:\/\/objects\.githubusercontent\.com\/downgrade\.zip"/,
      );

      const okBytes = await mod.downloadHttpsBuffer(
        'https://github.com/redirect-to-allowed',
      );
      assert.deepEqual(okBytes, Buffer.from('OK', 'utf8'));
    } finally {
      getMock.mock.restore();
    }
  });

  it('parses SHA256SUMS strictly and rejects malformed, conflicting, or empty checksum files', async () => {
    const mod = await loadFetchModule();
    const payload = Buffer.from('verified-tvek-binary-payload', 'utf8');
    const validHex = crypto.createHash('sha256').update(payload).digest('hex');

    const sumsText = [
      '# comment header',
      `${validHex}  tvek-x86_64-pc-windows-msvc.zip\r`,
      `${'a'.repeat(64)} *tvek-x86_64-unknown-linux-gnu.tar.gz`,
      '',
    ].join('\n');

    const parsed = mod.parseSha256Sums(sumsText);
    assert.equal(parsed.get('tvek-x86_64-pc-windows-msvc.zip'), validHex);
    assert.equal(parsed.get('tvek-x86_64-unknown-linux-gnu.tar.gz'), 'a'.repeat(64));

    // Malformed digests & filenames
    assert.throws(
      () => mod.parseSha256Sums(`${'a'.repeat(63)}  tvek.zip\n`),
      /Malformed SHA256SUMS entry/,
    );
    assert.throws(
      () => mod.parseSha256Sums(`${'g'.repeat(64)}  tvek.zip\n`),
      /Malformed SHA256SUMS entry/,
    );
    assert.throws(
      () => mod.parseSha256Sums(`${'a'.repeat(64)}  ../evil/tvek.zip\n`),
      /Malformed SHA256SUMS entry/,
    );
    assert.throws(
      () =>
        mod.parseSha256Sums(
          `${'a'.repeat(64)}  tvek.zip\n${'b'.repeat(64)}  tvek.zip\n`,
        ),
      /Conflicting SHA-256 digests/,
    );
    assert.throws(
      () => mod.parseSha256Sums('# only comments\n\n'),
      /did not contain any valid digest entries/,
    );

    // verifySha256 malformed expectedHex vs 1-bit flipped buffer
    assert.throws(() => mod.verifySha256(payload, 'not-a-sha256'), /Invalid expected SHA-256/);
    const tamperedPayload = Buffer.from(payload);
    tamperedPayload[0] = (tamperedPayload[0] ?? 0) ^ 0x01;
    assert.throws(
      () => mod.verifySha256(tamperedPayload, validHex),
      /SHA-256 verification failed/,
    );
  });

  it('hardens tar.gz extraction against Tar-Slip (USTAR/PAX/GNU), symlinks, hardlinks, and header checksum corruption', async () => {
    const mod = await loadFetchModule();
    const expectedBytes = Buffer.from('#!/bin/sh\necho "tvek 0.1.4"\n', 'utf8');

    const goodTarGz = buildTarGz([
      { name: 'tvek-x86_64-unknown-linux-gnu/', typeflag: '5' },
      { name: 'tvek-x86_64-unknown-linux-gnu/README.md', data: Buffer.from('readme') },
      { name: 'tvek-x86_64-unknown-linux-gnu/tvek', data: expectedBytes },
    ]);
    assert.deepEqual(
      mod.extractTarGzEntry(goodTarGz, 'tvek-x86_64-unknown-linux-gnu/tvek'),
      expectedBytes,
    );

    // 1. Direct Tar-Slip (`../../evil/tvek`)
    const directSlip = buildTarGz([
      { name: '../../evil/tvek', data: expectedBytes },
    ]);
    assert.throws(
      () => mod.extractTarGzEntry(directSlip, 'tvek-x86_64-unknown-linux-gnu/tvek'),
      /Unsafe archive entry path/,
    );

    // 2. USTAR prefix Tar-Slip (`prefix: "../../evil"`, `name: "tvek"`)
    const prefixSlip = buildTarGz([
      { name: 'tvek', prefix: '../../evil', data: expectedBytes },
    ]);
    assert.throws(
      () => mod.extractTarGzEntry(prefixSlip, 'tvek-x86_64-unknown-linux-gnu/tvek'),
      /Unsafe archive entry path/,
    );

    // 3. PAX extended header Tar-Slip (`typeflag: 'x'`, `path=../../evil/tvek`)
    const paxSlip = buildTarGz([
      {
        name: 'PaxHeader/tvek',
        typeflag: 'x',
        data: buildPaxRecord('path', '../../evil/tvek'),
      },
      { name: 'tvek-x86_64-unknown-linux-gnu/tvek', data: expectedBytes },
    ]);
    assert.throws(
      () => mod.extractTarGzEntry(paxSlip, 'tvek-x86_64-unknown-linux-gnu/tvek'),
      /Unsafe archive entry path/,
    );

    // 4. GNU LongLink Tar-Slip (`typeflag: 'L'`)
    const gnuLongSlip = buildTarGz([
      {
        name: '././@LongLink',
        typeflag: 'L',
        data: Buffer.from('../../evil/tvek\0', 'utf8'),
      },
      { name: 'tvek-x86_64-unknown-linux-gnu/tvek', data: expectedBytes },
    ]);
    assert.throws(
      () => mod.extractTarGzEntry(gnuLongSlip, 'tvek-x86_64-unknown-linux-gnu/tvek'),
      /Unsafe archive entry path/,
    );

    // 5. Tar symlink ('2') and hardlink ('1') and FIFO ('6')
    for (const forbiddenType of ['1', '2', '3', '4', '6']) {
      const linkTarGz = buildTarGz([
        { name: 'tvek-x86_64-unknown-linux-gnu/tvek', typeflag: forbiddenType },
      ]);
      assert.throws(
        () => mod.extractTarGzEntry(linkTarGz, 'tvek-x86_64-unknown-linux-gnu/tvek'),
        /Unsafe tar entry typeflag/,
      );
    }

    // 6. Corrupted USTAR header checksum
    const corruptChecksumTarGz = buildTarGz([
      {
        name: 'tvek-x86_64-unknown-linux-gnu/tvek',
        data: expectedBytes,
        corruptChecksum: true,
      },
    ]);
    assert.throws(
      () =>
        mod.extractTarGzEntry(
          corruptChecksumTarGz,
          'tvek-x86_64-unknown-linux-gnu/tvek',
        ),
      /Corrupt tar header checksum/,
    );
  });

  it('hardens zip extraction against Zip-Slip, CRC-32 mismatch, symlinks, and encryption', async () => {
    const mod = await loadFetchModule();
    const expectedExe = Buffer.from('MZ-fake-pe-tvek-binary', 'utf8');

    const goodZip = buildZip(mod.computeCrc32, [
      { name: 'tvek-x86_64-pc-windows-msvc/LICENSE-MIT', data: Buffer.from('MIT') },
      { name: 'tvek-x86_64-pc-windows-msvc/tvek.exe', data: expectedExe },
    ]);
    assert.deepEqual(
      mod.extractZipEntry(goodZip, 'tvek-x86_64-pc-windows-msvc/tvek.exe'),
      expectedExe,
    );

    // Zip-Slip path traversal (`../../evil/tvek.exe`), backslashes, leading slash, drive prefix
    for (const maliciousName of [
      '../../evil/tvek.exe',
      'tvek-x86_64-pc-windows-msvc/../../evil/tvek.exe',
      'tvek-x86_64-pc-windows-msvc\\tvek.exe',
      '/etc/tvek.exe',
      'C:/Windows/tvek.exe',
      'tvek\0.exe',
    ]) {
      const badZip = buildZip(mod.computeCrc32, [
        { name: maliciousName, data: expectedExe },
      ]);
      assert.throws(
        () => mod.extractZipEntry(badZip, 'tvek-x86_64-pc-windows-msvc/tvek.exe'),
        /Unsafe archive entry path/,
      );
    }

    // CRC-32 mismatch
    const badCrcZip = buildZip(mod.computeCrc32, [
      {
        name: 'tvek-x86_64-pc-windows-msvc/tvek.exe',
        data: expectedExe,
        corruptCrc: true,
      },
    ]);
    assert.throws(
      () => mod.extractZipEntry(badCrcZip, 'tvek-x86_64-pc-windows-msvc/tvek.exe'),
      /CRC-32 mismatch/,
    );

    // Unix symlink mode inside zip
    const symlinkZip = buildZip(mod.computeCrc32, [
      {
        name: 'tvek-x86_64-pc-windows-msvc/tvek.exe',
        data: expectedExe,
        unixMode: 0o120777,
      },
    ]);
    assert.throws(
      () => mod.extractZipEntry(symlinkZip, 'tvek-x86_64-pc-windows-msvc/tvek.exe'),
      /symbolic links are forbidden/,
    );

    // Non-regular Unix special file types inside zip (FIFO, char, block, socket) rejected
    for (const specialMode of [0o010644, 0o020644, 0o060644, 0o140644]) {
      const specialZip = buildZip(mod.computeCrc32, [
        {
          name: 'tvek-x86_64-pc-windows-msvc/tvek.exe',
          data: expectedExe,
          unixMode: specialMode,
        },
      ]);
      assert.throws(
        () => mod.extractZipEntry(specialZip, 'tvek-x86_64-pc-windows-msvc/tvek.exe'),
        /unsupported Unix file type/,
        `Expected rejection for unixMode 0o${specialMode.toString(8)}`,
      );
    }

    // MS-DOS externalAttrs with unixModeType=0 remains accepted
    const dosZip = buildZip(mod.computeCrc32, [
      {
        name: 'tvek-x86_64-pc-windows-msvc/tvek.exe',
        data: expectedExe,
        unixMode: 0,
      },
    ]);
    assert.deepEqual(
      mod.extractZipEntry(dosZip, 'tvek-x86_64-pc-windows-msvc/tvek.exe'),
      expectedExe,
    );

    // Encrypted zip entry
    const encryptedZip = buildZip(mod.computeCrc32, [
      {
        name: 'tvek-x86_64-pc-windows-msvc/tvek.exe',
        data: expectedExe,
        flags: 0x01,
      },
    ]);
    assert.throws(
      () => mod.extractZipEntry(encryptedZip, 'tvek-x86_64-pc-windows-msvc/tvek.exe'),
      /Encrypted zip entries are not supported/,
    );
  });

  it('rejects 1-bit tampered archives BEFORE extraction with zero files written, rejects missing SHA256SUMS entry, and stages TVEK_LOCAL_BIN', async () => {
    const mod = await loadFetchModule();
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-stage-adv-'));
    const outDir = path.join(tmpRoot, 'bundled', 'bin');

    try {
      const exePayload = Buffer.from('MZ-verified-binary-014', 'utf8');
      const validZip = buildZip(mod.computeCrc32, [
        { name: 'tvek-x86_64-pc-windows-msvc/tvek.exe', data: exePayload },
      ]);
      const expectedSha = crypto.createHash('sha256').update(validZip).digest('hex');
      const pkgPath = writeTempPkg(tmpRoot, 'package-valid.json', {
        tvekVersion: '0.1.4',
        tvekSha256: createPinMap({ 'win32-x64': expectedSha }),
        tvekNoticesSha256: null,
      });

      // Flip 1 single bit in the downloaded zip archive
      const tamperedZip = Buffer.from(validZip);
      const midIdx = Math.floor(tamperedZip.length / 2);
      tamperedZip[midIdx] = (tamperedZip[midIdx] ?? 0) ^ 0x01;
      const tamperedSha = crypto.createHash('sha256').update(tamperedZip).digest('hex');

      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'win32-x64',
            version: '0.1.4',
            outDir,
            packageJsonPath: pkgPath,
            localBin: '',
            downloadFn: async (url: string) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(
                  `${expectedSha}  tvek-x86_64-pc-windows-msvc.zip\n`,
                  'utf8',
                );
              }
              return tamperedZip;
            },
          }),
        /SHA-256 verification failed/,
      );
      assert.equal(
        fs.existsSync(outDir),
        false,
        'Zero output directory or files may be created when SHA-256 verification fails',
      );

      // Tampered archive AND tampered SHA256SUMS consistent with each other, but NOT matching the pin
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'win32-x64',
            version: '0.1.4',
            outDir,
            packageJsonPath: pkgPath,
            localBin: '',
            downloadFn: async (url: string) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(
                  `${tamperedSha}  tvek-x86_64-pc-windows-msvc.zip\n`,
                  'utf8',
                );
              }
              return tamperedZip;
            },
          }),
        /SHA-256 verification failed/,
      );
      assert.equal(fs.existsSync(outDir), false);

      // Prove verification occurs BEFORE extraction: pass a Zip-Slip archive with wrong SHA-256
      const zipSlipArchive = buildZip(mod.computeCrc32, [
        { name: '../../evil/tvek.exe', data: exePayload },
      ]);
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'win32-x64',
            version: '0.1.4',
            outDir,
            packageJsonPath: pkgPath,
            localBin: '',
            downloadFn: async (url: string) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(
                  `${expectedSha}  tvek-x86_64-pc-windows-msvc.zip\n`,
                  'utf8',
                );
              }
              return zipSlipArchive;
            },
          }),
        /SHA-256 verification failed/,
      );
      assert.equal(fs.existsSync(outDir), false);

      // Missing target archive filename in SHA256SUMS -> rejected cleanly before extraction
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'win32-x64',
            version: '0.1.4',
            outDir,
            packageJsonPath: pkgPath,
            localBin: '',
            downloadFn: async (url: string) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(
                  `${expectedSha}  tvek-x86_64-unknown-linux-gnu.tar.gz\n`,
                  'utf8',
                );
              }
              return validZip;
            },
          }),
        /was not listed in SHA256SUMS/,
      );
      assert.equal(fs.existsSync(outDir), false);

      // Pin matches archive, but SHA256SUMS disagrees (drift) -> rejected before extraction
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'win32-x64',
            version: '0.1.4',
            outDir,
            packageJsonPath: pkgPath,
            localBin: '',
            downloadFn: async (url: string) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(
                  `${'f'.repeat(64)}  tvek-x86_64-pc-windows-msvc.zip\n`,
                  'utf8',
                );
              }
              return validZip;
            },
          }),
        /SHA256SUMS digest drift/,
      );
      assert.equal(fs.existsSync(outDir), false);

      // TVEK_LOCAL_BIN error boundaries: missing file, directory, and 0-byte file
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'win32-x64',
            outDir,
            localBin: path.join(tmpRoot, 'does-not-exist.exe'),
          }),
        /TVEK_LOCAL_BIN does not exist/,
      );

      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'win32-x64',
            outDir,
            localBin: tmpRoot,
          }),
        /TVEK_LOCAL_BIN is not a regular file/,
      );

      const emptyLocalBin = path.join(tmpRoot, 'empty-tvek.exe');
      fs.writeFileSync(emptyLocalBin, Buffer.alloc(0));
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'win32-x64',
            outDir,
            localBin: emptyLocalBin,
          }),
        /TVEK_LOCAL_BIN has invalid file size/,
      );

      // Valid TVEK_LOCAL_BIN staging for win32-x64 -> stages tvek.exe, then linux-x64 -> replaces stale tvek.exe with tvek
      const validLocalBin = path.join(tmpRoot, 'local-built-tvek');
      const localBytes = Buffer.from('local-tvek-binary-contents', 'utf8');
      fs.writeFileSync(validLocalBin, localBytes);

      const stagedWin = await mod.fetchOrStageBinary({
        target: 'win32-x64',
        outDir,
        localBin: validLocalBin,
      });
      assert.equal(stagedWin.source, 'local');
      assert.equal(stagedWin.version, 'local');
      assert.equal(stagedWin.destPath, path.join(outDir, 'tvek.exe'));
      assert.deepEqual(fs.readFileSync(stagedWin.destPath), localBytes);

      const stagedLinux = await mod.fetchOrStageBinary({
        target: 'linux-x64',
        outDir,
        localBin: validLocalBin,
      });
      assert.equal(stagedLinux.destPath, path.join(outDir, 'tvek'));
      assert.equal(
        fs.existsSync(path.join(outDir, 'tvek.exe')),
        false,
        'Stale cross-platform sibling binary must be cleaned up when restaging',
      );
      assert.deepEqual(fs.readFileSync(stagedLinux.destPath), localBytes);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('enforces single-fd TVEK_LOCAL_BIN partial/truncated read invariants, in-memory release staging, and CLI CRLF log-injection stripping', async () => {
    const mod = await loadFetchModule();
    const scriptPath = path.resolve(
      __dirname,
      '..',
      '..',
      '..',
      'scripts',
      'fetch-binary.mjs',
    );
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-codeql-adv-'));
    const outDir = path.join(tmpRoot, 'bundled', 'bin');

    try {
      // 1. Directory with trailing path separator rejected cleanly
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'linux-x64',
            outDir,
            localBin: `${tmpRoot}${path.sep}`,
          }),
        /TVEK_LOCAL_BIN is not a regular file/,
      );

      // 2. POSIX/FS EISDIR thrown directly by fs.openSync -> mapped to "is not a regular file"
      const openMock = mock.method(fs, 'openSync', () => {
        const eisdir = Object.assign(new Error('EISDIR: illegal operation on a directory'), {
          code: 'EISDIR',
        });
        throw eisdir;
      });
      try {
        await assert.rejects(
          () =>
            mod.fetchOrStageBinary({
              target: 'linux-x64',
              outDir,
              localBin: path.join(tmpRoot, 'some-dir'),
            }),
          /TVEK_LOCAL_BIN is not a regular file/,
        );
      } finally {
        openMock.mock.restore();
      }

      // 3. Chunked short reads on single fd reassemble full binary payload without corruption
      const localBinPath = path.join(tmpRoot, 'chunked-local-tvek');
      const expectedLocal = Buffer.from('0123456789abcdef-single-fd-payload', 'utf8');
      fs.writeFileSync(localBinPath, expectedLocal);

      const realReadSync = fs.readSync.bind(fs);
      const chunkedReadMock = mock.method(
        fs,
        'readSync',
        (
          fd: number,
          buffer: NodeJS.ArrayBufferView,
          offset: number,
          length: number,
          position: fs.ReadPosition | null,
        ): number => realReadSync(fd, buffer, offset, Math.min(length, 5), position),
      );
      try {
        const chunkedResult = await mod.fetchOrStageBinary({
          target: 'win32-x64',
          outDir,
          localBin: localBinPath,
        });
        assert.deepEqual(fs.readFileSync(chunkedResult.destPath), expectedLocal);
      } finally {
        chunkedReadMock.mock.restore();
      }

      // 4. Mid-read concurrent truncation (EOF before fstatSync size) fails closed without staging
      const truncatedOutDir = path.join(tmpRoot, 'truncated-out');
      const truncatedReadMock = mock.method(fs, 'readSync', (): number => 0);
      try {
        await assert.rejects(
          () =>
            mod.fetchOrStageBinary({
              target: 'win32-x64',
              outDir: truncatedOutDir,
              localBin: localBinPath,
            }),
          /TVEK_LOCAL_BIN truncated during read/,
        );
        assert.equal(fs.existsSync(truncatedOutDir), false);
      } finally {
        truncatedReadMock.mock.restore();
      }

      // 5. In-memory verified release download stages cleanly without temporary archive files
      const releaseOutDir = path.join(tmpRoot, 'release-out');
      const releaseBinary = Buffer.from('MZ-in-memory-verified-014', 'utf8');
      const releaseZip = buildZip(mod.computeCrc32, [
        { name: 'tvek-x86_64-pc-windows-msvc/tvek.exe', data: releaseBinary },
      ]);
      const releaseSha = crypto.createHash('sha256').update(releaseZip).digest('hex');
      const releasePkgPath = writeTempPkg(tmpRoot, 'package-release.json', {
        tvekVersion: '0.1.4',
        tvekSha256: createPinMap({ 'win32-x64': releaseSha }),
        tvekNoticesSha256: null,
      });

      const stagedRelease = await mod.fetchOrStageBinary({
        target: 'win32-x64',
        version: '0.1.4',
        outDir: releaseOutDir,
        packageJsonPath: releasePkgPath,
        localBin: '',
        downloadFn: async (url: string) => {
          if (url.endsWith('/SHA256SUMS')) {
            return Buffer.from(
              `${releaseSha}  tvek-x86_64-pc-windows-msvc.zip\n`,
              'utf8',
            );
          }
          return releaseZip;
        },
      });
      assert.equal(stagedRelease.source, 'release');
      assert.equal(stagedRelease.sha256, releaseSha);
      assert.deepEqual(fs.readFileSync(stagedRelease.destPath), releaseBinary);

      // 6. sanitizeLogText & CLI entrypoint strip CR/LF, ANSI/C0/C1 control codes, and U+2028/U+2029
      // while preserving valid astral UTF-16 surrogate pairs and adjacent printable boundaries.
      assert.equal(mod.sanitizeLogText('plain-ascii-0.1.4'), 'plain-ascii-0.1.4');
      assert.equal(
        mod.sanitizeLogText('err\r\n\x1b[31mSPOOF\x1b[0m\x00\x07\x7f\x9b2J\u2028L2\u2029L3'),
        'err  [31mSPOOF[0m2JL2L3',
      );
      assert.equal(mod.sanitizeLogText('\x1b\u2028\u2029\x9b'), '');
      assert.equal(
        mod.sanitizeLogText('C:\\Users\\🚀_dev\\👩‍🔬_dir\\𠮷\x1b[2K\u2028\x85\\bin'),
        'C:\\Users\\🚀_dev\\👩‍🔬_dir\\𠮷[2K\\bin',
      );
      assert.equal(
        mod.sanitizeLogText('\x1f ~\x7f\x80\x9f\u00a0\u2027\u2028\u2029\u202a'),
        ' ~\u00a0\u2027\u202a',
      );
      assert.equal(mod.sanitizeLogText(undefined), 'undefined');
      assert.equal(mod.sanitizeLogText(404), '404');

      const crlfTargetRun = spawnSync(
        process.execPath,
        [
          scriptPath,
          '--target=win32-x64\r\n\x1b[31m[fetch-binary] Staged forged-entry\u2028NEXT\u2029PARA',
        ],
        { encoding: 'utf8', env: { ...process.env, TVEK_LOCAL_BIN: '' } },
      );
      assert.equal(crlfTargetRun.status, 1);
      const targetErrLines = crlfTargetRun.stderr.trimEnd().split(/\r?\n|\u2028|\u2029/);
      assert.equal(
        targetErrLines.length,
        1,
        'CRLF and Unicode line separators in --target must be collapsed onto a single stderr line',
      );
      assert.match(targetErrLines[0] ?? '', /^\[fetch-binary\] ERROR: Unsupported target/);
      assert.ok((targetErrLines[0] ?? '').includes('[31m[fetch-binary] Staged forged-entry'));
      assert.equal((targetErrLines[0] ?? '').includes('\x1b'), false);
      assert.equal((targetErrLines[0] ?? '').includes('\u2028'), false);
      assert.equal((targetErrLines[0] ?? '').includes('\u2029'), false);

      const crlfArgRun = spawnSync(
        process.execPath,
        [scriptPath, '--unknown\nFORGED_LOG_LINE\r\nSECOND_FORGED_LINE'],
        { encoding: 'utf8', env: { ...process.env, TVEK_LOCAL_BIN: '' } },
      );
      assert.equal(crlfArgRun.status, 1);
      assert.equal(crlfArgRun.stderr.trimEnd().split(/\r?\n/).length, 1);

      const cliOutDir = path.join(tmpRoot, 'cli-out-🚀');
      const cliOkRun = spawnSync(
        process.execPath,
        [scriptPath, '--target=win32-x64', `--out-dir=${cliOutDir}`],
        { encoding: 'utf8', env: { ...process.env, TVEK_LOCAL_BIN: localBinPath } },
      );
      assert.equal(cliOkRun.status, 0);
      const stdoutLines = cliOkRun.stdout.trimEnd().split(/\r?\n|\u2028|\u2029/);
      assert.equal(stdoutLines.length, 1);
      assert.match(stdoutLines[0] ?? '', /^Staged tvek \(local, target=win32-x64, source=local\) -> /);
      assert.ok((stdoutLines[0] ?? '').includes('cli-out-🚀'));
      assert.deepEqual(fs.readFileSync(path.join(cliOutDir, 'tvek.exe')), expectedLocal);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('validates entire tvekSha256 map, version pin, and notices pin BEFORE any network call', async () => {
    const mod = await loadFetchModule();
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-pins-precheck-'));

    try {
      const outDir = path.join(tmpRoot, 'bundled', 'bin');
      let downloadCalls = 0;
      const neverDownload = async () => {
        downloadCalls++;
        throw new Error('downloadFn must never be called on pin validation failure');
      };

      const missingKeyMap = createPinMap();
      delete missingKeyMap['alpine-x64'];

      const badCases: Array<{
        name: string;
        pkg: Record<string, unknown>;
        opts?: { version?: string; envVersion?: string; requireNotices?: boolean };
        pattern: RegExp;
      }> = [
        {
          name: 'missing tvekSha256 object',
          pkg: { tvekVersion: '0.1.4', tvekNoticesSha256: null },
          pattern: /Invalid "tvekSha256"/,
        },
        {
          name: 'missing one target key',
          pkg: { tvekVersion: '0.1.4', tvekSha256: missingKeyMap, tvekNoticesSha256: null },
          pattern: /missing pinned digest for target "alpine-x64"/,
        },
        {
          name: 'extra unexpected key',
          pkg: {
            tvekVersion: '0.1.4',
            tvekSha256: createPinMap({ 'freebsd-x64': '8'.repeat(64) }),
            tvekNoticesSha256: null,
          },
          pattern: /unexpected extra target key "freebsd-x64"/,
        },
        {
          name: 'uppercase hex in unrelated target key',
          pkg: {
            tvekVersion: '0.1.4',
            tvekSha256: createPinMap({ 'darwin-arm64': 'A'.repeat(64) }),
            tvekNoticesSha256: null,
          },
          pattern: /Invalid "tvekSha256" digest for "darwin-arm64"/,
        },
        {
          name: 'short digest',
          pkg: {
            tvekVersion: '0.1.4',
            tvekSha256: createPinMap({ 'linux-x64': 'a'.repeat(63) }),
            tvekNoticesSha256: null,
          },
          pattern: /Invalid "tvekSha256" digest for "linux-x64"/,
        },
        {
          name: 'non-hex digest',
          pkg: {
            tvekVersion: '0.1.4',
            tvekSha256: createPinMap({ 'win32-arm64': 'z'.repeat(64) }),
            tvekNoticesSha256: null,
          },
          pattern: /Invalid "tvekSha256" digest for "win32-arm64"/,
        },
        {
          name: 'CLI version override mismatch',
          pkg: { tvekVersion: '0.1.4', tvekSha256: createPinMap(), tvekNoticesSha256: null },
          opts: { version: '0.1.5' },
          pattern: /no pinned digest; bump pins or use TVEK_LOCAL_BIN/,
        },
        {
          name: 'TVEK_VERSION env override mismatch',
          pkg: { tvekVersion: '0.1.4', tvekSha256: createPinMap(), tvekNoticesSha256: null },
          opts: { envVersion: '0.1.5' },
          pattern: /no pinned digest; bump pins or use TVEK_LOCAL_BIN/,
        },
        {
          name: 'missing tvekVersion in package.json',
          pkg: { tvekSha256: createPinMap(), tvekNoticesSha256: null },
          pattern: /no pinned digest; bump pins or use TVEK_LOCAL_BIN/,
        },
        {
          name: 'requireNotices with null tvekNoticesSha256',
          pkg: { tvekVersion: '0.1.4', tvekSha256: createPinMap(), tvekNoticesSha256: null },
          opts: { requireNotices: true },
          pattern: /THIRD-PARTY-NOTICES\.txt/,
        },
        {
          name: 'invalid non-null tvekNoticesSha256 even when requireNotices=false',
          pkg: {
            tvekVersion: '0.1.4',
            tvekSha256: createPinMap(),
            tvekNoticesSha256: 'A'.repeat(64),
          },
          pattern: /Invalid "tvekNoticesSha256"/,
        },
      ];

      for (let i = 0; i < badCases.length; i++) {
        const tc = badCases[i]!;
        const pkgPath = writeTempPkg(tmpRoot, `pkg-bad-${i}.json`, tc.pkg);
        await assert.rejects(
          () =>
            mod.fetchOrStageBinary({
              target: 'win32-x64',
              outDir,
              packageJsonPath: pkgPath,
              localBin: '',
              envVersion: tc.opts?.envVersion ?? '',
              version: tc.opts?.version,
              requireNotices: tc.opts?.requireNotices ?? false,
              downloadFn: neverDownload,
            }),
          tc.pattern,
          `Expected failure for case: ${tc.name}`,
        );
        assert.equal(downloadCalls, 0, `downloadFn must not be called for: ${tc.name}`);
      }
      assert.equal(fs.existsSync(outDir), false);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('fetches, verifies, and atomically writes THIRD-PARTY-NOTICES.txt and skips remote notices with TVEK_LOCAL_BIN', async () => {
    const mod = await loadFetchModule();
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-notices-'));

    try {
      const binPayload = Buffer.from('#!/bin/sh\necho tvek\n', 'utf8');
      const tarGz = buildTarGz([
        { name: 'tvek-x86_64-unknown-linux-gnu/tvek', data: binPayload },
      ]);
      const archiveSha = crypto.createHash('sha256').update(tarGz).digest('hex');
      const noticesBytes = Buffer.from('Third-Party Notices: MIT / Apache-2.0\n', 'utf8');
      const noticesSha = crypto.createHash('sha256').update(noticesBytes).digest('hex');

      const pkgPath = writeTempPkg(tmpRoot, 'package-notices.json', {
        tvekVersion: '0.1.4',
        tvekSha256: createPinMap({ 'linux-x64': archiveSha }),
        tvekNoticesSha256: noticesSha,
      });

      // 1. Happy path with --require-notices / requireNotices=true and SHA256SUMS listing notices
      const outDir1 = path.join(tmpRoot, 'case1', 'bundled', 'bin');
      const expectedNoticesPath1 = path.join(tmpRoot, 'case1', 'bundled', 'THIRD-PARTY-NOTICES.txt');
      const res1 = await mod.fetchOrStageBinary({
        target: 'linux-x64',
        outDir: outDir1,
        packageJsonPath: pkgPath,
        requireNotices: true,
        localBin: '',
        envVersion: '',
        downloadFn: async (url: string) => {
          if (url.endsWith('/SHA256SUMS')) {
            return Buffer.from(
              `${archiveSha}  tvek-x86_64-unknown-linux-gnu.tar.gz\n${noticesSha}  THIRD-PARTY-NOTICES.txt\n`,
              'utf8',
            );
          }
          if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
            return noticesBytes;
          }
          return tarGz;
        },
      });
      assert.equal(res1.sha256, archiveSha);
      assert.equal(res1.noticesPath, expectedNoticesPath1);
      assert.equal(res1.noticesSha256, noticesSha);
      assert.deepEqual(fs.readFileSync(res1.destPath), binPayload);
      assert.deepEqual(fs.readFileSync(expectedNoticesPath1), noticesBytes);

      // 2. Non-null tvekNoticesSha256 triggers notices fetch even when requireNotices=false and SHA256SUMS omits notices
      const outDir2 = path.join(tmpRoot, 'case2', 'bundled', 'bin');
      const expectedNoticesPath2 = path.join(tmpRoot, 'case2', 'bundled', 'THIRD-PARTY-NOTICES.txt');
      const res2 = await mod.fetchOrStageBinary({
        target: 'linux-x64',
        outDir: outDir2,
        packageJsonPath: pkgPath,
        requireNotices: false,
        localBin: '',
        envVersion: '',
        downloadFn: async (url: string) => {
          if (url.endsWith('/SHA256SUMS')) {
            return Buffer.from(
              `${archiveSha}  tvek-x86_64-unknown-linux-gnu.tar.gz\n`,
              'utf8',
            );
          }
          if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
            return noticesBytes;
          }
          return tarGz;
        },
      });
      assert.deepEqual(fs.readFileSync(expectedNoticesPath2), noticesBytes);
      assert.equal(res2.noticesSha256, noticesSha);

      // 3. Tampered notices fails verification and writes NEITHER binary NOR notices
      const outDir3 = path.join(tmpRoot, 'case3', 'bundled', 'bin');
      const tamperedNotices = Buffer.from('Tampered notices', 'utf8');
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'linux-x64',
            outDir: outDir3,
            packageJsonPath: pkgPath,
            requireNotices: true,
            localBin: '',
            envVersion: '',
            downloadFn: async (url: string) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(
                  `${archiveSha}  tvek-x86_64-unknown-linux-gnu.tar.gz\n`,
                  'utf8',
                );
              }
              if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
                return tamperedNotices;
              }
              return tarGz;
            },
          }),
        /SHA-256 verification failed/,
      );
      assert.equal(fs.existsSync(path.join(tmpRoot, 'case3')), false);

      // 4. Notices listed in SHA256SUMS with conflicting digest fails closed
      const outDir4 = path.join(tmpRoot, 'case4', 'bundled', 'bin');
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'linux-x64',
            outDir: outDir4,
            packageJsonPath: pkgPath,
            requireNotices: true,
            localBin: '',
            envVersion: '',
            downloadFn: async (url: string) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(
                  `${archiveSha}  tvek-x86_64-unknown-linux-gnu.tar.gz\n${'e'.repeat(64)}  THIRD-PARTY-NOTICES.txt\n`,
                  'utf8',
                );
              }
              if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
                return noticesBytes;
              }
              return tarGz;
            },
          }),
        /SHA256SUMS digest drift for "THIRD-PARTY-NOTICES\.txt"/,
      );
      assert.equal(fs.existsSync(path.join(tmpRoot, 'case4')), false);

      // 5. TVEK_LOCAL_BIN + requireNotices=false skips remote notices fetch even when tvekNoticesSha256 is non-null
      const localFile = path.join(tmpRoot, 'local-tvek');
      fs.writeFileSync(localFile, binPayload);
      const outDir5 = path.join(tmpRoot, 'case5', 'bundled', 'bin');
      let localDownloadCalls = 0;
      const res5 = await mod.fetchOrStageBinary({
        target: 'linux-x64',
        outDir: outDir5,
        packageJsonPath: pkgPath,
        requireNotices: false,
        localBin: localFile,
        downloadFn: async () => {
          localDownloadCalls++;
          throw new Error('should not download');
        },
      });
      assert.equal(localDownloadCalls, 0);
      assert.equal(res5.source, 'local');
      assert.equal(fs.existsSync(path.join(tmpRoot, 'case5', 'bundled', 'THIRD-PARTY-NOTICES.txt')), false);

      // 6. TVEK_LOCAL_BIN + requireNotices=true fetches/verifies archive and writes notices alongside local binary
      const outDir6 = path.join(tmpRoot, 'case6', 'bundled', 'bin');
      const res6 = await mod.fetchOrStageBinary({
        target: 'linux-x64',
        outDir: outDir6,
        packageJsonPath: pkgPath,
        requireNotices: true,
        localBin: localFile,
        envVersion: '',
        downloadFn: async (url: string) => {
          if (url.endsWith('/SHA256SUMS')) {
            return Buffer.from(
              `${archiveSha}  tvek-x86_64-unknown-linux-gnu.tar.gz\n${noticesSha}  THIRD-PARTY-NOTICES.txt\n`,
              'utf8',
            );
          }
          if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
            return noticesBytes;
          }
          return tarGz;
        },
      });
      assert.equal(res6.source, 'local');
      assert.deepEqual(
        fs.readFileSync(path.join(tmpRoot, 'case6', 'bundled', 'THIRD-PARTY-NOTICES.txt')),
        noticesBytes,
      );
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('generates and verifies tvek pins via scripts/pin-tvek.mjs with optional gh attestation check', async () => {
    const mod = await loadFetchModule();
    const pinMod = await loadPinModule();

    const archiveBuffers = new Map<string, Buffer>();
    const archiveBuffersNoNotices = new Map<string, Buffer>();
    const sumLines: string[] = [];
    const sumLinesNoNotices: string[] = [];
    const noticesPayload = Buffer.from('Upstream THIRD-PARTY-NOTICES\n', 'utf8');
    const noticesDigest = crypto.createHash('sha256').update(noticesPayload).digest('hex');
    for (const info of Object.values(mod.TARGETS)) {
      const bundledArchive = buildTargetArchive(mod.computeCrc32, info, {
        noticesData: noticesPayload,
      });
      archiveBuffers.set(info.archive, bundledArchive);
      sumLines.push(
        `${crypto.createHash('sha256').update(bundledArchive).digest('hex')}  ${info.archive}`,
      );

      const plainArchive = buildTargetArchive(mod.computeCrc32, info);
      archiveBuffersNoNotices.set(info.archive, plainArchive);
      sumLinesNoNotices.push(
        `${crypto.createHash('sha256').update(plainArchive).digest('hex')}  ${info.archive}`,
      );
    }
    const sumsWithNotices = Buffer.from(
      `${sumLines.join('\n')}\n${noticesDigest}  THIRD-PARTY-NOTICES.txt\n`,
      'utf8',
    );
    const sumsWithoutNotices = Buffer.from(`${sumLinesNoNotices.join('\n')}\n`, 'utf8');

    const warnings: string[] = [];
    const bundledSeenUrls: string[] = [];
    const snippet = await pinMod.generatePins({
      version: 'v0.1.7',
      warnFn: (msg) => warnings.push(msg),
      spawnFn: () => ({ status: 1, error: Object.assign(new Error('ENOENT'), { code: 'ENOENT' }) }),
      downloadFn: async (url: string) => {
        bundledSeenUrls.push(url);
        if (url.endsWith('/SHA256SUMS')) {
          return sumsWithNotices;
        }
        const filename = url.split('/').pop() ?? '';
        const buf = archiveBuffers.get(filename);
        if (!buf) {
          throw new Error(`Unexpected URL: ${url}`);
        }
        return buf;
      },
    });

    assert.equal(snippet.tvekVersion, '0.1.7');
    assert.equal(snippet.tvekNoticesSha256, noticesDigest);
    assert.deepEqual(Object.keys(snippet.tvekSha256).sort(), Object.keys(mod.TARGETS).sort());
    assert.equal(
      bundledSeenUrls.some((u) => u.endsWith('/THIRD-PARTY-NOTICES.txt')),
      false,
      'Must not download standalone THIRD-PARTY-NOTICES.txt when all 7 archives bundle it',
    );
    assert.ok(warnings.some((w) => w.includes('gh CLI is unavailable')));

    // Missing THIRD-PARTY-NOTICES.txt in all 7 archives + HTTP 404 standalone warns and sets null
    const absentWarnings: string[] = [];
    const snippetNoNotices = await pinMod.generatePins({
      version: '0.1.4',
      warnFn: (msg) => absentWarnings.push(msg),
      spawnFn: (cmd) => {
        if (cmd === 'gh') {
          return { status: 0, stdout: 'gh version 2.0.0' };
        }
        return { status: 1 };
      },
      downloadFn: async (url: string) => {
        if (url.endsWith('/SHA256SUMS')) {
          return sumsWithoutNotices;
        }
        if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
          throw new Error(`HTTP 404 while fetching "${url}".`);
        }
        const filename = url.split('/').pop() ?? '';
        return archiveBuffersNoNotices.get(filename)!;
      },
    });
    assert.equal(snippetNoNotices.tvekNoticesSha256, null);
    assert.ok(absentWarnings.some((w) => w.includes('THIRD-PARTY-NOTICES.txt')));

    const standardDownloadFn = async (url: string) => {
      if (url.endsWith('/SHA256SUMS')) {
        return sumsWithNotices;
      }
      const filename = url.split('/').pop() ?? '';
      const buf = archiveBuffers.get(filename);
      if (!buf) {
        throw new Error(`Unexpected URL: ${url}`);
      }
      return buf;
    };

    // gh attestation verify fails closed on missing attestations, 404, 403, or cryptographic errors
    for (const failStderr of [
      'Verification failed: artifact digest does not match attestation subject',
      'error: no attestations were found for tvek-x86_64-pc-windows-msvc.zip',
      'no attestations found',
      'resource not found',
      'HTTP 404: Not Found',
      'HTTP 403 Forbidden',
      'signature authentication failed',
    ]) {
      await assert.rejects(
        () =>
          pinMod.generatePins({
            version: '0.1.4',
            warnFn: () => {},
            spawnFn: (_cmd, args) => {
              if (args[0] === '--version') {
                return { status: 0, stdout: 'gh version 2.0.0' };
              }
              return { status: 1, stderr: failStderr };
            },
            downloadFn: standardDownloadFn,
          }),
        /gh attestation verify failed/,
        `Expected fail-closed rejection for stderr "${failStderr}"`,
      );
    }

    // gh CLI unavailable / unauthenticated outputs skip with warning when --skip-attestation is omitted
    for (const unauthStderr of [
      'You are not logged into any GitHub hosts. Run gh auth login to authenticate.',
      'To get started with GitHub CLI, please run:  gh auth login',
      'not logged in',
      'spawn gh ENOENT',
      'HTTP 401: Bad credentials',
    ]) {
      const unauthWarnings: string[] = [];
      const unauthSnippet = await pinMod.generatePins({
        version: '0.1.4',
        warnFn: (msg) => unauthWarnings.push(msg),
        spawnFn: (_cmd, args) => {
          if (args[0] === '--version') {
            return { status: 0, stdout: 'gh version 2.0.0' };
          }
          return { status: 1, stderr: unauthStderr };
        },
        downloadFn: standardDownloadFn,
      });
      assert.equal(unauthSnippet.tvekVersion, '0.1.4');
      assert.ok(
        unauthWarnings.some((w) => w.includes('gh CLI is unavailable or unauthenticated')),
        `Expected unavailability/unauthenticated warning for "${unauthStderr}"`,
      );
    }

    // gh attestation verify succeeds cleanly for all 7 archives with zero warnings
    const verifiedCalls: string[] = [];
    const okWarnings: string[] = [];
    const okSnippet = await pinMod.generatePins({
      version: '0.1.4',
      warnFn: (msg) => okWarnings.push(msg),
      spawnFn: (_cmd, args) => {
        if (args[0] === '--version') {
          return { status: 0, stdout: 'gh version 2.60.0' };
        }
        verifiedCalls.push(args[2] ?? '');
        return { status: 0, stdout: 'Verification succeeded!' };
      },
      downloadFn: standardDownloadFn,
    });
    assert.equal(okSnippet.tvekVersion, '0.1.4');
    assert.equal(verifiedCalls.length, Object.keys(mod.TARGETS).length);
    assert.equal(okWarnings.length, 0);

    // Word-boundary and stdout edge cases: HTTP 4010 and stdout "no attestations found" fail closed
    for (const extraFail of [
      { status: 1, stderr: 'HTTP 4010: Gateway failure' },
      { status: 1, stdout: 'no attestations found' },
      { status: 1, error: Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' }) },
    ]) {
      await assert.rejects(
        () =>
          pinMod.generatePins({
            version: '0.1.4',
            warnFn: () => {},
            spawnFn: (_cmd, args) =>
              args[0] === '--version' ? { status: 0, stdout: 'gh version 2.60.0' } : extraFail,
            downloadFn: standardDownloadFn,
          }),
        /gh attestation verify failed/,
      );
    }

    // --skip-attestation bypasses gh entirely and extracts archive-bundled notices without standalone download
    let spawnCalls = 0;
    const bundledDownloadUrls: string[] = [];
    const concurrentSnippet = await pinMod.generatePins({
      version: '0.1.7',
      skipAttestation: true,
      spawnFn: () => {
        spawnCalls++;
        return { status: 1, stderr: 'must not run' };
      },
      downloadFn: async (url: string) => {
        if (url.endsWith('/SHA256SUMS')) {
          return sumsWithNotices;
        }
        bundledDownloadUrls.push(url);
        return archiveBuffers.get(url.split('/').pop() ?? '')!;
      },
    });
    assert.equal(spawnCalls, 0);
    assert.equal(concurrentSnippet.tvekNoticesSha256, noticesDigest);
    assert.equal(bundledDownloadUrls.length, Object.keys(mod.TARGETS).length);
    assert.equal(
      bundledDownloadUrls.some((u) => u.endsWith('/THIRD-PARTY-NOTICES.txt')),
      false,
    );

    // Tampered archive fails SHA-256 verification before attestation or output
    await assert.rejects(
      () =>
        pinMod.generatePins({
          version: '0.1.4',
          skipAttestation: true,
          downloadFn: async (url: string) => {
            if (url.endsWith('/SHA256SUMS')) {
              return sumsWithoutNotices;
            }
            if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
              throw new Error(`HTTP 404 while fetching "${url}".`);
            }
            return Buffer.from('corrupted-archive', 'utf8');
          },
        }),
      /SHA-256 verification failed/,
    );

    assert.deepEqual(pinMod.parseCliArgs(['--version', 'v0.1.4', '--skip-attestation']), {
      version: '0.1.4',
      skipAttestation: true,
    });
    assert.deepEqual(pinMod.parseCliArgs([]), {
      version: undefined,
      skipAttestation: false,
    });
    assert.deepEqual(pinMod.parseCliArgs(['--skip-attestation']), {
      version: undefined,
      skipAttestation: true,
    });
    assert.throws(() => pinMod.parseCliArgs(['--version']), /Missing value for --version/);
    assert.throws(() => pinMod.parseCliArgs(['--version=']), /Missing value for --version/);
    assert.throws(() => pinMod.parseCliArgs(['--unknown']), /Unknown CLI argument/);
  });

  it('fails closed in resolveVersion when package.json lacks tvekVersion or does not exist', async () => {
    const mod = await loadFetchModule();
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-resolve-ver-'));
    try {
      const noVerPkg = writeTempPkg(tmpRoot, 'no-ver.json', { name: 'tvek-vscode' });
      assert.throws(
        () => mod.resolveVersion({ envVersion: '', packageJsonPath: noVerPkg }),
        /Missing pinned "tvekVersion"/,
      );
      assert.throws(
        () =>
          mod.resolveVersion({
            envVersion: '',
            packageJsonPath: path.join(tmpRoot, 'does-not-exist.json'),
          }),
        /Missing pinned "tvekVersion"/,
      );
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('resolves latest stable release strictly in pin-tvek and never follows API URLs or leaks tokens', async () => {
    const mod = await loadFetchModule();
    const pinMod = await loadPinModule();

    const allAssetNames = [
      'SHA256SUMS',
      ...Object.values(mod.TARGETS).map((t) => t.archive),
    ];
    const makeRelease = (overrides: Record<string, unknown> = {}) => ({
      draft: false,
      prerelease: false,
      tag_name: 'v0.1.6',
      assets: allAssetNames.map((name) => ({
        name,
        browser_download_url: `https://evil.example.com/steal/${name}`,
      })),
      ...overrides,
    });

    // Valid latest release (equal and newer allowed)
    assert.equal(
      await pinMod.resolveLatestRelease({
        currentVersion: '0.1.4',
        fetchJsonFn: async (url) => {
          assert.equal(url, pinMod.LATEST_RELEASE_API_URL);
          return makeRelease();
        },
      }),
      '0.1.6',
    );
    assert.equal(
      await pinMod.resolveLatestRelease({
        currentVersion: '0.1.6',
        fetchJsonFn: async () => makeRelease({ tag_name: 'v0.1.6' }),
      }),
      '0.1.6',
    );
    assert.equal(
      await pinMod.resolveLatestRelease({
        currentVersion: '0.1.6-rc.1',
        fetchJsonFn: async () => makeRelease({ tag_name: 'v0.1.6' }),
      }),
      '0.1.6',
    );

    // generatePins uses only fixed github.com base URLs even when API contains hostile browser_download_url
    const requestedUrls: string[] = [];
    const resolvedVer = await pinMod.resolveLatestRelease({
      currentVersion: '0.1.4',
      fetchJsonFn: async () => makeRelease(),
    });
    const archiveBuffers = new Map<string, Buffer>();
    const sumLines: string[] = [];
    const noticesPayload = Buffer.from('Notices\n', 'utf8');
    const noticesDigest = crypto.createHash('sha256').update(noticesPayload).digest('hex');
    for (const info of Object.values(mod.TARGETS)) {
      const payload = buildTargetArchive(mod.computeCrc32, info, { noticesData: noticesPayload });
      const digest = crypto.createHash('sha256').update(payload).digest('hex');
      archiveBuffers.set(info.archive, payload);
      sumLines.push(`${digest}  ${info.archive}`);
    }
    const sums = Buffer.from(
      `${sumLines.join('\n')}\n${noticesDigest}  THIRD-PARTY-NOTICES.txt\n`,
      'utf8',
    );
    await pinMod.generatePins({
      version: resolvedVer,
      skipAttestation: true,
      downloadFn: async (url) => {
        requestedUrls.push(url);
        if (url.endsWith('/SHA256SUMS')) return sums;
        return archiveBuffers.get(url.split('/').pop() ?? '')!;
      },
    });
    const expectedBase = 'https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/';
    assert.equal(requestedUrls.length, Object.keys(mod.TARGETS).length + 1);
    for (const u of requestedUrls) {
      assert.ok(u.startsWith(expectedBase), `Unexpected download URL: ${u}`);
    }

    // Rejections: draft, prerelease, non-boolean flags, bad tags, non-object JSON, missing assets, downgrades
    const rejections: Array<{ name: string; payload: unknown; currentVersion?: string; pattern: RegExp }> = [
      { name: 'draft true', payload: makeRelease({ draft: true }), pattern: /draft/ },
      { name: 'prerelease true', payload: makeRelease({ prerelease: true }), pattern: /prerelease/ },
      { name: 'draft string', payload: makeRelease({ draft: 'false' }), pattern: /"draft" must be a boolean/ },
      { name: 'prerelease null', payload: makeRelease({ prerelease: null }), pattern: /"prerelease" must be a boolean/ },
      { name: 'tag missing v', payload: makeRelease({ tag_name: '0.1.6' }), pattern: /Invalid latest release tag/ },
      { name: 'tag prerelease suffix', payload: makeRelease({ tag_name: 'v0.1.6-rc.1' }), pattern: /Invalid latest release tag/ },
      { name: 'tag whitespace', payload: makeRelease({ tag_name: ' v0.1.6' }), pattern: /Invalid latest release tag/ },
      { name: 'tag traversal', payload: makeRelease({ tag_name: 'v0.1.6/../evil' }), pattern: /Invalid latest release tag/ },
      { name: 'tag 5-digit segment', payload: makeRelease({ tag_name: 'v0.1.12345' }), pattern: /Invalid latest release tag/ },
      { name: 'non-object null', payload: null, pattern: /expected a JSON object/ },
      { name: 'non-object array', payload: [], pattern: /expected a JSON object/ },
      { name: 'missing assets field', payload: { draft: false, prerelease: false, tag_name: 'v0.1.6' }, pattern: /"assets" must be an array/ },
      {
        name: 'missing SHA256SUMS asset',
        payload: makeRelease({ assets: allAssetNames.filter((n) => n !== 'SHA256SUMS').map((name) => ({ name })) }),
        pattern: /missing required asset "SHA256SUMS"/,
      },
      {
        name: 'missing target archive',
        payload: makeRelease({ assets: allAssetNames.filter((n) => n !== 'tvek-x86_64-pc-windows-msvc.zip').map((name) => ({ name })) }),
        pattern: /missing required asset "tvek-x86_64-pc-windows-msvc\.zip"/,
      },
      { name: 'downgrade patch', payload: makeRelease({ tag_name: 'v0.1.3' }), currentVersion: '0.1.4', pattern: /Refusing downgrade/ },
      { name: 'downgrade numeric minor', payload: makeRelease({ tag_name: 'v0.2.0' }), currentVersion: '0.10.0', pattern: /Refusing downgrade/ },
      { name: 'downgrade from higher prerelease', payload: makeRelease({ tag_name: 'v0.1.6' }), currentVersion: '0.1.7-rc.1', pattern: /Refusing downgrade/ },
    ];
    for (const tc of rejections) {
      await assert.rejects(
        () =>
          pinMod.resolveLatestRelease({
            currentVersion: tc.currentVersion ?? '0.1.4',
            fetchJsonFn: async () => tc.payload,
          }),
        tc.pattern,
        `Expected rejection for ${tc.name}`,
      );
    }

    // fetchGithubApiJson: redirect refusal, 403/429 hint, 404, non-JSON, >1MiB, disallowed URL, token handling
    const secretToken = 'ghp_SUPER_SECRET_UNIT_TEST_TOKEN_9876';
    const seenHeaders: Array<Record<string, unknown>> = [];
    const apiMock = mock.method(
      https,
      'get',
      (
        url: string | URL,
        opts: { headers?: Record<string, unknown> },
        cb: (res: IncomingMessage) => void,
      ): ClientRequest => {
        seenHeaders.push(opts.headers ?? {});
        const urlStr = String(url);
        const reqEmitter = new EventEmitter() as ClientRequest;
        reqEmitter.setTimeout = () => reqEmitter;
        reqEmitter.destroy = () => reqEmitter;
        const resEmitter = new EventEmitter() as IncomingMessage;
        resEmitter.resume = () => resEmitter;
        resEmitter.destroy = () => resEmitter;

        if (urlStr.endsWith('/redirect')) {
          resEmitter.statusCode = 302;
          resEmitter.headers = { location: 'https://api.github.com/other' };
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.endsWith('/403')) {
          resEmitter.statusCode = 403;
          resEmitter.headers = {};
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.endsWith('/429')) {
          resEmitter.statusCode = 429;
          resEmitter.headers = {};
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.endsWith('/404')) {
          resEmitter.statusCode = 404;
          resEmitter.headers = {};
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.endsWith('/bad-json')) {
          resEmitter.statusCode = 200;
          resEmitter.headers = {};
          queueMicrotask(() => {
            cb(resEmitter);
            resEmitter.emit('data', Buffer.from('not-json{', 'utf8'));
            resEmitter.emit('end');
          });
        } else if (urlStr.endsWith('/too-big-cl')) {
          resEmitter.statusCode = 200;
          resEmitter.headers = { 'content-length': String(pinMod.MAX_RELEASE_JSON_BYTES + 1) };
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.endsWith('/too-big-stream')) {
          resEmitter.statusCode = 200;
          resEmitter.headers = {};
          queueMicrotask(() => {
            cb(resEmitter);
            resEmitter.emit('data', Buffer.alloc(pinMod.MAX_RELEASE_JSON_BYTES + 1, 0x61));
          });
        } else {
          resEmitter.statusCode = 200;
          resEmitter.headers = {};
          queueMicrotask(() => {
            cb(resEmitter);
            resEmitter.emit('data', Buffer.from(JSON.stringify(makeRelease()), 'utf8'));
            resEmitter.emit('end');
          });
        }
        return reqEmitter;
      },
    );

    try {
      await assert.rejects(
        () => pinMod.fetchGithubApiJson('https://github.com/repos/Xpt0xZv/tvek/releases/latest'),
        /Blocked GitHub API URL/,
      );
      await assert.rejects(
        () => pinMod.fetchGithubApiJson('https://api.github.com:8443/releases/latest'),
        /Blocked GitHub API URL/,
      );
      const apiRejections: Array<{ path: string; pattern: RegExp }> = [
        { path: '/redirect', pattern: /Refusing HTTP 302 redirect/ },
        { path: '/403', pattern: /GITHUB_TOKEN|GH_TOKEN/ },
        { path: '/429', pattern: /GITHUB_TOKEN|GH_TOKEN/ },
        { path: '/404', pattern: /HTTP 404/ },
        { path: '/bad-json', pattern: /invalid JSON/ },
        { path: '/too-big-cl', pattern: /exceeds ceiling/ },
        { path: '/too-big-stream', pattern: /exceeded maximum allowed size/ },
      ];
      for (const tc of apiRejections) {
        let caughtMessage = '';
        await assert.rejects(
          () => pinMod.fetchGithubApiJson(`https://api.github.com${tc.path}`, { token: secretToken }),
          (err: unknown) => {
            caughtMessage = err instanceof Error ? err.message : String(err);
            return tc.pattern.test(caughtMessage);
          },
        );
        assert.equal(caughtMessage.includes(secretToken), false, 'Token must never appear in error output');
      }

      const okPayload = await pinMod.fetchGithubApiJson(pinMod.LATEST_RELEASE_API_URL, {
        token: secretToken,
      });
      assert.equal((okPayload as { tag_name: string }).tag_name, 'v0.1.6');
      assert.ok(seenHeaders.every((h) => h.Authorization === `Bearer ${secretToken}`));
    } finally {
      apiMock.mock.restore();
    }
  });

  it('rejects tampered tar.gz matching SHA256SUMS, drift on tar.gz, uppercase/malformed pins, and CLI --require-notices before download', async () => {
    const mod = await loadFetchModule();
    const scriptPath = path.resolve(
      __dirname,
      '..',
      '..',
      '..',
      'scripts',
      'fetch-binary.mjs',
    );
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-adv-batchb-'));

    try {
      const binPayload = Buffer.from('#!/bin/sh\necho ok\n', 'utf8');
      const goodTarGz = buildTarGz([
        { name: 'tvek-x86_64-unknown-linux-gnu/tvek', data: binPayload },
      ]);
      const goodTarSha = crypto.createHash('sha256').update(goodTarGz).digest('hex');
      const noticesBytes = Buffer.from('Third-party notices content\n', 'utf8');
      const noticesSha = crypto.createHash('sha256').update(noticesBytes).digest('hex');

      // Malicious tar.gz containing Tar-Slip whose SHA-256 matches tampered SHA256SUMS (but not pin)
      const evilTarGz = buildTarGz([{ name: '../../evil/tvek', data: binPayload }]);
      const evilTarSha = crypto.createHash('sha256').update(evilTarGz).digest('hex');

      const pkgPath = writeTempPkg(tmpRoot, 'pkg-linux.json', {
        tvekVersion: '0.1.4',
        tvekSha256: createPinMap({ 'linux-x64': goodTarSha }),
        tvekNoticesSha256: noticesSha,
      });

      // Pre-existing outDir must stay completely empty (no extracted binary, no notices, no .tmp-*)
      const preExistingOutDir = path.join(tmpRoot, 'existing', 'bundled', 'bin');
      fs.mkdirSync(preExistingOutDir, { recursive: true });
      const customNotices = path.join(tmpRoot, 'existing', 'bundled', 'THIRD-PARTY-NOTICES.txt');

      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'linux-x64',
            outDir: preExistingOutDir,
            noticesPath: customNotices,
            requireNotices: true,
            packageJsonPath: pkgPath,
            localBin: '',
            envVersion: '',
            downloadFn: async (url: string) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(
                  `${evilTarSha}  tvek-x86_64-unknown-linux-gnu.tar.gz\n${noticesSha}  THIRD-PARTY-NOTICES.txt\n`,
                  'utf8',
                );
              }
              if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
                return noticesBytes;
              }
              return evilTarGz;
            },
          }),
        /SHA-256 verification failed/,
      );
      assert.deepEqual(fs.readdirSync(preExistingOutDir), []);
      assert.equal(fs.existsSync(customNotices), false);

      // Pin matches tar.gz, but SHA256SUMS disagrees by 1 bit -> fails closed on drift
      const driftedSha = `${goodTarSha.slice(0, 63)}${goodTarSha.endsWith('0') ? '1' : '0'}`;
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'linux-x64',
            outDir: preExistingOutDir,
            noticesPath: customNotices,
            requireNotices: true,
            packageJsonPath: pkgPath,
            localBin: '',
            envVersion: '',
            downloadFn: async (url: string) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(
                  `${driftedSha}  tvek-x86_64-unknown-linux-gnu.tar.gz\n${noticesSha}  THIRD-PARTY-NOTICES.txt\n`,
                  'utf8',
                );
              }
              if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
                return noticesBytes;
              }
              return goodTarGz;
            },
          }),
        /SHA256SUMS digest drift/,
      );
      assert.deepEqual(fs.readdirSync(preExistingOutDir), []);
      assert.equal(fs.existsSync(customNotices), false);

      // Uppercase hex inside SHA256SUMS matching lowercase pin succeeds cleanly
      const outUpperSums = path.join(tmpRoot, 'upper-sums', 'bundled', 'bin');
      const resUpperSums = await mod.fetchOrStageBinary({
        target: 'linux-x64',
        outDir: outUpperSums,
        requireNotices: true,
        packageJsonPath: pkgPath,
        localBin: '',
        envVersion: '',
        downloadFn: async (url: string) => {
          if (url.endsWith('/SHA256SUMS')) {
            return Buffer.from(
              `${goodTarSha.toUpperCase()}  tvek-x86_64-unknown-linux-gnu.tar.gz\n${noticesSha.toUpperCase()}  THIRD-PARTY-NOTICES.txt\n`,
              'utf8',
            );
          }
          if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
            return noticesBytes;
          }
          return goodTarGz;
        },
      });
      assert.equal(resUpperSums.sha256, goodTarSha);
      assert.deepEqual(fs.readFileSync(resUpperSums.destPath), binPayload);

      // Additional malformed package.json / pin / notices cases that MUST throw before downloadFn
      const localDummy = path.join(tmpRoot, 'dummy-local-bin');
      fs.writeFileSync(localDummy, binPayload);

      let netCalls = 0;
      const neverDownload = async () => {
        netCalls++;
        throw new Error('downloadFn must never be called');
      };

      const rawBadJsons: Array<{ name: string; content: string; requireNotices?: boolean; version?: string; localBin?: string; pattern: RegExp }> = [
        {
          name: 'null tvekSha256',
          content: JSON.stringify({ tvekVersion: '0.1.4', tvekSha256: null, tvekNoticesSha256: null }),
          pattern: /Invalid "tvekSha256"/,
        },
        {
          name: 'array tvekSha256',
          content: JSON.stringify({ tvekVersion: '0.1.4', tvekSha256: [], tvekNoticesSha256: null }),
          pattern: /Invalid "tvekSha256"/,
        },
        {
          name: '65-char hex digest',
          content: JSON.stringify({ tvekVersion: '0.1.4', tvekSha256: createPinMap({ 'win32-x64': 'a'.repeat(65) }), tvekNoticesSha256: null }),
          pattern: /Invalid "tvekSha256" digest for "win32-x64"/,
        },
        {
          name: 'trailing space in digest',
          content: JSON.stringify({ tvekVersion: '0.1.4', tvekSha256: createPinMap({ 'win32-x64': `${'a'.repeat(64)} ` }), tvekNoticesSha256: null }),
          pattern: /Invalid "tvekSha256" digest for "win32-x64"/,
        },
        {
          name: 'uppercase hex in active target win32-x64',
          content: JSON.stringify({ tvekVersion: '0.1.4', tvekSha256: createPinMap({ 'win32-x64': 'F'.repeat(64) }), tvekNoticesSha256: null }),
          pattern: /Invalid "tvekSha256" digest for "win32-x64"/,
        },
        {
          name: 'non-string digest value',
          content: JSON.stringify({ tvekVersion: '0.1.4', tvekSha256: createPinMap({ 'linux-arm64': 12345 }), tvekNoticesSha256: null }),
          pattern: /Invalid "tvekSha256" digest for "linux-arm64"/,
        },
        {
          name: '__proto__ own key inside tvekSha256',
          content: `{"tvekVersion":"0.1.4","tvekSha256":{"__proto__":"${'0'.repeat(64)}",${Object.entries(createPinMap()).map(([k, v]) => `"${k}":"${String(v)}"`).join(',')}},"tvekNoticesSha256":null}`,
          pattern: /unexpected extra target key "__proto__"/,
        },
        {
          name: 'invalid JSON file',
          content: '{not-valid-json',
          pattern: /Failed to parse/,
        },
        {
          name: 'prerelease version override mismatch',
          content: JSON.stringify({ tvekVersion: '0.1.4', tvekSha256: createPinMap(), tvekNoticesSha256: null }),
          version: '0.1.4-rc.1',
          pattern: /no pinned digest; bump pins or use TVEK_LOCAL_BIN/,
        },
        {
          name: 'requireNotices with omitted tvekNoticesSha256',
          content: JSON.stringify({ tvekVersion: '0.1.4', tvekSha256: createPinMap() }),
          requireNotices: true,
          pattern: /"tvekNoticesSha256" is missing/,
        },
        {
          name: 'requireNotices with malformed tvekNoticesSha256',
          content: JSON.stringify({ tvekVersion: '0.1.4', tvekSha256: createPinMap(), tvekNoticesSha256: 'BADHEX' }),
          requireNotices: true,
          pattern: /Invalid "tvekNoticesSha256"/,
        },
        {
          name: 'TVEK_LOCAL_BIN + requireNotices=true with null tvekNoticesSha256',
          content: JSON.stringify({ tvekVersion: '0.1.4', tvekSha256: createPinMap(), tvekNoticesSha256: null }),
          requireNotices: true,
          localBin: localDummy,
          pattern: /"tvekNoticesSha256" is null/,
        },
        {
          name: 'TVEK_LOCAL_BIN + requireNotices=true with version override mismatch',
          content: JSON.stringify({ tvekVersion: '0.1.4', tvekSha256: createPinMap(), tvekNoticesSha256: noticesSha }),
          requireNotices: true,
          localBin: localDummy,
          version: '0.1.5',
          pattern: /no pinned digest; bump pins or use TVEK_LOCAL_BIN/,
        },
      ];

      for (let i = 0; i < rawBadJsons.length; i++) {
        const tc = rawBadJsons[i]!;
        const p = path.join(tmpRoot, `raw-bad-${i}.json`);
        fs.writeFileSync(p, tc.content, 'utf8');
        await assert.rejects(
          () =>
            mod.fetchOrStageBinary({
              target: 'win32-x64',
              outDir: path.join(tmpRoot, `never-out-${i}`),
              packageJsonPath: p,
              requireNotices: tc.requireNotices ?? false,
              version: tc.version,
              envVersion: '',
              localBin: tc.localBin ?? '',
              downloadFn: neverDownload,
            }),
          tc.pattern,
          `Expected pre-network rejection for: ${tc.name}`,
        );
        assert.equal(netCalls, 0);
      }

      // Missing package.json path rejects before download
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'win32-x64',
            outDir: path.join(tmpRoot, 'missing-pkg-out'),
            packageJsonPath: path.join(tmpRoot, 'nonexistent-package.json'),
            localBin: '',
            envVersion: '',
            downloadFn: neverDownload,
          }),
        /does not exist/,
      );
      assert.equal(netCalls, 0);

      // TVEK_LOCAL_BIN + requireNotices=false works even with null notices, mismatched envVersion, and 0 downloads
      const localOkOut = path.join(tmpRoot, 'local-ok-no-notices', 'bundled', 'bin');
      const localOk = await mod.fetchOrStageBinary({
        target: 'linux-x64',
        outDir: localOkOut,
        packageJsonPath: writeTempPkg(tmpRoot, 'pkg-null-notices.json', {
          tvekVersion: '0.1.4',
          tvekSha256: createPinMap(),
          tvekNoticesSha256: null,
        }),
        requireNotices: false,
        envVersion: '9.9.9',
        localBin: localDummy,
        downloadFn: neverDownload,
      });
      assert.equal(netCalls, 0);
      assert.equal(localOk.source, 'local');
      assert.equal(fs.existsSync(path.join(tmpRoot, 'local-ok-no-notices', 'bundled', 'THIRD-PARTY-NOTICES.txt')), false);

      // Whitespace-only TVEK_LOCAL_BIN must NOT bypass pinned checks
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'win32-x64',
            outDir: path.join(tmpRoot, 'ws-local-out'),
            packageJsonPath: path.join(tmpRoot, 'pkg-null-notices.json'),
            requireNotices: true,
            localBin: '   ',
            envVersion: '',
            downloadFn: neverDownload,
          }),
        /"tvekNoticesSha256" is null/,
      );
      assert.equal(netCalls, 0);

      // Empty notices buffer rejected with zero files written
      const emptyNoticesOut = path.join(tmpRoot, 'empty-notices-out');
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'linux-x64',
            outDir: path.join(emptyNoticesOut, 'bundled', 'bin'),
            packageJsonPath: pkgPath,
            requireNotices: true,
            localBin: '',
            envVersion: '',
            downloadFn: async (url: string) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(`${goodTarSha}  tvek-x86_64-unknown-linux-gnu.tar.gz\n`, 'utf8');
              }
              if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
                return Buffer.alloc(0);
              }
              return goodTarGz;
            },
          }),
        /empty or invalid/,
      );
      assert.equal(fs.existsSync(emptyNoticesOut), false);

      // TVEK_LOCAL_BIN + requireNotices=true + tampered notices writes NEITHER binary NOR notices
      const localTamperedOut = path.join(tmpRoot, 'local-tampered-notices');
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'linux-x64',
            outDir: path.join(localTamperedOut, 'bundled', 'bin'),
            packageJsonPath: pkgPath,
            requireNotices: true,
            localBin: localDummy,
            envVersion: '',
            downloadFn: async (url: string) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(`${goodTarSha}  tvek-x86_64-unknown-linux-gnu.tar.gz\n`, 'utf8');
              }
              if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
                return Buffer.from('tampered notices', 'utf8');
              }
              return goodTarGz;
            },
          }),
        /SHA-256 verification failed/,
      );
      assert.equal(fs.existsSync(localTamperedOut), false);

      // Real repository package.json validates cleanly for both default and --require-notices
      const repoPins = mod.loadPackagePins(undefined, { requireNotices: false });
      assert.equal(repoPins.pinnedVersion, '0.1.7');
      assert.equal(Object.keys(repoPins.sha256Map).length, 7);
      assert.match(repoPins.noticesSha256 ?? '', /^[0-9a-f]{64}$/);
      assert.equal(
        repoPins.noticesSha256,
        'ffde446a58822dc26ac639373f0d01dc35c18d8eb7b56351d7709156d59f89c8',
      );
      const repoPinsStrict = mod.loadPackagePins(undefined, { requireNotices: true });
      assert.equal(repoPinsStrict.noticesSha256, repoPins.noticesSha256);

      // Real CLI rejects --target prototype keys, --version override, and --require-notices before network
      for (const protoTarget of ['constructor', 'toString']) {
        const cliProto = spawnSync(
          process.execPath,
          [scriptPath, '--target', protoTarget],
          { encoding: 'utf8', env: { ...process.env, TVEK_LOCAL_BIN: '', TVEK_VERSION: '' } },
        );
        assert.equal(cliProto.status, 1);
        assert.match(cliProto.stderr, /Unsupported target/);
      }

      const cliBadVer = spawnSync(
        process.execPath,
        [scriptPath, '--target=linux-x64', '--version=9.9.9'],
        { encoding: 'utf8', env: { ...process.env, TVEK_LOCAL_BIN: '', TVEK_VERSION: '' } },
      );
      assert.equal(cliBadVer.status, 1);
      assert.match(cliBadVer.stderr, /no pinned digest; bump pins or use TVEK_LOCAL_BIN/);

      if (repoPins.noticesSha256 === null) {
        const cliReqNotices = spawnSync(
          process.execPath,
          [scriptPath, '--target=linux-x64', '--require-notices'],
          { encoding: 'utf8', env: { ...process.env, TVEK_LOCAL_BIN: '', TVEK_VERSION: '' } },
        );
        assert.equal(cliReqNotices.status, 1);
        assert.match(cliReqNotices.stderr, /tvekNoticesSha256.*null/);
      }
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('hardens downloadHttpsBuffer redirects/limits, rejects archive duplicates/bombs, and verifies pin-tvek failure modes', async () => {
    const mod = await loadFetchModule();
    const pinMod = await loadPinModule();

    // 1. downloadHttpsBuffer redirect limit, missing Location, protocol-relative redirect, HTTP 404, Content-Length & chunk overflow
    const getMock = mock.method(
      https,
      'get',
      (
        url: string | URL,
        _opts: unknown,
        cb: (res: IncomingMessage) => void,
      ): ClientRequest => {
        const urlStr = String(url);
        const reqEmitter = new EventEmitter() as ClientRequest;
        reqEmitter.setTimeout = () => reqEmitter;
        reqEmitter.destroy = (err?: Error) => {
          if (err) {
            queueMicrotask(() => reqEmitter.emit('error', err));
          }
          return reqEmitter;
        };

        const resEmitter = new EventEmitter() as IncomingMessage;
        resEmitter.resume = () => resEmitter;
        resEmitter.destroy = (err?: Error) => {
          if (err) {
            queueMicrotask(() => resEmitter.emit('error', err));
          }
          return resEmitter;
        };

        if (urlStr.includes('/loop')) {
          resEmitter.statusCode = 302;
          resEmitter.headers = { location: 'https://github.com/loop' };
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.includes('/no-loc')) {
          resEmitter.statusCode = 302;
          resEmitter.headers = {};
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.includes('/proto-rel')) {
          resEmitter.statusCode = 302;
          resEmitter.headers = { location: '//evil.example.com/payload.zip' };
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.includes('/not-found')) {
          resEmitter.statusCode = 404;
          resEmitter.headers = {};
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.includes('/big-cl')) {
          resEmitter.statusCode = 200;
          resEmitter.headers = { 'content-length': '1024' };
          queueMicrotask(() => cb(resEmitter));
        } else if (urlStr.includes('/big-stream')) {
          resEmitter.statusCode = 200;
          resEmitter.headers = {};
          queueMicrotask(() => {
            cb(resEmitter);
            resEmitter.emit('data', Buffer.alloc(600, 0x41));
          });
        }
        return reqEmitter;
      },
    );

    try {
      await assert.rejects(
        () => mod.downloadHttpsBuffer('https://github.com/loop', { maxRedirects: 2 }),
        /Exceeded maximum redirect count/,
      );
      await assert.rejects(
        () => mod.downloadHttpsBuffer('https://github.com/no-loc'),
        /missing Location header/,
      );
      await assert.rejects(
        () => mod.downloadHttpsBuffer('https://github.com/proto-rel'),
        /Blocked download URL "https:\/\/evil\.example\.com\/payload\.zip"/,
      );
      await assert.rejects(
        () => mod.downloadHttpsBuffer('https://github.com/not-found'),
        /HTTP 404/,
      );
      await assert.rejects(
        () => mod.downloadHttpsBuffer('https://github.com/big-cl', { maxBytes: 512 }),
        /exceeds ceiling/,
      );
      await assert.rejects(
        () => mod.downloadHttpsBuffer('https://github.com/big-stream', { maxBytes: 512 }),
        /Download exceeded maximum allowed size/,
      );
    } finally {
      getMock.mock.restore();
    }

    // 2. Archive edge cases: duplicate binary in tar.gz & zip, gzip/zip bombs, directory Tar-Slip, LFH/CD mismatch
    const bin = Buffer.from('binary-bytes', 'utf8');
    const dupTar = buildTarGz([
      { name: 'tvek-x86_64-unknown-linux-gnu/tvek', data: bin },
      { name: 'tvek-x86_64-unknown-linux-gnu/tvek', data: bin },
    ]);
    assert.throws(
      () => mod.extractTarGzEntry(dupTar, 'tvek-x86_64-unknown-linux-gnu/tvek'),
      /Duplicate binary entry/,
    );

    const dirTarSlip = buildTarGz([{ name: '../../evil-dir/', typeflag: '5' }]);
    assert.throws(
      () => mod.extractTarGzEntry(dirTarSlip, 'tvek-x86_64-unknown-linux-gnu/tvek'),
      /Unsafe archive entry path/,
    );

    const bombTar = buildTarGz([
      { name: 'tvek-x86_64-unknown-linux-gnu/tvek', data: Buffer.alloc(4096, 0x41) },
    ]);
    assert.throws(
      () => mod.extractTarGzEntry(bombTar, 'tvek-x86_64-unknown-linux-gnu/tvek', 512),
      /Cannot create a Buffer larger than|exceeds|maxOutputLength|buffer/i,
    );

    const dupZip = buildZip(mod.computeCrc32, [
      { name: 'tvek-x86_64-pc-windows-msvc/tvek.exe', data: bin },
      { name: 'tvek-x86_64-pc-windows-msvc/tvek.exe', data: bin },
    ]);
    assert.throws(
      () => mod.extractZipEntry(dupZip, 'tvek-x86_64-pc-windows-msvc/tvek.exe'),
      /Duplicate binary entry/,
    );

    // Stored (uncompressed method 0) ZIP extraction
    const storedZip = buildZip(mod.computeCrc32, [
      { name: 'tvek-x86_64-pc-windows-msvc/tvek.exe', data: bin, compressionMethod: 0 },
    ]);
    assert.deepEqual(
      mod.extractZipEntry(storedZip, 'tvek-x86_64-pc-windows-msvc/tvek.exe'),
      bin,
    );

    // 3. pin-tvek.mjs fail-closed invariants
    const archiveBuffers = new Map<string, Buffer>();
    const sumLines: string[] = [];
    for (const info of Object.values(mod.TARGETS)) {
      const payload = buildTargetArchive(mod.computeCrc32, info);
      const digest = crypto.createHash('sha256').update(payload).digest('hex');
      archiveBuffers.set(info.archive, payload);
      sumLines.push(`${digest}  ${info.archive}`);
    }
    const noticesPayload = Buffer.from('Notices\n', 'utf8');
    const noticesDigest = crypto.createHash('sha256').update(noticesPayload).digest('hex');

    // Missing target in SHA256SUMS throws before archive downloads
    let archiveDownloadCount = 0;
    await assert.rejects(
      () =>
        pinMod.generatePins({
          version: '0.1.4',
          skipAttestation: true,
          downloadFn: async (url: string) => {
            if (url.endsWith('/SHA256SUMS')) {
              return Buffer.from(`${sumLines.slice(0, 6).join('\n')}\n`, 'utf8');
            }
            archiveDownloadCount++;
            return Buffer.alloc(0);
          },
        }),
      /was not listed in SHA256SUMS/,
    );
    assert.equal(archiveDownloadCount, 0);

    // Notices listed in SHA256SUMS but returning HTTP 404 must fail closed (NOT fall back to null)
    await assert.rejects(
      () =>
        pinMod.generatePins({
          version: '0.1.4',
          skipAttestation: true,
          downloadFn: async (url: string) => {
            if (url.endsWith('/SHA256SUMS')) {
              return Buffer.from(
                `${sumLines.join('\n')}\n${noticesDigest}  THIRD-PARTY-NOTICES.txt\n`,
                'utf8',
              );
            }
            if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
              throw new Error(`HTTP 404 while fetching "${url}".`);
            }
            return archiveBuffers.get(url.split('/').pop() ?? '')!;
          },
        }),
      /HTTP 404/,
    );

    // Notices digest mismatch against SHA256SUMS fails closed
    await assert.rejects(
      () =>
        pinMod.generatePins({
          version: '0.1.4',
          skipAttestation: true,
          downloadFn: async (url: string) => {
            if (url.endsWith('/SHA256SUMS')) {
              return Buffer.from(
                `${sumLines.join('\n')}\n${'e'.repeat(64)}  THIRD-PARTY-NOTICES.txt\n`,
                'utf8',
              );
            }
            if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
              return noticesPayload;
            }
            return archiveBuffers.get(url.split('/').pop() ?? '')!;
          },
        }),
      /SHA-256 verification failed/,
    );
  });

  it('rejects ZIP Local File Header vs Central Directory filename mismatch during extractZipEntry', async () => {
    const mod = await loadFetchModule();
    const bin = Buffer.from('binary-bytes', 'utf8');
    const lfhMismatchZip = buildZip(mod.computeCrc32, [
      {
        name: 'tvek-x86_64-pc-windows-msvc/tvek.exe',
        localName: '../../evil/tvek.exe',
        data: bin,
      },
    ]);
    assert.throws(
      () => mod.extractZipEntry(lfhMismatchZip, 'tvek-x86_64-pc-windows-msvc/tvek.exe'),
      /Local File Header|mismatch|Unsafe archive entry path/i,
    );
  });

  it('extracts and verifies archive-bundled THIRD-PARTY-NOTICES.txt across tar.gz and zip in fetch-binary and pin-tvek', async () => {
    const mod = await loadFetchModule();
    const pinMod = await loadPinModule();
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-bundled-notices-'));

    try {
      const binPayload = Buffer.from('tvek-v017-binary', 'utf8');
      const noticesBytes = Buffer.from('Bundled Third-Party Notices v0.1.7\n', 'utf8');
      const noticesSha = crypto.createHash('sha256').update(noticesBytes).digest('hex');

      // Root and nested single-subdir extraction in both tar.gz and zip
      for (const targetKey of ['linux-x64', 'win32-x64'] as const) {
        const info = mod.TARGETS[targetKey]!;
        for (const noticesEntryName of [
          'THIRD-PARTY-NOTICES.txt',
          `${path.posix.dirname(info.entry)}/THIRD-PARTY-NOTICES.txt`,
        ]) {
          const archive = buildTargetArchive(mod.computeCrc32, info, {
            binaryData: binPayload,
            noticesData: noticesBytes,
            noticesEntryName,
          });
          const bundle = mod.extractArchiveBundle(archive, info, { includeNotices: true });
          assert.deepEqual(bundle.binaryBytes, binPayload);
          assert.deepEqual(bundle.noticesBytes, noticesBytes);
          assert.deepEqual(mod.extractOptionalNotices(archive, info.format), noticesBytes);
        }

        // fetchOrStageBinary extracts bundled notices with zero standalone HTTP download
        const archive = buildTargetArchive(mod.computeCrc32, info, {
          binaryData: binPayload,
          noticesData: noticesBytes,
        });
        const archiveSha = crypto.createHash('sha256').update(archive).digest('hex');
        const pkgPath = writeTempPkg(tmpRoot, `pkg-${targetKey}.json`, {
          tvekVersion: '0.1.7',
          tvekSha256: createPinMap({ [targetKey]: archiveSha }),
          tvekNoticesSha256: noticesSha,
        });
        const outDir = path.join(tmpRoot, `out-${targetKey}`, 'bundled', 'bin');
        const requestedUrls: string[] = [];
        const res = await mod.fetchOrStageBinary({
          target: targetKey,
          outDir,
          packageJsonPath: pkgPath,
          requireNotices: true,
          localBin: '',
          envVersion: '',
          downloadFn: async (url) => {
            requestedUrls.push(url);
            if (url.endsWith('/SHA256SUMS')) {
              return Buffer.from(`${archiveSha}  ${info.archive}\n`, 'utf8');
            }
            if (url.endsWith(`/${info.archive}`)) {
              return archive;
            }
            throw new Error(`Unexpected standalone URL: ${url}`);
          },
        });
        assert.deepEqual(fs.readFileSync(res.destPath), binPayload);
        assert.deepEqual(
          fs.readFileSync(path.join(tmpRoot, `out-${targetKey}`, 'bundled', 'THIRD-PARTY-NOTICES.txt')),
          noticesBytes,
        );
        assert.equal(requestedUrls.length, 2);

        // Digest mismatch on archive-bundled notices fails closed with zero staged files
        const badPkgPath = writeTempPkg(tmpRoot, `pkg-bad-notices-${targetKey}.json`, {
          tvekVersion: '0.1.7',
          tvekSha256: createPinMap({ [targetKey]: archiveSha }),
          tvekNoticesSha256: 'f'.repeat(64),
        });
        const badOutDir = path.join(tmpRoot, `bad-${targetKey}`, 'bundled', 'bin');
        await assert.rejects(
          () =>
            mod.fetchOrStageBinary({
              target: targetKey,
              outDir: badOutDir,
              packageJsonPath: badPkgPath,
              requireNotices: true,
              localBin: '',
              envVersion: '',
              downloadFn: async (url) => {
                if (url.endsWith('/SHA256SUMS')) {
                  return Buffer.from(`${archiveSha}  ${info.archive}\n`, 'utf8');
                }
                return archive;
              },
            }),
          /SHA-256 verification failed/,
        );
        assert.equal(fs.existsSync(path.join(tmpRoot, `bad-${targetKey}`)), false);
      }

      // localBin + requireNotices=true extracts bundled notices from verified target archive
      const linuxInfo = mod.TARGETS['linux-x64']!;
      const linuxArchive = buildTargetArchive(mod.computeCrc32, linuxInfo, {
        binaryData: binPayload,
        noticesData: noticesBytes,
      });
      const linuxArchiveSha = crypto.createHash('sha256').update(linuxArchive).digest('hex');
      const localBinPath = path.join(tmpRoot, 'local-v017-tvek');
      fs.writeFileSync(localBinPath, binPayload);
      const localPkgPath = writeTempPkg(tmpRoot, 'pkg-local-v017.json', {
        tvekVersion: '0.1.7',
        tvekSha256: createPinMap({ 'linux-x64': linuxArchiveSha }),
        tvekNoticesSha256: noticesSha,
      });
      const localOutDir = path.join(tmpRoot, 'local-v017', 'bundled', 'bin');
      const localUrls: string[] = [];
      const localRes = await mod.fetchOrStageBinary({
        target: 'linux-x64',
        outDir: localOutDir,
        packageJsonPath: localPkgPath,
        requireNotices: true,
        localBin: localBinPath,
        envVersion: '',
        downloadFn: async (url) => {
          localUrls.push(url);
          if (url.endsWith('/SHA256SUMS')) {
            return Buffer.from(`${linuxArchiveSha}  ${linuxInfo.archive}\n`, 'utf8');
          }
          return linuxArchive;
        },
      });
      assert.equal(localRes.source, 'local');
      assert.equal(localUrls.some((u) => u.endsWith('/THIRD-PARTY-NOTICES.txt')), false);
      assert.deepEqual(
        fs.readFileSync(path.join(tmpRoot, 'local-v017', 'bundled', 'THIRD-PARTY-NOTICES.txt')),
        noticesBytes,
      );

      // Security guards on tar.gz notices: traversal, symlink, duplicate, empty, oversized
      const oversizedPayload = Buffer.alloc(mod.MAX_NOTICES_BYTES + 1, 0x41);
      const badTars: Array<{ name: string; buf: Buffer; pattern: RegExp }> = [
        {
          name: 'tar traversal',
          buf: buildTarGz([{ name: '../../THIRD-PARTY-NOTICES.txt', data: noticesBytes }]),
          pattern: /Unsafe archive entry path/,
        },
        {
          name: 'tar symlink',
          buf: buildTarGz([{ name: 'tvek-x86_64-unknown-linux-gnu/THIRD-PARTY-NOTICES.txt', typeflag: '2' }]),
          pattern: /Unsafe tar entry typeflag/,
        },
        {
          name: 'tar duplicate root+subdir',
          buf: buildTarGz([
            { name: 'THIRD-PARTY-NOTICES.txt', data: noticesBytes },
            { name: 'tvek-x86_64-unknown-linux-gnu/THIRD-PARTY-NOTICES.txt', data: noticesBytes },
          ]),
          pattern: /Duplicate notices entry/,
        },
        {
          name: 'tar empty notices',
          buf: buildTarGz([{ name: 'THIRD-PARTY-NOTICES.txt', data: Buffer.alloc(0) }]),
          pattern: /Empty notices entry/,
        },
        {
          name: 'tar oversized notices',
          buf: buildTarGz([{ name: 'THIRD-PARTY-NOTICES.txt', data: oversizedPayload }]),
          pattern: /exceeds maximum allowed size/,
        },
      ];
      for (const tc of badTars) {
        assert.throws(
          () => mod.extractOptionalNotices(tc.buf, 'tar.gz'),
          tc.pattern,
          `Expected rejection for ${tc.name}`,
        );
      }

      // Security guards on zip notices: traversal, symlink, duplicate, empty, oversized
      const badZips: Array<{ name: string; buf: Buffer; pattern: RegExp }> = [
        {
          name: 'zip traversal',
          buf: buildZip(mod.computeCrc32, [
            { name: '../THIRD-PARTY-NOTICES.txt', data: noticesBytes },
          ]),
          pattern: /Unsafe archive entry path/,
        },
        {
          name: 'zip symlink',
          buf: buildZip(mod.computeCrc32, [
            { name: 'THIRD-PARTY-NOTICES.txt', data: Buffer.from('/etc/passwd'), unixMode: 0o120777 },
          ]),
          pattern: /symbolic links are forbidden/,
        },
        {
          name: 'zip duplicate root+subdir',
          buf: buildZip(mod.computeCrc32, [
            { name: 'THIRD-PARTY-NOTICES.txt', data: noticesBytes },
            { name: 'tvek-x86_64-pc-windows-msvc/THIRD-PARTY-NOTICES.txt', data: noticesBytes },
          ]),
          pattern: /Duplicate notices entry/,
        },
        {
          name: 'zip empty notices',
          buf: buildZip(mod.computeCrc32, [
            { name: 'THIRD-PARTY-NOTICES.txt', data: Buffer.alloc(0) },
          ]),
          pattern: /Empty notices entry/,
        },
        {
          name: 'zip oversized notices',
          buf: buildZip(mod.computeCrc32, [
            { name: 'THIRD-PARTY-NOTICES.txt', data: oversizedPayload },
          ]),
          pattern: /exceeds maximum allowed size/,
        },
      ];
      for (const tc of badZips) {
        assert.throws(
          () => mod.extractOptionalNotices(tc.buf, 'zip'),
          tc.pattern,
          `Expected rejection for ${tc.name}`,
        );
      }

      // pin-tvek rejects partial presence (6/7), digest mismatch across targets, and SHA256SUMS drift
      const makePinFixture = (
        perTarget: (info: TargetMetadata) => Buffer | undefined,
        extraSumsLine = '',
      ) => {
        const map = new Map<string, Buffer>();
        const lines: string[] = [];
        for (const info of Object.values(mod.TARGETS)) {
          const buf =
            perTarget(info) ??
            buildTargetArchive(mod.computeCrc32, info, { noticesData: noticesBytes });
          map.set(info.archive, buf);
          lines.push(`${crypto.createHash('sha256').update(buf).digest('hex')}  ${info.archive}`);
        }
        const sums = Buffer.from(`${lines.join('\n')}\n${extraSumsLine}`, 'utf8');
        return async (url: string) => {
          if (url.endsWith('/SHA256SUMS')) return sums;
          return map.get(url.split('/').pop() ?? '')!;
        };
      };

      await assert.rejects(
        () =>
          pinMod.generatePins({
            version: '0.1.7',
            skipAttestation: true,
            downloadFn: makePinFixture((info) =>
              info.target === 'alpine-x64'
                ? buildTargetArchive(mod.computeCrc32, info)
                : undefined,
            ),
          }),
        /Inconsistent THIRD-PARTY-NOTICES\.txt presence/,
      );

      await assert.rejects(
        () =>
          pinMod.generatePins({
            version: '0.1.7',
            skipAttestation: true,
            downloadFn: makePinFixture((info) =>
              info.target === 'darwin-arm64'
                ? buildTargetArchive(mod.computeCrc32, info, {
                    noticesData: Buffer.from('Different notices bytes!\n', 'utf8'),
                  })
                : undefined,
            ),
          }),
        /Inconsistent THIRD-PARTY-NOTICES\.txt digests/,
      );

      await assert.rejects(
        () =>
          pinMod.generatePins({
            version: '0.1.7',
            skipAttestation: true,
            downloadFn: makePinFixture(
              () => undefined,
              `${'0'.repeat(64)}  THIRD-PARTY-NOTICES.txt\n`,
            ),
          }),
        /SHA256SUMS digest drift/,
      );

      // Missing notices in archive + missing standalone asset fails closed when requireNotices=true
      const plainLinuxArchive = buildTargetArchive(mod.computeCrc32, linuxInfo, {
        binaryData: binPayload,
      });
      const plainLinuxSha = crypto.createHash('sha256').update(plainLinuxArchive).digest('hex');
      const plainPkgPath = writeTempPkg(tmpRoot, 'pkg-missing-notices.json', {
        tvekVersion: '0.1.7',
        tvekSha256: createPinMap({ 'linux-x64': plainLinuxSha }),
        tvekNoticesSha256: noticesSha,
      });
      const missingOutDir = path.join(tmpRoot, 'missing-notices', 'bundled', 'bin');
      await assert.rejects(
        () =>
          mod.fetchOrStageBinary({
            target: 'linux-x64',
            outDir: missingOutDir,
            packageJsonPath: plainPkgPath,
            requireNotices: true,
            localBin: '',
            envVersion: '',
            downloadFn: async (url) => {
              if (url.endsWith('/SHA256SUMS')) {
                return Buffer.from(`${plainLinuxSha}  ${linuxInfo.archive}\n`, 'utf8');
              }
              if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
                throw new Error(`HTTP 404 while fetching "${url}".`);
              }
              return plainLinuxArchive;
            },
          }),
        /HTTP 404/,
      );
      assert.equal(fs.existsSync(path.join(tmpRoot, 'missing-notices')), false);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('normalizes CRLF to LF on THIRD-PARTY-NOTICES.txt while rejecting invalid UTF-8, NUL bytes, and real text diffs', async () => {
    const mod = await loadFetchModule();
    const pinMod = await loadPinModule();
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-crlf-notices-'));

    try {
      const lfNotices = Buffer.from('License line 1\nLicense line 2\n', 'utf8');
      const crlfNotices = Buffer.from('License line 1\r\nLicense line 2\r\n', 'utf8');
      const expectedSha = crypto.createHash('sha256').update(lfNotices).digest('hex');

      assert.deepEqual(mod.normalizeNoticesBuffer(lfNotices), lfNotices);
      assert.deepEqual(mod.normalizeNoticesBuffer(crlfNotices), lfNotices);
      assert.throws(() => mod.normalizeNoticesBuffer(Buffer.alloc(0)), /empty or invalid/);
      assert.throws(
        () => mod.normalizeNoticesBuffer(Buffer.alloc(mod.MAX_NOTICES_BYTES + 1, 0x41)),
        /exceeds maximum allowed size/,
      );
      assert.throws(
        () => mod.normalizeNoticesBuffer(Buffer.from([0xff, 0xfe, 0xfd])),
        /not valid UTF-8/,
      );
      assert.throws(
        () => mod.normalizeNoticesBuffer(Buffer.from('hello\0world\n', 'utf8')),
        /NUL byte/,
      );

      // pin-tvek produces a single canonical LF digest when win32 has CRLF and Unix targets have LF
      const archiveBuffers = new Map<string, Buffer>();
      const sumLines: string[] = [];
      for (const info of Object.values(mod.TARGETS)) {
        const archive = buildTargetArchive(mod.computeCrc32, info, {
          noticesData: info.isWindows ? crlfNotices : lfNotices,
        });
        archiveBuffers.set(info.archive, archive);
        sumLines.push(
          `${crypto.createHash('sha256').update(archive).digest('hex')}  ${info.archive}`,
        );
      }
      const sums = Buffer.from(`${sumLines.join('\n')}\n`, 'utf8');
      const snippet = await pinMod.generatePins({
        version: '0.1.7',
        skipAttestation: true,
        downloadFn: async (url) => {
          if (url.endsWith('/SHA256SUMS')) return sums;
          return archiveBuffers.get(url.split('/').pop() ?? '')!;
        },
      });
      assert.equal(snippet.tvekNoticesSha256, expectedSha);

      // Actual text difference after CRLF->LF normalization still fails closed in pin-tvek
      const diffBuffers = new Map(archiveBuffers);
      const diffLines: string[] = [];
      for (const info of Object.values(mod.TARGETS)) {
        if (info.target === 'win32-x64') {
          const modified = buildTargetArchive(mod.computeCrc32, info, {
            noticesData: Buffer.from('License line 1\r\nLicense line 2 MODIFIED\r\n', 'utf8'),
          });
          diffBuffers.set(info.archive, modified);
          diffLines.push(
            `${crypto.createHash('sha256').update(modified).digest('hex')}  ${info.archive}`,
          );
        } else {
          const existing = archiveBuffers.get(info.archive)!;
          diffLines.push(
            `${crypto.createHash('sha256').update(existing).digest('hex')}  ${info.archive}`,
          );
        }
      }
      const diffSums = Buffer.from(`${diffLines.join('\n')}\n`, 'utf8');
      await assert.rejects(
        () =>
          pinMod.generatePins({
            version: '0.1.7',
            skipAttestation: true,
            downloadFn: async (url) => {
              if (url.endsWith('/SHA256SUMS')) return diffSums;
              return diffBuffers.get(url.split('/').pop() ?? '')!;
            },
          }),
        /Inconsistent THIRD-PARTY-NOTICES\.txt digests/,
      );

      // fetchOrStageBinary verifies CRLF win32 archive against LF pin and stages LF bytes
      const winInfo = mod.TARGETS['win32-x64']!;
      const winArchive = archiveBuffers.get(winInfo.archive)!;
      const winArchiveSha = crypto.createHash('sha256').update(winArchive).digest('hex');
      const pkgPath = writeTempPkg(tmpRoot, 'pkg-crlf.json', {
        tvekVersion: '0.1.7',
        tvekSha256: createPinMap({ 'win32-x64': winArchiveSha }),
        tvekNoticesSha256: expectedSha,
      });
      const outDir = path.join(tmpRoot, 'out-win', 'bundled', 'bin');
      await mod.fetchOrStageBinary({
        target: 'win32-x64',
        outDir,
        packageJsonPath: pkgPath,
        requireNotices: true,
        localBin: '',
        envVersion: '',
        downloadFn: async (url) => {
          if (url.endsWith('/SHA256SUMS')) {
            return Buffer.from(`${winArchiveSha}  ${winInfo.archive}\n`, 'utf8');
          }
          return winArchive;
        },
      });
      assert.deepEqual(
        fs.readFileSync(path.join(tmpRoot, 'out-win', 'bundled', 'THIRD-PARTY-NOTICES.txt')),
        lfNotices,
      );
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
