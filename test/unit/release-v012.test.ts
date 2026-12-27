import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import type { ClientRequest, IncomingMessage } from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { describe, it, mock } from 'node:test';
import { pathToFileURL } from 'node:url';
import zlib from 'node:zlib';

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');

interface TargetMetadata {
  readonly target: string;
  readonly archive: string;
  readonly entry: string;
  readonly binaryName: string;
  readonly format: 'zip' | 'tar.gz';
}

interface FetchBinaryModule {
  TARGETS: Record<string, TargetMetadata>;
  MAX_NOTICES_BYTES: number;
  computeCrc32(buf: Buffer): number;
  normalizeNoticesBuffer(rawBytes: Buffer): Buffer;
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
  }): Promise<{ destPath: string; version: string; noticesSha256?: string }>;
  resolveVersion(opts?: {
    cliVersion?: string;
    envVersion?: string;
    packageJsonPath?: string;
  }): string;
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

interface VerifyVsixModule {
  verifyVsixEntries(
    entries: ReadonlyArray<string | { name: string; isDirectory?: boolean; uncompressedSize?: number }>,
    options: { target: string; release?: boolean },
  ): { target: string; release: boolean; entryCount: number; entries: string[]; hasNotices: boolean };
  verifyVsixBuffer(
    vsixBuffer: Buffer,
    options: { target: string; release?: boolean },
  ): { target: string; release: boolean; entryCount: number; entries: string[]; hasNotices: boolean };
}

async function importScript<T>(name: string): Promise<T> {
  return (await import(pathToFileURL(path.join(REPO_ROOT, 'scripts', name)).href)) as T;
}

function buildZip(
  computeCrc32: (buf: Buffer) => number,
  entries: ReadonlyArray<{ name: string; data: Buffer; unixMode?: number; compressionMethod?: 0 | 8 }>,
): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, 'utf8');
    const method = entry.compressionMethod ?? 8;
    const compressed = method === 0 ? entry.data : zlib.deflateRawSync(entry.data);
    const crc = computeCrc32(entry.data);

    const localHeader = Buffer.alloc(30 + nameBytes.length);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(entry.data.length, 22);
    localHeader.writeUInt16LE(nameBytes.length, 26);
    nameBytes.copy(localHeader, 30);

    const centralHeader = Buffer.alloc(46 + nameBytes.length);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(entry.data.length, 24);
    centralHeader.writeUInt16LE(nameBytes.length, 28);
    centralHeader.writeUInt32LE(((entry.unixMode ?? 0o100644) << 16) >>> 0, 38);
    centralHeader.writeUInt32LE(offset, 42);
    nameBytes.copy(centralHeader, 46);

    localParts.push(localHeader, compressed);
    centralParts.push(centralHeader);
    offset += localHeader.length + compressed.length;
  }

  const cdBuffer = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuffer.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cdBuffer, eocd]);
}

function buildMinimalTarGz(entryName: string, data: Buffer): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(entryName, 0, Math.min(100, Buffer.byteLength(entryName)), 'utf8');
  header.write('0000755\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  header.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
  header.write('00000000000\0', 136, 12, 'ascii');
  header.fill(0x20, 148, 156);
  header[156] = '0'.charCodeAt(0);
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += header[i]!;
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  const rem = data.length % 512;
  const pad = rem === 0 ? Buffer.alloc(0) : Buffer.alloc(512 - rem, 0);
  return zlib.gzipSync(Buffer.concat([header, data, pad, Buffer.alloc(1024, 0)]));
}

function makeMockReq(
  onDestroy?: (err?: Error) => void,
): { req: ClientRequest; triggerTimeout: () => void } {
  let timeoutCb: (() => void) | undefined;
  const req = new EventEmitter() as ClientRequest;
  req.setTimeout = (_ms: number, cb?: () => void) => {
    timeoutCb = cb;
    return req;
  };
  req.destroy = (err?: Error) => {
    onDestroy?.(err);
    if (err) {
      queueMicrotask(() => req.emit('error', err));
    }
    return req;
  };
  return {
    req,
    triggerTimeout: () => {
      timeoutCb?.();
    },
  };
}

function parseWorkflowJobs(yamlText: string): Map<string, string[]> {
  const lines = yamlText.split(/\r?\n/);
  const jobsIdx = lines.findIndex((l) => /^jobs:\s*$/.test(l));
  assert.ok(jobsIdx >= 0, 'Expected top-level jobs: section in release.yml');
  const jobs = new Map<string, string[]>();
  let currentJob: string | undefined;
  for (let i = jobsIdx + 1; i < lines.length; i++) {
    const line = lines[i]!;
    const jobMatch = /^ {2}([a-zA-Z0-9_-]+):\s*$/.exec(line);
    if (jobMatch) {
      currentJob = jobMatch[1]!;
      jobs.set(currentJob, []);
      continue;
    }
    if (currentJob && line.trim().length > 0 && !/^\s/.test(line)) {
      break;
    }
    if (currentJob) {
      jobs.get(currentJob)!.push(line);
    }
  }
  return jobs;
}

function extractJobNeeds(lines: ReadonlyArray<string>): string[] {
  const needs: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed.startsWith('needs:')) {
      continue;
    }
    const inline = trimmed.slice('needs:'.length).trim();
    if (inline.length > 0) {
      const cleaned = inline.startsWith('[') && inline.endsWith(']') ? inline.slice(1, -1) : inline;
      for (const item of cleaned.split(',')) {
        const name = item.trim();
        if (name.length > 0) {
          needs.push(name);
        }
      }
      return needs;
    }
    for (let j = i + 1; j < lines.length; j++) {
      const entry = lines[j]!;
      const entryTrimmed = entry.trim();
      if (entryTrimmed.length === 0) {
        continue;
      }
      if (!entryTrimmed.startsWith('- ')) {
        break;
      }
      needs.push(entryTrimmed.slice(2).trim());
    }
    return needs;
  }
  return needs;
}

function extractCheckoutRefs(lines: ReadonlyArray<string>): string[] {
  const refs: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed.includes('actions/checkout@')) {
      continue;
    }
    for (let j = i + 1; j < lines.length; j++) {
      const next = lines[j]!.trim();
      if (next.startsWith('- name:') || next.startsWith('- uses:')) {
        break;
      }
      if (next.startsWith('ref:')) {
        refs.push(next.slice('ref:'.length).trim());
        break;
      }
    }
  }
  return refs;
}

describe('v0.1.2 adversarial release verification', () => {
  it('pin-tvek latest mode rejects hostile booleans, tags, assets, downgrades, and keeps fixed base URL', async () => {
    const fetchMod = await importScript<FetchBinaryModule>('fetch-binary.mjs');
    const pinMod = await importScript<PinTvekModule>('pin-tvek.mjs');
    const allAssets = ['SHA256SUMS', ...Object.values(fetchMod.TARGETS).map((t) => t.archive)];

    const makeRelease = (overrides: Record<string, unknown> = {}) => ({
      draft: false,
      prerelease: false,
      tag_name: 'v0.1.6',
      assets: allAssets.map((name) => ({
        name,
        browser_download_url: `https://evil.example.com/drop/${name}`,
      })),
      ...overrides,
    });

    // Strict boolean checks for draft / prerelease
    for (const badFlag of [0, 1, 'false', 'true', null, undefined, [], {}]) {
      await assert.rejects(
        () => pinMod.resolveLatestRelease({ fetchJsonFn: async () => makeRelease({ draft: badFlag }) }),
        /"draft" must be a boolean/,
      );
      await assert.rejects(
        () => pinMod.resolveLatestRelease({ fetchJsonFn: async () => makeRelease({ prerelease: badFlag }) }),
        /"prerelease" must be a boolean/,
      );
    }

    // Hostile tag_name values (suffixes, whitespace, traversal, Unicode, CRLF, NUL, RTL, bounds)
    for (const badTag of [
      '',
      'V0.1.6',
      '0.1.6',
      'v0.1.6 ',
      ' v0.1.6',
      'v0.1.6\n',
      'v0.1.6\r\n',
      'v0.1.6\0',
      'v0.1.6\u202e',
      'v0.1.6-alpha.1',
      'v0.1.6+build.42',
      'v0.1.6/../v0.1.5',
      'v0.1.6\\..\\evil',
      'v0..6',
      'v0.1.６',
      'v10000.0.0',
      null,
      123,
    ]) {
      await assert.rejects(
        () => pinMod.resolveLatestRelease({ fetchJsonFn: async () => makeRelease({ tag_name: badTag }) }),
        /Invalid latest release tag|"tag_name" must be a string/,
        `Expected rejection for tag_name=${JSON.stringify(badTag)}`,
      );
    }

    // Missing each of the 7 target archives and SHA256SUMS individually
    for (const missing of allAssets) {
      await assert.rejects(
        () =>
          pinMod.resolveLatestRelease({
            fetchJsonFn: async () =>
              makeRelease({
                assets: allAssets.filter((n) => n !== missing).map((name) => ({ name })),
              }),
          }),
        new RegExp(`missing required asset "${missing.replaceAll('.', '\\.')}"`),
      );
    }

    // Non-object / null / primitive asset entries cannot satisfy requirements
    await assert.rejects(
      () =>
        pinMod.resolveLatestRelease({
          fetchJsonFn: async () =>
            makeRelease({
              assets: [null, 'SHA256SUMS', { name: 42 }, { name: 'constructor' }],
            }),
        }),
      /missing required asset/,
    );

    // Null-prototype JSON object payload accepted when all invariants hold
    const nullProtoPayload = Object.assign(Object.create(null) as Record<string, unknown>, makeRelease());
    assert.equal(
      await pinMod.resolveLatestRelease({
        currentVersion: '0.1.6',
        fetchJsonFn: async () => nullProtoPayload,
      }),
      '0.1.6',
    );

    // Downgrade comparisons (major, minor, patch) and invalid currentVersion
    for (const [latest, current] of [
      ['v0.99.99', '1.0.0'],
      ['v0.1.9', '0.2.0'],
      ['v0.1.5', '0.1.6'],
    ] as const) {
      await assert.rejects(
        () =>
          pinMod.resolveLatestRelease({
            currentVersion: current,
            fetchJsonFn: async () => makeRelease({ tag_name: latest }),
          }),
        /Refusing downgrade/,
      );
    }
    await assert.rejects(
      () =>
        pinMod.resolveLatestRelease({
          currentVersion: 'not-a-semver',
          fetchJsonFn: async () => makeRelease(),
        }),
      /Invalid tvek/,
    );

    // Notices-absent returns null + warning, and ALL download URLs use fixed base despite hostile browser_download_url
    const resolvedVer = await pinMod.resolveLatestRelease({
      currentVersion: '0.1.4',
      fetchJsonFn: async () =>
        makeRelease({
          assets: allAssets.map((name, i) => ({
            name,
            browser_download_url:
              i % 2 === 0
                ? `file:///etc/${name}`
                : `https://evil.example.com/${name}?redirect=1`,
          })),
        }),
    });
    const buffers = new Map<string, Buffer>();
    const sumLines: string[] = [];
    for (const info of Object.values(fetchMod.TARGETS)) {
      const binBytes = Buffer.from(`bin-${info.target}`, 'utf8');
      const data =
        info.format === 'zip'
          ? buildZip(fetchMod.computeCrc32, [{ name: info.entry, data: binBytes }])
          : buildMinimalTarGz(info.entry, binBytes);
      buffers.set(info.archive, data);
      sumLines.push(`${crypto.createHash('sha256').update(data).digest('hex')}  ${info.archive}`);
    }
    const sumsBuf = Buffer.from(`${sumLines.join('\n')}\n`, 'utf8');
    const seenUrls: string[] = [];
    const warnings: string[] = [];
    const snippet = await pinMod.generatePins({
      version: resolvedVer,
      skipAttestation: true,
      warnFn: (msg) => warnings.push(msg),
      downloadFn: async (url) => {
        seenUrls.push(url);
        if (url.endsWith('/SHA256SUMS')) return sumsBuf;
        if (url.endsWith('/THIRD-PARTY-NOTICES.txt')) {
          throw new Error(`HTTP 404 while fetching "${url}".`);
        }
        return buffers.get(url.split('/').pop() ?? '')!;
      },
    });
    assert.equal(snippet.tvekVersion, '0.1.6');
    assert.equal(snippet.tvekNoticesSha256, null);
    assert.ok(warnings.some((w) => w.includes('THIRD-PARTY-NOTICES.txt') && w.includes('null')));
    const expectedBase = 'https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/';
    assert.equal(seenUrls.length, Object.keys(fetchMod.TARGETS).length + 2);
    for (const url of seenUrls) {
      assert.ok(url.startsWith(expectedBase), `URL escaped fixed base: ${url}`);
    }

    // parseCliArgs edge cases
    assert.deepEqual(pinMod.parseCliArgs([]), { version: undefined, skipAttestation: false });
    for (const badArgs of [
      ['--latest'],
      ['0.1.7'],
      ['--version', '0.1.7', '--bogus'],
      ['--version', 'v0.1.7\r\n'],
      ['--version', ' v0.1.7 '],
      ['--version', 'v0.1.7\r\nevil'],
    ]) {
      assert.throws(() => pinMod.parseCliArgs(badArgs), `Expected rejection for args=${JSON.stringify(badArgs)}`);
    }
  });

  it('pin-tvek fetchGithubApiJson refuses 3xx, enforces exact 1 MiB cap, times out, blocks host bypasses, and never leaks token', async () => {
    const pinMod = await importScript<PinTvekModule>('pin-tvek.mjs');
    const secretToken = 'ghp_ADVERSARIAL_SECRET_TOKEN_XYZ_12345';
    const fallbackToken = 'ghp_FALLBACK_CLEAN_TOKEN_67890';
    const capturedAuthHeaders: Array<string | undefined> = [];
    const savedGithubToken = process.env.GITHUB_TOKEN;
    const savedGhToken = process.env.GH_TOKEN;

    const apiMock = mock.method(
      https,
      'get',
      (url: string | URL, opts: { headers?: Record<string, string> }, cb: (res: IncomingMessage) => void) => {
        const urlStr = String(url);
        capturedAuthHeaders.push(opts.headers?.Authorization);
        const { req, triggerTimeout } = makeMockReq();
        const res = new EventEmitter() as IncomingMessage;
        res.resume = () => res;
        res.destroy = (err?: Error) => {
          if (err) queueMicrotask(() => res.emit('error', err));
          return res;
        };

        const statusMatch = /\/status\/(\d+)$/.exec(urlStr);
        if (statusMatch) {
          res.statusCode = Number.parseInt(statusMatch[1]!, 10);
          res.headers = { location: 'https://api.github.com/repos/other/repo' };
          queueMicrotask(() => cb(res));
        } else if (urlStr.endsWith('/empty')) {
          res.statusCode = 200;
          res.headers = {};
          queueMicrotask(() => {
            cb(res);
            res.emit('end');
          });
        } else if (urlStr.endsWith('/html')) {
          res.statusCode = 200;
          res.headers = {};
          queueMicrotask(() => {
            cb(res);
            res.emit('data', Buffer.from('<html>502</html>', 'utf8'));
            res.emit('end');
          });
        } else if (urlStr.endsWith('/exact-limit')) {
          const prefix = '{"pad":"';
          const suffix = '"}';
          const payload = `${prefix}${'x'.repeat(pinMod.MAX_RELEASE_JSON_BYTES - prefix.length - suffix.length)}${suffix}`;
          const buf = Buffer.from(payload, 'utf8');
          assert.equal(buf.length, pinMod.MAX_RELEASE_JSON_BYTES);
          res.statusCode = 200;
          res.headers = { 'content-length': String(buf.length) };
          queueMicrotask(() => {
            cb(res);
            res.emit('data', buf);
            res.emit('end');
          });
        } else if (urlStr.endsWith('/spoofed-cl-overflow')) {
          res.statusCode = 200;
          res.headers = { 'content-length': '10' };
          const half = Math.ceil((pinMod.MAX_RELEASE_JSON_BYTES + 1) / 2);
          queueMicrotask(() => {
            cb(res);
            res.emit('data', Buffer.alloc(half, 0x61));
            res.emit('data', Buffer.alloc(half, 0x62));
          });
        } else if (urlStr.endsWith('/hang')) {
          queueMicrotask(triggerTimeout);
        } else {
          res.statusCode = 200;
          res.headers = {};
          queueMicrotask(() => {
            cb(res);
            res.emit('data', Buffer.from('"primitive"', 'utf8'));
            res.emit('end');
          });
        }
        return req;
      },
    );

    try {
      for (const badUrl of [
        'http://api.github.com/repos/Xpt0xZv/tvek/releases/latest',
        'https://api.github.com./repos/Xpt0xZv/tvek/releases/latest',
        'https://api.github.com.evil.com/repos/Xpt0xZv/tvek/releases/latest',
        'https://user:pass@api.github.com/repos/Xpt0xZv/tvek/releases/latest',
        'https://api.github.com:8443/repos/Xpt0xZv/tvek/releases/latest',
      ]) {
        await assert.rejects(() => pinMod.fetchGithubApiJson(badUrl, { token: secretToken }), /Blocked GitHub API URL/);
      }

      for (const code of [301, 302, 303, 307, 308]) {
        await assert.rejects(
          () => pinMod.fetchGithubApiJson(`https://api.github.com/status/${code}`, { token: secretToken }),
          new RegExp(`Refusing HTTP ${code} redirect`),
        );
      }

      for (const [suffix, pattern] of [
        ['/status/403', /GITHUB_TOKEN|GH_TOKEN/],
        ['/status/429', /GITHUB_TOKEN|GH_TOKEN/],
        ['/status/404', /HTTP 404/],
        ['/status/500', /HTTP 500/],
        ['/empty', /invalid JSON/],
        ['/html', /invalid JSON/],
        ['/spoofed-cl-overflow', /exceeded maximum allowed size/],
        ['/hang', /timed out/],
      ] as const) {
        let errMsg = '';
        await assert.rejects(
          () => pinMod.fetchGithubApiJson(`https://api.github.com${suffix}`, { token: secretToken, timeoutMs: 25 }),
          (err: unknown) => {
            errMsg = err instanceof Error ? err.message : String(err);
            return pattern.test(errMsg);
          },
        );
        assert.equal(errMsg.includes(secretToken), false);
      }

      // Exact 1 MiB body succeeds
      const exactObj = (await pinMod.fetchGithubApiJson('https://api.github.com/exact-limit', {
        token: secretToken,
      })) as { pad: string };
      assert.ok(exactObj.pad.length > 0);

      // JSON primitive is rejected by resolveLatestRelease
      await assert.rejects(
        () =>
          pinMod.resolveLatestRelease({
            fetchJsonFn: () => pinMod.fetchGithubApiJson('https://api.github.com/primitive'),
          }),
        /expected a JSON object/,
      );

      // CRLF-tainted GITHUB_TOKEN is skipped in favor of clean GH_TOKEN
      capturedAuthHeaders.length = 0;
      process.env.GITHUB_TOKEN = `${secretToken}\r\nInjected: 1`;
      process.env.GH_TOKEN = fallbackToken;
      await pinMod.fetchGithubApiJson('https://api.github.com/primitive');
      assert.deepEqual(capturedAuthHeaders, [`Bearer ${fallbackToken}`]);

      // CRLF-only env token and NUL/CRLF direct tokens omit Authorization header completely
      capturedAuthHeaders.length = 0;
      delete process.env.GH_TOKEN;
      process.env.GITHUB_TOKEN = `${secretToken}\r\nbad`;
      await pinMod.fetchGithubApiJson('https://api.github.com/primitive');
      await pinMod.fetchGithubApiJson('https://api.github.com/primitive', { token: `${secretToken}\0bad` });
      await pinMod.fetchGithubApiJson('https://api.github.com/primitive', { token: `${secretToken}\r\nbad` });
      assert.deepEqual(capturedAuthHeaders, [undefined, undefined, undefined]);

      // CLI error exits 1 with empty stdout and never echoes token
      const cliErr = spawnSync(process.execPath, [path.join(REPO_ROOT, 'scripts', 'pin-tvek.mjs'), '--latest'], {
        encoding: 'utf8',
        env: { ...process.env, GITHUB_TOKEN: secretToken, GH_TOKEN: fallbackToken },
      });
      assert.equal(cliErr.status, 1);
      assert.equal(cliErr.stdout, '');
      assert.equal(cliErr.stderr.includes(secretToken), false);
      assert.equal(cliErr.stderr.includes(fallbackToken), false);
    } finally {
      apiMock.mock.restore();
      if (savedGithubToken === undefined) delete process.env.GITHUB_TOKEN;
      else process.env.GITHUB_TOKEN = savedGithubToken;
      if (savedGhToken === undefined) delete process.env.GH_TOKEN;
      else process.env.GH_TOKEN = savedGhToken;
    }
  });

  it('verify-vsix allows only extension/images/icon.png in real ZIP buffers and rejects sibling or symlink images', async () => {
    const fetchMod = await importScript<FetchBinaryModule>('fetch-binary.mjs');
    const verifyMod = await importScript<VerifyVsixModule>('verify-vsix.mjs');

    const baseEntries = [
      { name: '[Content_Types].xml', data: Buffer.from('<Types/>', 'utf8') },
      { name: 'extension.vsixmanifest', data: Buffer.from('<PackageManifest/>', 'utf8') },
      { name: 'extension/package.json', data: Buffer.from('{}', 'utf8') },
      { name: 'extension/LICENSE', data: Buffer.from('MIT', 'utf8') },
      { name: 'extension/dist/extension.js', data: Buffer.from('1', 'utf8') },
      { name: 'extension/bundled/bin/tvek.exe', data: Buffer.from('MZ', 'utf8') },
    ];
    const iconBytes = fs.readFileSync(path.join(REPO_ROOT, 'images', 'icon.png'));
    const okZip = buildZip(fetchMod.computeCrc32, [
      ...baseEntries,
      { name: 'extension/images/', data: Buffer.alloc(0), unixMode: 0o040755, compressionMethod: 0 },
      { name: 'extension/images/icon.png', data: iconBytes },
    ]);
    assert.ok(
      verifyMod.verifyVsixBuffer(okZip, { target: 'win32-x64', release: false }).entries.includes(
        'extension/images/icon.png',
      ),
    );

    for (const badImage of [
      'extension/images/icon.svg',
      'extension/images/other.png',
      'extension/images/ICON.PNG',
      'extension/images/icon.png/evil',
      'extension/images/sub/icon.png',
      'extension/images',
      'extension/images/.tvek.tmp-1',
    ]) {
      const badZip = buildZip(fetchMod.computeCrc32, [
        ...baseEntries,
        { name: badImage, data: Buffer.from('x', 'utf8') },
      ]);
      assert.throws(
        () => verifyMod.verifyVsixBuffer(badZip, { target: 'win32-x64', release: false }),
        /Disallowed VSIX|Forbidden temporary/,
      );
    }

    const symlinkIconZip = buildZip(fetchMod.computeCrc32, [
      ...baseEntries,
      { name: 'extension/images/icon.png', data: Buffer.from('/etc/passwd', 'utf8'), unixMode: 0o120777 },
    ]);
    assert.throws(
      () => verifyMod.verifyVsixBuffer(symlinkIconZip, { target: 'win32-x64', release: false }),
      /symbolic links are forbidden/,
    );
  });

  it('enforces package manifest, lockfile, icon PNG IHDR, activationEvents, and .vscodeignore invariants', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as {
      name: string;
      version: string;
      tvekVersion: string;
      tvekSha256: Record<string, string>;
      tvekNoticesSha256: string | null;
      icon: string;
      galleryBanner: { color: string; theme: string };
      activationEvents: string[];
    };
    const lock = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package-lock.json'), 'utf8')) as {
      version: string;
      packages: Record<string, { version: string }>;
    };

    assert.equal(pkg.name, 'tvek');
    assert.equal(pkg.version, '0.1.4');
    assert.equal(lock.version, pkg.version);
    assert.equal(lock.packages['']?.version, pkg.version);
    assert.equal(pkg.tvekVersion, '0.1.7');
    assert.match(pkg.tvekNoticesSha256 ?? '', /^[0-9a-f]{64}$/);
    assert.equal(
      pkg.tvekNoticesSha256,
      'ffde446a58822dc26ac639373f0d01dc35c18d8eb7b56351d7709156d59f89c8',
    );

    const expectedTargets = [
      'alpine-x64',
      'darwin-arm64',
      'darwin-x64',
      'linux-arm64',
      'linux-x64',
      'win32-arm64',
      'win32-x64',
    ];
    assert.deepEqual(Object.keys(pkg.tvekSha256).sort(), expectedTargets);
    for (const [target, digest] of Object.entries(pkg.tvekSha256)) {
      assert.match(digest, /^[0-9a-f]{64}$/, `Digest for ${target} must be lowercase hex64`);
    }

    assert.deepEqual(pkg.activationEvents, ['onLanguage:json', 'onLanguage:jsonc']);
    assert.equal(pkg.icon, 'images/icon.png');
    assert.deepEqual(pkg.galleryBanner, { color: '#2B2D42', theme: 'dark' });

    const vscodeignoreLines = fs
      .readFileSync(path.join(REPO_ROOT, '.vscodeignore'), 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim());
    assert.ok(vscodeignoreLines.includes('!images/icon.png'));
    assert.equal(vscodeignoreLines.includes('!images/icon.svg'), false);
    assert.equal(vscodeignoreLines.includes('!images/**'), false);

    const png = fs.readFileSync(path.join(REPO_ROOT, 'images', 'icon.png'));
    assert.ok(png.length > 0 && png.length <= 64 * 1024, `icon.png size out of budget: ${png.length}`);
    assert.deepEqual(png.subarray(0, 8), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
    assert.equal(png.readUInt32BE(8), 13);
    assert.equal(png.subarray(12, 16).toString('ascii'), 'IHDR');
    assert.equal(png.readUInt32BE(16), 256);
    assert.equal(png.readUInt32BE(20), 256);
    assert.equal(png[24], 8);
    assert.equal(png[25], 6);

    const svg = fs.readFileSync(path.join(REPO_ROOT, 'images', 'icon.svg'), 'utf8');
    assert.match(svg, /<!--[^>]*msedge[^>]*-->/);
    assert.match(svg, /viewBox="0 0 256 256"/);
  });

  it('fetch-binary fails closed with --require-notices on null pin, has no stale version fallback, and checks notices edge cases', async () => {
    const fetchMod = await importScript<FetchBinaryModule>('fetch-binary.mjs');
    const fetchScript = path.join(REPO_ROOT, 'scripts', 'fetch-binary.mjs');
    const fetchSrc = fs.readFileSync(fetchScript, 'utf8');
    assert.equal(fetchSrc.includes('0.1.3'), false, 'Stale 0.1.3 fallback must not remain in fetch-binary.mjs');

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-qa-fetch-'));
    try {
      const outDir = path.join(tmpRoot, 'out');
      // Synthetic null-notices manifest MUST fail closed before any download when requireNotices=true
      const nullNoticesPkg = path.join(tmpRoot, 'pkg-null-notices.json');
      fs.writeFileSync(
        nullNoticesPkg,
        JSON.stringify({
          name: 'tvek-vscode',
          tvekVersion: '0.1.7',
          tvekSha256: {
            'win32-x64': '1'.repeat(64),
            'win32-arm64': '2'.repeat(64),
            'darwin-x64': '3'.repeat(64),
            'darwin-arm64': '4'.repeat(64),
            'linux-x64': '5'.repeat(64),
            'linux-arm64': '6'.repeat(64),
            'alpine-x64': '7'.repeat(64),
          },
          tvekNoticesSha256: null,
        }),
        'utf8',
      );
      let netCalls = 0;
      await assert.rejects(
        () =>
          fetchMod.fetchOrStageBinary({
            target: 'win32-x64',
            outDir,
            packageJsonPath: nullNoticesPkg,
            requireNotices: true,
            localBin: '',
            envVersion: '',
            downloadFn: async () => {
              netCalls++;
              throw new Error('must not download');
            },
          }),
        /tvekNoticesSha256.*null/,
      );
      assert.equal(netCalls, 0);
      assert.equal(fs.existsSync(outDir), false);

      // CLI against repo package.json rejects mismatched version with --require-notices and empty stdout
      const reqBadVerRun = spawnSync(
        process.execPath,
        [fetchScript, '--target=win32-x64', '--version=9.9.9', '--out-dir', outDir, '--require-notices'],
        { encoding: 'utf8', env: { ...process.env, TVEK_LOCAL_BIN: '', TVEK_VERSION: '' } },
      );
      assert.equal(reqBadVerRun.status, 1);
      assert.equal(reqBadVerRun.stdout, '');
      assert.match(reqBadVerRun.stderr, /no pinned digest/);
      assert.equal(fs.existsSync(outDir), false);

      // Adversarial CRLF/LF normalization boundaries: lone CR, CRCRLF, UTF-8 BOM preserved, exact MAX_NOTICES_BYTES
      assert.deepEqual(
        fetchMod.normalizeNoticesBuffer(Buffer.from('a\rb\r\nc\r\r\nd', 'utf8')),
        Buffer.from('a\rb\nc\r\nd', 'utf8'),
      );
      const bomInput = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('MIT\r\n', 'utf8')]);
      const bomNormalized = fetchMod.normalizeNoticesBuffer(bomInput);
      assert.deepEqual(bomNormalized.subarray(0, 3), Buffer.from([0xef, 0xbb, 0xbf]));
      assert.deepEqual(bomNormalized.subarray(3), Buffer.from('MIT\n', 'utf8'));

      const exactCap = Buffer.alloc(fetchMod.MAX_NOTICES_BYTES, 0x41);
      assert.equal(fetchMod.normalizeNoticesBuffer(exactCap).length, fetchMod.MAX_NOTICES_BYTES);
      assert.throws(
        () => fetchMod.normalizeNoticesBuffer(Buffer.alloc(fetchMod.MAX_NOTICES_BYTES + 1, 0x41)),
        /exceeds maximum allowed size/,
      );

      const nullVerPkg = path.join(tmpRoot, 'pkg-null-ver.json');
      fs.writeFileSync(nullVerPkg, JSON.stringify({ name: 'tvek-vscode', tvekVersion: null }), 'utf8');
      assert.throws(
        () => fetchMod.resolveVersion({ envVersion: '', packageJsonPath: nullVerPkg }),
        /Missing pinned "tvekVersion"/,
      );
      assert.throws(
        () => fetchMod.resolveVersion({ envVersion: '   ', packageJsonPath: nullVerPkg }),
        /Missing pinned "tvekVersion"/,
      );
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('release.yml enforces validate-tag gating, least privilege, SHA pins, and fail-closed publish/preflight', () => {
    const yml = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'release.yml'), 'utf8');
    assert.match(yml, /^permissions: \{\}\s*$/m);

    const jobs = parseWorkflowJobs(yml);
    const jobNames = [...jobs.keys()];
    assert.equal(jobNames[0], 'validate-tag');

    const validateTagText = jobs.get('validate-tag')!.join('\n');
    assert.match(validateTagText, /^ {4}permissions: \{\}\s*$/m);
    assert.match(validateTagText, /TAG_NAME: \$\{\{ inputs\.tag \|\| github\.ref_name \}\}/);
    assert.match(validateTagText, /-gt 64/);
    assert.match(validateTagText, /ref=refs\/tags\/%s/);
    // No inline GitHub expression inside validate-tag run: script
    const runSection = validateTagText.slice(validateTagText.indexOf('run: |'));
    assert.equal(runSection.includes('${{'), false, 'validate-tag run script must not interpolate ${{ }}');

    // Every job invoking actions/checkout must directly depend on validate-tag and constrain ref to refs/tags/...
    const allowedCheckoutRefs = new Set([
      "${{ inputs.tag && format('refs/tags/{0}', inputs.tag) || github.ref }}",
      '${{ needs.validate-tag.outputs.ref }}',
    ]);
    for (const [jobName, lines] of jobs.entries()) {
      const text = lines.join('\n');
      if (text.includes('actions/checkout@')) {
        const needs = extractJobNeeds(lines);
        assert.ok(needs.includes('validate-tag'), `${jobName} must list validate-tag in needs`);
        const refs = extractCheckoutRefs(lines);
        assert.ok(refs.length > 0, `${jobName} checkout must specify ref`);
        for (const ref of refs) {
          assert.ok(allowedCheckoutRefs.has(ref), `${jobName} checkout ref must constrain inputs.tag to refs/tags/...: ${ref}`);
        }
        assert.ok(text.includes('persist-credentials: false'), `${jobName} checkout must disable persist-credentials`);
      }
    }

    // No exit 0 or continue-on-error in publish-marketplaces (preflight or publish steps)
    const publishText = jobs.get('publish-marketplaces')!.join('\n');
    assert.equal(/\bexit\s+0\b/.test(publishText), false, 'publish-marketplaces must not contain exit 0');
    assert.equal(/continue-on-error\s*:\s*true/.test(publishText), false, 'publish-marketplaces must not use continue-on-error: true');
    assert.match(publishText, /Preflight publish credentials/);
    for (const line of publishText.split(/\r?\n/)) {
      if (/(?:vsce|ovsx) publish\b/.test(line) && !line.includes('--help')) {
        assert.ok(line.includes('--skip-duplicate'), `Publish command missing --skip-duplicate: ${line}`);
      }
    }

    // Every uses: across the workflow is pinned to a 40-char hex SHA
    const usesMatches = [...yml.matchAll(/^\s*(?:-\s*)?uses:\s*([^\s#]+)/gm)];
    assert.ok(usesMatches.length > 0);
    for (const match of usesMatches) {
      assert.match(match[1]!, /^[^@]+@[0-9a-f]{40}$/, `Unpinned GitHub Action: ${match[1]}`);
    }

    // Packaging retains strict notices and release verification flags
    const packageText = jobs.get('package')!.join('\n');
    assert.match(packageText, /fetch-binary\.mjs[^\n]*--require-notices/);
    assert.match(packageText, /verify-vsix\.mjs[^\n]*--release/);
  });

  it('CHANGELOG and README meet hygiene rules and contain no internal release-process wording', () => {
    const changelog = fs.readFileSync(path.join(REPO_ROOT, 'CHANGELOG.md'), 'utf8');
    const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');

    const idx014 = changelog.indexOf('## [0.1.4] - 2026-');
    const idx013 = changelog.indexOf('## [0.1.3] - 2026-');
    const idx012 = changelog.indexOf('## [0.1.2] - 2026-');
    const idx011 = changelog.indexOf('## [0.1.1] - 2026-');
    const idx010 = changelog.indexOf('## [0.1.0] - 2026-');
    assert.ok(
      idx014 >= 0 && idx013 > idx014 && idx012 > idx013 && idx011 > idx012 && idx010 > idx011,
      'CHANGELOG version sections out of order',
    );
    assert.match(changelog, /^\[0\.1\.4\]: https:\/\/github\.com\/Xpt0xZv\/tvek-vscode\/compare\/v0\.1\.3\.\.\.v0\.1\.4$/m);
    assert.match(changelog, /^\[0\.1\.3\]: https:\/\/github\.com\/Xpt0xZv\/tvek-vscode\/compare\/v0\.1\.2\.\.\.v0\.1\.3$/m);
    assert.match(changelog, /^\[0\.1\.2\]: https:\/\/github\.com\/Xpt0xZv\/tvek-vscode\/compare\/v0\.1\.1\.\.\.v0\.1\.2$/m);
    assert.match(changelog, /^\[0\.1\.1\]: https:\/\/github\.com\/Xpt0xZv\/tvek-vscode\/compare\/v0\.1\.0\.\.\.v0\.1\.1$/m);
    assert.match(changelog, /^\[0\.1\.0\]: https:\/\/github\.com\/Xpt0xZv\/tvek-vscode\/releases\/tag\/v0\.1\.0$/m);

    const parsedUrls: URL[] = [];
    for (const token of readme.split(/[\s<>()[\]]+/)) {
      const cleaned = token.replace(/[.,;]+$/, '');
      if (!cleaned.includes('://')) {
        continue;
      }
      try {
        const parsed = new URL(cleaned);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          parsedUrls.push(parsed);
        }
      } catch {
        // Ignore non-URL documentation tokens containing "://".
      }
    }
    const licenseHosts = new Set(['www.apache.org', 'opensource.org']);
    assert.equal(
      parsedUrls.some((u) => u.protocol === 'http:' && licenseHosts.has(u.hostname)),
      false,
      'README license links must not use insecure http:',
    );
    assert.ok(
      parsedUrls.some(
        (u) =>
          u.protocol === 'https:' &&
          u.hostname === 'www.apache.org' &&
          u.pathname === '/licenses/LICENSE-2.0',
      ),
      'README must link Apache-2.0 over HTTPS',
    );
    assert.ok(
      parsedUrls.some(
        (u) =>
          u.protocol === 'https:' &&
          u.hostname === 'opensource.org' &&
          u.pathname === '/licenses/MIT',
      ),
      'README must link MIT over HTTPS',
    );
    assert.ok(readme.includes('vsce package --no-dependencies'));
    assert.ok(readme.toLowerCase().includes('may contain secrets'));

    const forbiddenInternal = /\b(agent|agents|subagent|tier|receipt|quorum|workflow|principal-ops|merkle)\b/i;
    for (const [docName, text] of [
      ['CHANGELOG.md', changelog],
      ['README.md', readme],
    ] as const) {
      assert.equal(forbiddenInternal.test(text), false, `${docName} leaked internal wording`);
    }
  });
});
