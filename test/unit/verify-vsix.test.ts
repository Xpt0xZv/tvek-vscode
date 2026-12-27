import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';
import zlib from 'node:zlib';

interface VerifyResult {
  target: string;
  release: boolean;
  entryCount: number;
  entries: string[];
  binaryEntry: string;
  hasNotices: boolean;
}

interface VerifyVsixModule {
  parseZipCentralDirectory(
    zipBuffer: Buffer,
    options?: { maxUncompressedBytes?: number },
  ): Array<{ name: string; isDirectory: boolean; uncompressedSize: number }>;
  verifyVsixEntries(
    entries: ReadonlyArray<
      string | { name: string; isDirectory?: boolean; uncompressedSize?: number }
    >,
    options: { target: string; release?: boolean },
  ): VerifyResult;
  verifyVsixBuffer(
    vsixBuffer: Buffer,
    options: { target: string; release?: boolean },
  ): VerifyResult;
  verifyVsixFile(
    vsixPath: string,
    options: { target: string; release?: boolean },
  ): VerifyResult;
  parseCliArgs(argv: ReadonlyArray<string>): {
    vsixPath: string;
    target: string;
    release: boolean;
  };
}

interface FetchBinaryHelpers {
  TARGETS: Record<string, { target: string; binaryName: string }>;
  computeCrc32(buf: Buffer): number;
}

async function loadVerifyModule(): Promise<VerifyVsixModule> {
  const scriptPath = path.resolve(
    __dirname,
    '..',
    '..',
    '..',
    'scripts',
    'verify-vsix.mjs',
  );
  return (await import(pathToFileURL(scriptPath).href)) as VerifyVsixModule;
}

async function loadFetchHelpers(): Promise<FetchBinaryHelpers> {
  const scriptPath = path.resolve(
    __dirname,
    '..',
    '..',
    '..',
    'scripts',
    'fetch-binary.mjs',
  );
  return (await import(pathToFileURL(scriptPath).href)) as FetchBinaryHelpers;
}

function buildTestZip(
  computeCrc32: (buf: Buffer) => number,
  entries: ReadonlyArray<{
    readonly name: string;
    readonly localName?: string;
    readonly data: Buffer;
    readonly corruptCrc?: boolean;
    readonly unixMode?: number;
    readonly flags?: number;
    readonly localFlags?: number;
    readonly compressionMethod?: 0 | 8;
    readonly localCompressionMethod?: 0 | 8;
    readonly overrideUncompressedSize?: number;
    readonly localOverrideUncompressedSize?: number;
  }>,
  { trailingBytes = Buffer.alloc(0) }: { trailingBytes?: Buffer } = {},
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
    const localFlags = entry.localFlags ?? flags;
    const localMethod = entry.localCompressionMethod ?? method;
    const declaredSize = entry.overrideUncompressedSize ?? entry.data.length;
    const localDeclaredSize = entry.localOverrideUncompressedSize ?? declaredSize;

    const localHeader = Buffer.alloc(30 + localNameBytes.length);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(localFlags, 6);
    localHeader.writeUInt16LE(localMethod, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(localDeclaredSize, 22);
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
    centralHeader.writeUInt32LE(declaredSize, 24);
    centralHeader.writeUInt16LE(nameBytes.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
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
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuffer.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuffer, eocd, trailingBytes]);
}

function baseAllowedEntries(binaryName: string, { withNotices = false } = {}): string[] {
  const list = [
    '[Content_Types].xml',
    'extension.vsixmanifest',
    'extension/package.json',
    'extension/readme.md',
    'extension/changelog.md',
    'extension/LICENSE',
    'extension/LICENSE-MIT',
    'extension/LICENSE-APACHE',
    'extension/dist/extension.js',
    `extension/bundled/bin/${binaryName}`,
  ];
  if (withNotices) {
    list.push('extension/bundled/THIRD-PARTY-NOTICES.txt');
  }
  return list;
}

describe('verify-vsix strict allowlist & zip parser', () => {
  it('accepts valid allowlisted VSIX entries across all 7 targets and handles --release notices rule', async () => {
    const mod = await loadVerifyModule();
    const { TARGETS } = await loadFetchHelpers();

    for (const [target, info] of Object.entries(TARGETS)) {
      const ciEntries = baseAllowedEntries(info.binaryName, { withNotices: false });
      const ciRes = mod.verifyVsixEntries(ciEntries, { target, release: false });
      assert.equal(ciRes.target, target);
      assert.equal(ciRes.binaryEntry, `extension/bundled/bin/${info.binaryName}`);
      assert.equal(ciRes.hasNotices, false);

      // Missing notices in --release mode fails closed
      assert.throws(
        () => mod.verifyVsixEntries(ciEntries, { target, release: true }),
        /Missing required release notices file/,
      );

      // Present notices in --release mode passes
      const relEntries = [
        ...baseAllowedEntries(info.binaryName, { withNotices: true }),
        'extension/README.md'.replace('README.md', 'dist/chunk.js'),
      ];
      const relRes = mod.verifyVsixEntries(relEntries, { target, release: true });
      assert.equal(relRes.hasNotices, true);
      assert.equal(relRes.release, true);
    }

      // Case-insensitive README.md / CHANGELOG.md / LICENSE* allowed
    const upperRes = mod.verifyVsixEntries(
      [
        '[Content_Types].xml',
        'extension.vsixmanifest',
        'extension/package.json',
        'extension/README.md',
        'extension/CHANGELOG.md',
        'extension/license.txt',
        'extension/dist/extension.js',
        'extension/bundled/bin/tvek',
      ],
      { target: 'linux-x64', release: false },
    );
    assert.equal(upperRes.entryCount, 8);

    // extension/images/ directory and exact extension/images/icon.png are allowed
    const withIconRes = mod.verifyVsixEntries(
      [
        ...baseAllowedEntries('tvek', { withNotices: true }),
        'extension/images/',
        'extension/images/icon.png',
      ],
      { target: 'linux-x64', release: true },
    );
    assert.ok(withIconRes.entries.includes('extension/images/icon.png'));
  });

  it('rejects non-icon image entries and disallowed images subdirectories', async () => {
    const mod = await loadVerifyModule();
    const baseLinux = baseAllowedEntries('tvek', { withNotices: true });

    for (const badImageEntry of [
      'extension/images/icon.svg',
      'extension/images/other.png',
      'extension/images/ICON.PNG',
      'extension/images/sub/',
      'extension/images/sub/icon.png',
      'extension/images',
    ]) {
      assert.throws(
        () => mod.verifyVsixEntries([...baseLinux, badImageEntry], { target: 'linux-x64', release: true }),
        /Disallowed VSIX (?:directory )?entry outside allowlist/,
        `Expected rejection for "${badImageEntry}"`,
      );
    }
  });

  it('rejects tmp files, forbidden directories, extra/wrong binaries, and arbitrary files outside allowlist', async () => {
    const mod = await loadVerifyModule();
    const baseWin = baseAllowedEntries('tvek.exe', { withNotices: true });

    const forbiddenExtras: Array<{ entry: string; pattern: RegExp }> = [
      { entry: 'extension/bundled/bin/.tvek.exe.tmp-1234-abcdef', pattern: /Forbidden temporary artifact/ },
      { entry: 'extension/bundled/bin/.tvek.tmp-99-001122', pattern: /Forbidden temporary artifact/ },
      { entry: 'extension/dist/.tvek.tmp-12', pattern: /Forbidden temporary artifact/ },
      { entry: 'extension/node_modules/foo/index.js', pattern: /Forbidden directory segment "node_modules"/ },
      { entry: 'node_modules/foo/index.js', pattern: /Forbidden directory segment "node_modules"/ },
      { entry: 'extension/src/extension.ts', pattern: /Forbidden directory segment "src"/ },
      { entry: 'extension/test/unit/config.test.ts', pattern: /Forbidden directory segment "test"/ },
      { entry: 'extension/out-test/src/extension.js', pattern: /Forbidden directory segment "out-test"/ },
      { entry: 'extension/scripts/fetch-binary.mjs', pattern: /Forbidden directory segment "scripts"/ },
      { entry: 'extension/bundled/bin/tvek', pattern: /Unexpected bundled binary entry/ },
      { entry: 'extension/bundled/bin/extra.exe', pattern: /Unexpected bundled binary entry/ },
      { entry: 'extension/LICENSE/evil.js', pattern: /Disallowed VSIX entry outside allowlist/ },
      { entry: 'extension/.env', pattern: /Disallowed VSIX entry outside allowlist/ },
      { entry: 'extension/tsconfig.json', pattern: /Disallowed VSIX entry outside allowlist/ },
      { entry: 'extra-root.txt', pattern: /Disallowed VSIX entry outside allowlist/ },
    ];

    for (const { entry, pattern } of forbiddenExtras) {
      assert.throws(
        () => mod.verifyVsixEntries([...baseWin, entry], { target: 'win32-x64', release: true }),
        pattern,
        `Expected rejection for "${entry}"`,
      );
    }

    // Wrong binary alone for target
    const wrongBinOnly = baseWin.map((e) =>
      e === 'extension/bundled/bin/tvek.exe' ? 'extension/bundled/bin/tvek' : e,
    );
    assert.throws(
      () => mod.verifyVsixEntries(wrongBinOnly, { target: 'win32-x64', release: true }),
      /Unexpected bundled binary entry/,
    );

    // Missing binary altogether
    const noBin = baseWin.filter((e) => !e.startsWith('extension/bundled/bin/'));
    assert.throws(
      () => mod.verifyVsixEntries(noBin, { target: 'win32-x64', release: true }),
      /Missing required target binary/,
    );

    // Missing license file altogether fails in both default and --release modes
    const noLicense = baseWin.filter((e) => !/^extension\/license/i.test(e));
    assert.throws(
      () => mod.verifyVsixEntries(noLicense, { target: 'win32-x64', release: false }),
      /Missing required license file/,
    );
    assert.throws(
      () => mod.verifyVsixEntries(noLicense, { target: 'win32-x64', release: true }),
      /Missing required license file/,
    );

    // Empty license entry fails in both default and --release modes
    const emptyLicenseEntries = baseWin.map((e) =>
      e === 'extension/LICENSE'
        ? { name: e, uncompressedSize: 0 }
        : { name: e, uncompressedSize: 16 },
    );
    assert.throws(
      () => mod.verifyVsixEntries(emptyLicenseEntries, { target: 'win32-x64', release: false }),
      /Required VSIX entry "extension\/LICENSE" must not be empty/,
    );
    assert.throws(
      () => mod.verifyVsixEntries(emptyLicenseEntries, { target: 'win32-x64', release: true }),
      /Required VSIX entry "extension\/LICENSE" must not be empty/,
    );

    // Non-empty suffixed/lowercase license satisfies requirement
    const mitOnly = baseWin.filter((e) => e !== 'extension/LICENSE' && e !== 'extension/LICENSE-APACHE');
    assert.equal(mod.verifyVsixEntries(mitOnly, { target: 'win32-x64', release: false }).target, 'win32-x64');

    // Empty extension/LICENSE alongside non-empty extension/LICENSE-MIT is STILL rejected
    const emptyPlusNonEmpty = baseWin.map((e) =>
      e === 'extension/LICENSE' ? { name: e, uncompressedSize: 0 } : { name: e, uncompressedSize: 16 },
    );
    assert.throws(
      () => mod.verifyVsixEntries(emptyPlusNonEmpty, { target: 'win32-x64', release: false }),
      /Required VSIX entry "extension\/LICENSE" must not be empty/,
    );

    // Directory named extension/LICENSE/ is rejected outside directory allowlist
    assert.throws(
      () => mod.verifyVsixEntries([...baseWin, 'extension/LICENSE/'], { target: 'win32-x64', release: false }),
      /Disallowed VSIX directory entry outside allowlist/,
    );

    // Prototype keys rejected by verifyVsixEntries & CLI --target
    for (const protoTarget of ['constructor', 'toString']) {
      assert.throws(
        () => mod.verifyVsixEntries(baseWin, { target: protoTarget, release: false }),
        /Unsupported target/,
      );
    }

    // Missing required core files
    for (const req of [
      '[Content_Types].xml',
      'extension.vsixmanifest',
      'extension/package.json',
      'extension/dist/extension.js',
    ]) {
      const incomplete = baseWin.filter((e) => e !== req);
      assert.throws(
        () => mod.verifyVsixEntries(incomplete, { target: 'win32-x64', release: false }),
        /Missing required VSIX entry/,
      );
    }
  });

  it('parses real VSIX zip buffers securely, enforces CRC-32/symlink/non-empty invariants, and supports CLI flags', async () => {
    const mod = await loadVerifyModule();
    const { computeCrc32 } = await loadFetchHelpers();
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-verify-vsix-'));
    const scriptPath = path.resolve(
      __dirname,
      '..',
      '..',
      '..',
      'scripts',
      'verify-vsix.mjs',
    );

    try {
      const validZipEntries = [
        { name: '[Content_Types].xml', data: Buffer.from('<Types/>', 'utf8') },
        { name: 'extension.vsixmanifest', data: Buffer.from('<PackageManifest/>', 'utf8') },
        { name: 'extension/package.json', data: Buffer.from('{"name":"tvek-vscode"}', 'utf8') },
        { name: 'extension/readme.md', data: Buffer.from('# tvek', 'utf8') },
        { name: 'extension/changelog.md', data: Buffer.from('# Changelog', 'utf8') },
        { name: 'extension/LICENSE', data: Buffer.from('MIT OR Apache-2.0', 'utf8') },
        { name: 'extension/dist/extension.js', data: Buffer.from('console.log(1);', 'utf8') },
        { name: 'extension/bundled/bin/tvek', data: Buffer.from('#!/bin/sh\necho ok\n', 'utf8') },
        { name: 'extension/bundled/THIRD-PARTY-NOTICES.txt', data: Buffer.from('Notices', 'utf8') },
      ];

      const releaseVsixPath = path.join(tmpRoot, 'tvek-vscode-linux-x64-0.1.1.vsix');
      const releaseZip = buildTestZip(computeCrc32, validZipEntries);
      fs.writeFileSync(releaseVsixPath, releaseZip);

      const bufRes = mod.verifyVsixBuffer(releaseZip, { target: 'linux-x64', release: true });
      assert.equal(bufRes.entryCount, 9);
      assert.equal(bufRes.hasNotices, true);

      const fileRes = mod.verifyVsixFile(releaseVsixPath, { target: 'linux-x64', release: true });
      assert.equal(fileRes.target, 'linux-x64');

      // Empty required binary rejected
      const emptyBinZip = buildTestZip(
        computeCrc32,
        validZipEntries.map((e) =>
          e.name === 'extension/bundled/bin/tvek' ? { ...e, data: Buffer.alloc(0) } : e,
        ),
      );
      assert.throws(
        () => mod.verifyVsixBuffer(emptyBinZip, { target: 'linux-x64', release: true }),
        /must not be empty/,
      );

      // Duplicate entry rejected
      const dupZip = buildTestZip(computeCrc32, [
        ...validZipEntries,
        { name: 'extension/bundled/bin/tvek', data: Buffer.from('dup', 'utf8') },
      ]);
      assert.throws(
        () => mod.verifyVsixBuffer(dupZip, { target: 'linux-x64', release: true }),
        /Duplicate VSIX entry/,
      );

      // Corrupted CRC-32 rejected
      const badCrcZip = buildTestZip(
        computeCrc32,
        validZipEntries.map((e, idx) => (idx === 0 ? { ...e, corruptCrc: true } : e)),
      );
      assert.throws(
        () => mod.verifyVsixBuffer(badCrcZip, { target: 'linux-x64', release: true }),
        /CRC-32 mismatch/,
      );

      // Symlink entry rejected
      const symlinkZip = buildTestZip(computeCrc32, [
        ...validZipEntries.slice(0, -1),
        {
          name: 'extension/bundled/THIRD-PARTY-NOTICES.txt',
          data: Buffer.from('/etc/passwd', 'utf8'),
          unixMode: 0o120777,
        },
      ]);
      assert.throws(
        () => mod.verifyVsixBuffer(symlinkZip, { target: 'linux-x64', release: true }),
        /symbolic links are forbidden/,
      );

      // CLI --vsix & positional invocations
      const cliNamed = spawnSync(
        process.execPath,
        [scriptPath, '--vsix', releaseVsixPath, '--target', 'linux-x64', '--release'],
        { encoding: 'utf8' },
      );
      assert.equal(cliNamed.status, 0);
      assert.match(cliNamed.stdout, /^Verified VSIX \(9 entries, target=linux-x64, release=true, notices=true\)/);

      const cliPositional = spawnSync(
        process.execPath,
        [scriptPath, releaseVsixPath, '--target=linux-x64'],
        { encoding: 'utf8' },
      );
      assert.equal(cliPositional.status, 0);

      // CLI fails on missing notices with --release
      const ciOnlyPath = path.join(tmpRoot, 'ci-only.vsix');
      fs.writeFileSync(
        ciOnlyPath,
        buildTestZip(
          computeCrc32,
          validZipEntries.filter((e) => e.name !== 'extension/bundled/THIRD-PARTY-NOTICES.txt'),
        ),
      );
      const cliMissingNotices = spawnSync(
        process.execPath,
        [scriptPath, '--vsix', ciOnlyPath, '--target', 'linux-x64', '--release'],
        { encoding: 'utf8' },
      );
      assert.equal(cliMissingNotices.status, 1);
      assert.match(cliMissingNotices.stderr, /Missing required release notices file/);

      assert.throws(
        () => mod.parseCliArgs(['a.vsix', '--vsix', 'b.vsix', '--target', 'linux-x64']),
        /Multiple VSIX paths/,
      );
      assert.throws(() => mod.parseCliArgs(['--target', 'linux-x64']), /Missing required VSIX path/);
      assert.throws(() => mod.parseCliArgs(['a.vsix']), /Missing required argument: --target/);
      assert.throws(() => mod.parseCliArgs(['a.vsix', '--target=']), /Missing required argument: --target/);
      assert.throws(() => mod.parseCliArgs(['--vsix=', '--target=linux-x64']), /Missing required VSIX path/);
      assert.throws(() => mod.parseCliArgs(['a.vsix', '--target=linux-x64', '--unknown']), /Unknown CLI argument/);
      assert.throws(() => mod.parseCliArgs(['a.vsix', 'b.vsix', '--target=linux-x64']), /Unexpected extra positional/);
      for (const protoTarget of ['constructor', 'toString']) {
        const cliProto = spawnSync(
          process.execPath,
          [scriptPath, '--vsix', releaseVsixPath, '--target', protoTarget],
          { encoding: 'utf8' },
        );
        assert.equal(cliProto.status, 1);
        assert.match(cliProto.stderr, /Unsupported target/);
      }
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('rejects wrong binary across all 7 targets, nested forbidden dirs, traversal/symlink/bomb/empty ZIP entries, and file I/O boundaries', async () => {
    const mod = await loadVerifyModule();
    const { TARGETS, computeCrc32 } = await loadFetchHelpers();
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-verify-adv-'));

    try {
      // 1. Cross-target wrong binary on ALL 7 targets (e.g. tvek.exe on linux-x64, tvek on win32-x64)
      for (const [target, info] of Object.entries(TARGETS)) {
        const wrongBinName = info.binaryName === 'tvek.exe' ? 'tvek' : 'tvek.exe';
        const wrongEntries = baseAllowedEntries(wrongBinName, { withNotices: true });
        assert.throws(
          () => mod.verifyVsixEntries(wrongEntries, { target, release: true }),
          /Unexpected bundled binary entry/,
          `Expected wrong binary "${wrongBinName}" to be rejected on target "${target}"`,
        );
      }

      // 2. Nested forbidden segments inside extension/dist/, directory allowlist bypasses, and tmp variants
      const baseLinux = baseAllowedEntries('tvek', { withNotices: true });
      const nestedBad: Array<{ entry: string; pattern: RegExp }> = [
        { entry: 'extension/dist/node_modules/pkg/index.js', pattern: /Forbidden directory segment "node_modules"/ },
        { entry: 'extension/dist/src/extension.ts', pattern: /Forbidden directory segment "src"/ },
        { entry: 'extension/dist/test/unit.test.ts', pattern: /Forbidden directory segment "test"/ },
        { entry: 'extension/dist/out-test/extension.js', pattern: /Forbidden directory segment "out-test"/ },
        { entry: 'extension/dist/scripts/fetch-binary.mjs', pattern: /Forbidden directory segment "scripts"/ },
        { entry: 'extension/dist/sub/.tvek.tmp-42-ff', pattern: /Forbidden temporary artifact/ },
        { entry: 'extension/bundled/.THIRD-PARTY-NOTICES.txt.tmp-42-ff', pattern: /Disallowed VSIX entry outside allowlist/ },
        { entry: 'extension/bundled/bin/sub/tvek', pattern: /Unexpected bundled binary entry/ },
        { entry: 'extension/bundled/bin', pattern: /Disallowed VSIX entry outside allowlist/ },
        { entry: 'extension/bundled/bin/tvek/', pattern: /Disallowed VSIX directory entry outside allowlist/ },
        { entry: 'extension/bundled/bin/sub/', pattern: /Disallowed VSIX directory entry outside allowlist/ },
        { entry: 'extension/src/', pattern: /Forbidden directory segment "src"/ },
      ];
      for (const { entry, pattern } of nestedBad) {
        assert.throws(
          () => mod.verifyVsixEntries([...baseLinux, entry], { target: 'linux-x64', release: true }),
          pattern,
          `Expected rejection for "${entry}"`,
        );
      }

      // 3. Real ZIP buffer rejections: traversal, backslash, drive letter, null byte, empty core/notices, duplicate dist file, symlink dir/bin, encryption, trailing bytes, zip bomb
      const validEntries = [
        { name: '[Content_Types].xml', data: Buffer.from('<Types/>', 'utf8') },
        { name: 'extension.vsixmanifest', data: Buffer.from('<PackageManifest/>', 'utf8') },
        { name: 'extension/package.json', data: Buffer.from('{"name":"tvek-vscode"}', 'utf8') },
        { name: 'extension/LICENSE', data: Buffer.from('MIT OR Apache-2.0', 'utf8') },
        { name: 'extension/dist/extension.js', data: Buffer.from('console.log(1);', 'utf8') },
        { name: 'extension/bundled/bin/tvek', data: Buffer.from('#!/bin/sh\necho ok\n', 'utf8') },
        { name: 'extension/bundled/THIRD-PARTY-NOTICES.txt', data: Buffer.from('Notices', 'utf8') },
      ];

      // Stored (uncompressed method 0) VSIX passes
      const storedZip = buildTestZip(
        computeCrc32,
        validEntries.map((e) => ({ ...e, compressionMethod: 0 as const })),
      );
      assert.equal(mod.verifyVsixBuffer(storedZip, { target: 'linux-x64', release: true }).entryCount, 7);

      // Missing and empty extension/LICENSE rejected in real ZIP buffers (both release=false and release=true)
      const missingLicenseZip = buildTestZip(
        computeCrc32,
        validEntries.filter((e) => e.name !== 'extension/LICENSE'),
      );
      assert.throws(
        () => mod.verifyVsixBuffer(missingLicenseZip, { target: 'linux-x64', release: false }),
        /Missing required license file/,
      );
      assert.throws(
        () => mod.verifyVsixBuffer(missingLicenseZip, { target: 'linux-x64', release: true }),
        /Missing required license file/,
      );

      const emptyLicenseZip = buildTestZip(
        computeCrc32,
        validEntries.map((e) => (e.name === 'extension/LICENSE' ? { ...e, data: Buffer.alloc(0) } : e)),
      );
      assert.throws(
        () => mod.verifyVsixBuffer(emptyLicenseZip, { target: 'linux-x64', release: false }),
        /Required VSIX entry "extension\/LICENSE" must not be empty/,
      );
      assert.throws(
        () => mod.verifyVsixBuffer(emptyLicenseZip, { target: 'linux-x64', release: true }),
        /Required VSIX entry "extension\/LICENSE" must not be empty/,
      );

      // Non-regular Unix special modes (FIFO, char, block, socket) rejected in VSIX ZIP
      for (const specialMode of [0o010644, 0o020644, 0o060644, 0o140644]) {
        const specialVsixZip = buildTestZip(
          computeCrc32,
          validEntries.map((e) =>
            e.name === 'extension/LICENSE' ? { ...e, unixMode: specialMode } : e,
          ),
        );
        assert.throws(
          () => mod.verifyVsixBuffer(specialVsixZip, { target: 'linux-x64', release: true }),
          /unsupported Unix file type/,
        );
      }

      // Traversal / unsafe paths in real ZIP
      for (const badPath of [
        '../../evil.js',
        'extension/../../evil.js',
        'extension\\dist\\chunk.js',
        '/etc/passwd',
        'C:/Windows/evil.js',
        'extension/dist/bad\0.js',
      ]) {
        const badPathZip = buildTestZip(computeCrc32, [
          ...validEntries,
          { name: badPath, data: Buffer.from('x', 'utf8') },
        ]);
        assert.throws(
          () => mod.verifyVsixBuffer(badPathZip, { target: 'linux-x64', release: true }),
          /Unsafe archive entry path/,
        );
      }

      // Symlink binary & symlink directory
      const symlinkBinZip = buildTestZip(computeCrc32, [
        ...validEntries.filter((e) => e.name !== 'extension/bundled/bin/tvek'),
        { name: 'extension/bundled/bin/tvek', data: Buffer.from('/bin/sh', 'utf8'), unixMode: 0o120777 },
      ]);
      assert.throws(
        () => mod.verifyVsixBuffer(symlinkBinZip, { target: 'linux-x64', release: true }),
        /symbolic links are forbidden/,
      );

      const symlinkDirZip = buildTestZip(computeCrc32, [
        ...validEntries,
        { name: 'extension/dist/', data: Buffer.alloc(0), unixMode: 0o120777 },
      ]);
      assert.throws(
        () => mod.verifyVsixBuffer(symlinkDirZip, { target: 'linux-x64', release: true }),
        /symbolic links are forbidden/,
      );

      // Duplicate non-binary entry (extension/dist/extension.js)
      const dupExtZip = buildTestZip(computeCrc32, [
        ...validEntries,
        { name: 'extension/dist/extension.js', data: Buffer.from('console.log(2);', 'utf8') },
      ]);
      assert.throws(
        () => mod.verifyVsixBuffer(dupExtZip, { target: 'linux-x64', release: true }),
        /Duplicate VSIX entry/,
      );

      // Empty extension/dist/extension.js and empty THIRD-PARTY-NOTICES.txt rejected
      for (const emptyName of ['extension/dist/extension.js', 'extension/bundled/THIRD-PARTY-NOTICES.txt']) {
        const emptyZip = buildTestZip(
          computeCrc32,
          validEntries.map((e) => (e.name === emptyName ? { ...e, data: Buffer.alloc(0) } : e)),
        );
        assert.throws(
          () => mod.verifyVsixBuffer(emptyZip, { target: 'linux-x64', release: true }),
          /must not be empty/,
        );
      }

      // Wrong binary inside real ZIP on linux-x64 (tvek.exe) and missing notices on --release
      const winBinOnLinuxZip = buildTestZip(
        computeCrc32,
        validEntries.map((e) =>
          e.name === 'extension/bundled/bin/tvek' ? { ...e, name: 'extension/bundled/bin/tvek.exe' } : e,
        ),
      );
      assert.throws(
        () => mod.verifyVsixBuffer(winBinOnLinuxZip, { target: 'linux-x64', release: true }),
        /Unexpected bundled binary entry/,
      );

      // Encrypted entry rejected
      const encryptedZip = buildTestZip(
        computeCrc32,
        validEntries.map((e, i) => (i === 0 ? { ...e, flags: 0x01 } : e)),
      );
      assert.throws(
        () => mod.verifyVsixBuffer(encryptedZip, { target: 'linux-x64', release: true }),
        /Encrypted VSIX zip entries are not supported/,
      );

      // Trailing garbage after EOCD rejected
      const trailingZip = buildTestZip(computeCrc32, validEntries, {
        trailingBytes: Buffer.from('GARBAGE', 'utf8'),
      });
      assert.throws(
        () => mod.verifyVsixBuffer(trailingZip, { target: 'linux-x64', release: true }),
        /End of Central Directory signature not found/,
      );

      // Deflate zip bomb exceeding maxUncompressedBytes budget rejected
      const bombZip = buildTestZip(computeCrc32, [
        ...validEntries,
        { name: 'extension/dist/huge.js', data: Buffer.alloc(2048, 0x41) },
      ]);
      assert.throws(
        () => mod.parseZipCentralDirectory(bombZip, { maxUncompressedBytes: 512 }),
        /exceed maximum allowed budget|maxOutputLength|Cannot create a Buffer/i,
      );

      // verifyVsixFile edge cases: empty file, directory, missing file
      const emptyFile = path.join(tmpRoot, 'empty.vsix');
      fs.writeFileSync(emptyFile, Buffer.alloc(0));
      assert.throws(() => mod.verifyVsixFile(emptyFile, { target: 'linux-x64' }), /invalid size/);
      assert.throws(() => mod.verifyVsixFile(tmpRoot, { target: 'linux-x64' }), /Cannot open VSIX file|not a regular file/);
      assert.throws(() => mod.verifyVsixFile(path.join(tmpRoot, 'missing.vsix'), { target: 'linux-x64' }), /Cannot open VSIX file/);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('rejects ZIP entry without trailing slash masquerading as directory via unixMode 0o040755', async () => {
    const mod = await loadVerifyModule();
    const { computeCrc32 } = await loadFetchHelpers();

    const validEntries = [
      { name: '[Content_Types].xml', data: Buffer.from('<Types/>', 'utf8') },
      { name: 'extension.vsixmanifest', data: Buffer.from('<PackageManifest/>', 'utf8') },
      { name: 'extension/package.json', data: Buffer.from('{"name":"tvek-vscode"}', 'utf8') },
      { name: 'extension/LICENSE', data: Buffer.from('MIT OR Apache-2.0', 'utf8') },
      { name: 'extension/dist/extension.js', data: Buffer.from('console.log(1);', 'utf8') },
      { name: 'extension/bundled/bin/tvek', data: Buffer.from('#!/bin/sh\necho ok\n', 'utf8') },
      { name: 'extension/bundled/THIRD-PARTY-NOTICES.txt', data: Buffer.from('Notices', 'utf8') },
    ];

    // Entry WITHOUT trailing '/' carrying unixMode 0o040755 (S_IFDIR) + real file payload:
    // yauzl extracts "extension/bundled" as a regular file, so verifyVsixBuffer MUST reject it.
    const smuggledFileZip = buildTestZip(computeCrc32, [
      ...validEntries,
      {
        name: 'extension/bundled',
        data: Buffer.from('HIDDEN_FILE_PAYLOAD', 'utf8'),
        unixMode: 0o040755,
      },
    ]);
    assert.throws(
      () => mod.verifyVsixBuffer(smuggledFileZip, { target: 'linux-x64', release: true }),
      /Disallowed VSIX entry|Invalid|directory/i,
    );
  });

  it('rejects polyglot VSIX with Local File Header vs Central Directory filename mismatch', async () => {
    const mod = await loadVerifyModule();
    const { computeCrc32 } = await loadFetchHelpers();

    const validEntries = [
      { name: '[Content_Types].xml', data: Buffer.from('<Types/>', 'utf8') },
      { name: 'extension.vsixmanifest', data: Buffer.from('<PackageManifest/>', 'utf8') },
      { name: 'extension/package.json', data: Buffer.from('{"name":"tvek-vscode"}', 'utf8') },
      { name: 'extension/LICENSE', data: Buffer.from('MIT OR Apache-2.0', 'utf8') },
      { name: 'extension/dist/extension.js', data: Buffer.from('console.log(1);', 'utf8') },
      { name: 'extension/bundled/bin/tvek', data: Buffer.from('#!/bin/sh\necho ok\n', 'utf8') },
      { name: 'extension/bundled/THIRD-PARTY-NOTICES.txt', data: Buffer.from('Notices', 'utf8') },
    ];

    const lfhMismatchZip = buildTestZip(
      computeCrc32,
      validEntries.map((e) =>
        e.name === 'extension/dist/extension.js'
          ? { ...e, localName: '../../evil/pwned.js' }
          : e,
      ),
    );
    assert.throws(
      () => mod.verifyVsixBuffer(lfhMismatchZip, { target: 'linux-x64', release: true }),
      /Local File Header|mismatch|Unsafe archive entry path/i,
    );
  });

  it('handles zero-byte deflated entry when totalUncompressed equals maxUncompressedBytes', async () => {
    const mod = await loadVerifyModule();
    const { computeCrc32 } = await loadFetchHelpers();

    const exactBudgetZip = buildTestZip(computeCrc32, [
      { name: 'extension/dist/a.js', data: Buffer.from('1234567890', 'utf8'), compressionMethod: 8 },
      { name: 'extension/dist/empty.js', data: Buffer.alloc(0), compressionMethod: 8 },
    ]);
    const parsedBudget = mod.parseZipCentralDirectory(exactBudgetZip, { maxUncompressedBytes: 10 });
    assert.equal(parsedBudget.length, 2);

    // Lying CD uncompressedSize=0 with actual 1-byte payload after budget exhaustion still fails closed
    const lyingZeroZip = buildTestZip(computeCrc32, [
      { name: 'extension/dist/a.js', data: Buffer.from('1234567890', 'utf8'), compressionMethod: 8 },
      {
        name: 'extension/dist/lie.js',
        data: Buffer.from('X', 'utf8'),
        compressionMethod: 8,
        overrideUncompressedSize: 0,
      },
    ]);
    assert.throws(
      () => mod.parseZipCentralDirectory(lyingZeroZip, { maxUncompressedBytes: 10 }),
      /Uncompressed size mismatch|exceeds maximum/,
    );
  });

  it('rejects directory entries with non-zero CD/LFH sizes and LFH-only encryption or method mismatch', async () => {
    const mod = await loadVerifyModule();
    const { computeCrc32 } = await loadFetchHelpers();

    const validEntries = [
      { name: '[Content_Types].xml', data: Buffer.from('<Types/>', 'utf8') },
      { name: 'extension.vsixmanifest', data: Buffer.from('<PackageManifest/>', 'utf8') },
      { name: 'extension/package.json', data: Buffer.from('{"name":"tvek-vscode"}', 'utf8') },
      { name: 'extension/LICENSE', data: Buffer.from('MIT OR Apache-2.0', 'utf8') },
      { name: 'extension/dist/extension.js', data: Buffer.from('console.log(1);', 'utf8') },
      { name: 'extension/bundled/bin/tvek', data: Buffer.from('#!/bin/sh\necho ok\n', 'utf8') },
      { name: 'extension/bundled/THIRD-PARTY-NOTICES.txt', data: Buffer.from('Notices', 'utf8') },
    ];

    // Valid empty directory entry with trailing '/' passes
    const validWithDir = buildTestZip(computeCrc32, [
      { name: 'extension/', data: Buffer.alloc(0), unixMode: 0o040755, compressionMethod: 0 },
      { name: 'extension/dist/', data: Buffer.alloc(0), unixMode: 0o040755, compressionMethod: 0 },
      ...validEntries,
    ]);
    assert.equal(mod.verifyVsixBuffer(validWithDir, { target: 'linux-x64', release: true }).entryCount, 7);

    // Directory entry with trailing '/' and non-zero CD payload rejected
    const nonZeroDirCdZip = buildTestZip(computeCrc32, [
      ...validEntries,
      { name: 'extension/dist/', data: Buffer.from('smuggled', 'utf8'), unixMode: 0o040755, compressionMethod: 0 },
    ]);
    assert.throws(
      () => mod.verifyVsixBuffer(nonZeroDirCdZip, { target: 'linux-x64', release: true }),
      /directory entries must have zero size/,
    );

    // Directory entry with zero CD size but non-zero LFH uncompressed size rejected
    const nonZeroDirLfhZip = buildTestZip(computeCrc32, [
      ...validEntries,
      {
        name: 'extension/dist/',
        data: Buffer.alloc(0),
        unixMode: 0o040755,
        compressionMethod: 0,
        localOverrideUncompressedSize: 42,
      },
    ]);
    assert.throws(
      () => mod.verifyVsixBuffer(nonZeroDirLfhZip, { target: 'linux-x64', release: true }),
      /Local File Header declares non-zero size/,
    );

    // LFH-only encryption bit rejected
    const lfhEncryptedZip = buildTestZip(
      computeCrc32,
      validEntries.map((e, i) => (i === 0 ? { ...e, localFlags: 0x01 } : e)),
    );
    assert.throws(
      () => mod.verifyVsixBuffer(lfhEncryptedZip, { target: 'linux-x64', release: true }),
      /Encrypted VSIX zip entries are not supported/,
    );

    // LFH vs CD compression method mismatch rejected
    const methodMismatchZip = buildTestZip(
      computeCrc32,
      validEntries.map((e, i) => (i === 0 ? { ...e, compressionMethod: 8 as const, localCompressionMethod: 0 as const } : e)),
    );
    assert.throws(
      () => mod.verifyVsixBuffer(methodMismatchZip, { target: 'linux-x64', release: true }),
      /compression method mismatch/,
    );
  });
});
