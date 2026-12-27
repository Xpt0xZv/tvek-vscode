import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  MAX_NOTICES_BYTES,
  NOTICES_FILENAME,
  TARGETS,
  UPSTREAM_REPO,
  digestsEqual,
  downloadHttpsBuffer,
  extractOptionalNotices,
  normalizeNoticesBuffer,
  parseSha256Sums,
  sanitizeLogText,
  validateVersion,
  verifySha256,
} from './fetch-binary.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');

export const LATEST_RELEASE_API_URL = `https://api.github.com/repos/${UPSTREAM_REPO}/releases/latest`;
export const MAX_RELEASE_JSON_BYTES = 1024 * 1024; // 1 MiB
export const API_TIMEOUT_MS = 30_000;

const STABLE_TAG_REGEX = /^v(\d{1,4})\.(\d{1,4})\.(\d{1,4})$/;
const CORE_VERSION_REGEX = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$/;
const ATTESTATION_ABSENT_REGEX =
  /\bENOENT\b|not logged in(?:to)?|gh auth login|HTTP 401\b/i;

function readApiToken(env = process.env) {
  for (const key of ['GITHUB_TOKEN', 'GH_TOKEN']) {
    const raw = env?.[key];
    if (typeof raw !== 'string') {
      continue;
    }
    const trimmed = raw.trim();
    if (trimmed !== '' && !/[\r\n\0]/.test(trimmed)) {
      return trimmed;
    }
  }
  return '';
}

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function parseCoreTuple(version) {
  const validated = validateVersion(version);
  const match = CORE_VERSION_REGEX.exec(validated);
  if (!match) {
    throw new Error(`Invalid tvek SemVer version "${sanitizeLogText(version)}".`);
  }
  return [
    Number.parseInt(match[1], 10),
    Number.parseInt(match[2], 10),
    Number.parseInt(match[3], 10),
  ];
}

function compareCoreTuples(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) {
      return a[i] < b[i] ? -1 : 1;
    }
  }
  return 0;
}

function assertAllowedApiUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid GitHub API URL.');
  }
  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname.toLowerCase() !== 'api.github.com' ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw new Error('Blocked GitHub API URL: only HTTPS api.github.com is permitted.');
  }
  return parsed;
}

export function fetchGithubApiJson(
  rawUrl = LATEST_RELEASE_API_URL,
  {
    maxBytes = MAX_RELEASE_JSON_BYTES,
    timeoutMs = API_TIMEOUT_MS,
    token = readApiToken(),
  } = {},
) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = assertAllowedApiUrl(rawUrl);
    } catch (err) {
      reject(err);
      return;
    }

    let settled = false;
    const fail = (err) => {
      if (settled) {
        return;
      }
      settled = true;
      reject(err);
    };

    const headers = {
      'User-Agent': 'tvek-vscode-pin-tvek',
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    };
    const safeToken =
      typeof token === 'string' && token.trim() !== '' && !/[\r\n\0]/.test(token.trim())
        ? token.trim()
        : '';
    if (safeToken !== '') {
      headers.Authorization = `Bearer ${safeToken}`;
    }

    const req = https.get(
      parsed.toString(),
      {
        minVersion: 'TLSv1.2',
        headers,
      },
      (res) => {
        const status = res.statusCode ?? 0;

        if (status >= 300 && status < 400) {
          res.resume();
          fail(
            new Error(
              `Refusing HTTP ${status} redirect from GitHub API (expected HTTP 200 from api.github.com).`,
            ),
          );
          return;
        }

        if (status === 403 || status === 429) {
          res.resume();
          fail(
            new Error(
              `HTTP ${status} from GitHub API (rate limit or forbidden). Set GITHUB_TOKEN or GH_TOKEN and retry.`,
            ),
          );
          return;
        }

        if (status === 404) {
          res.resume();
          fail(
            new Error(`HTTP 404 from GitHub API: latest release not found for ${UPSTREAM_REPO}.`),
          );
          return;
        }

        if (status !== 200) {
          res.resume();
          fail(new Error(`HTTP ${status} from GitHub API while resolving latest release.`));
          return;
        }

        const contentLengthHeader = res.headers['content-length'];
        if (contentLengthHeader !== undefined) {
          const declaredLength = Number.parseInt(String(contentLengthHeader), 10);
          if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
            res.destroy();
            fail(
              new Error(
                `GitHub API response Content-Length (${declaredLength} bytes) exceeds ceiling (${maxBytes} bytes).`,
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
            const err = new Error(
              `GitHub API response exceeded maximum allowed size (${maxBytes} bytes).`,
            );
            res.destroy(err);
            fail(err);
            return;
          }
          chunks.push(chunk);
        });

        res.on('end', () => {
          if (settled) {
            return;
          }
          const body = Buffer.concat(chunks, totalBytes).toString('utf8');
          let parsedJson;
          try {
            parsedJson = JSON.parse(body);
          } catch {
            fail(new Error('GitHub API returned invalid JSON while resolving latest release.'));
            return;
          }
          settled = true;
          resolve(parsedJson);
        });

        res.on('error', (err) => {
          fail(err);
        });
      },
    );

    req.setTimeout(timeoutMs, () => {
      const err = new Error(`GitHub API request timed out after ${timeoutMs} ms.`);
      req.destroy(err);
      fail(err);
    });

    req.on('error', (err) => {
      fail(err);
    });
  });
}

export async function resolveLatestRelease({
  fetchJsonFn = fetchGithubApiJson,
  currentVersion,
} = {}) {
  const payload = await fetchJsonFn(LATEST_RELEASE_API_URL);

  if (!isPlainObject(payload)) {
    throw new Error('Invalid GitHub API release response: expected a JSON object.');
  }

  if (typeof payload.draft !== 'boolean') {
    throw new Error('Invalid GitHub API release response: "draft" must be a boolean.');
  }
  if (payload.draft !== false) {
    throw new Error('Refusing latest release: release is a draft.');
  }

  if (typeof payload.prerelease !== 'boolean') {
    throw new Error('Invalid GitHub API release response: "prerelease" must be a boolean.');
  }
  if (payload.prerelease !== false) {
    throw new Error('Refusing latest release: release is a prerelease.');
  }

  if (typeof payload.tag_name !== 'string') {
    throw new Error('Invalid GitHub API release response: "tag_name" must be a string.');
  }
  if (!STABLE_TAG_REGEX.test(payload.tag_name)) {
    throw new Error(
      `Invalid latest release tag "${sanitizeLogText(payload.tag_name)}": expected stable tag matching ^v\\d{1,4}\\.\\d{1,4}\\.\\d{1,4}$.`,
    );
  }
  const expectedVersion = payload.tag_name.slice(1);
  const validatedVersion = validateVersion(payload.tag_name);
  if (validatedVersion !== expectedVersion) {
    throw new Error(
      `Invalid latest release tag "${sanitizeLogText(payload.tag_name)}": normalized version mismatch.`,
    );
  }

  if (!Array.isArray(payload.assets)) {
    throw new Error('Invalid GitHub API release response: "assets" must be an array.');
  }
  const assetNames = new Set();
  for (const asset of payload.assets) {
    if (isPlainObject(asset) && typeof asset.name === 'string') {
      assetNames.add(asset.name);
    }
  }
  const requiredAssets = ['SHA256SUMS', ...Object.values(TARGETS).map((t) => t.archive)];
  for (const requiredName of requiredAssets) {
    if (!assetNames.has(requiredName)) {
      throw new Error(
        `Latest release v${validatedVersion} is missing required asset "${requiredName}".`,
      );
    }
  }

  if (currentVersion !== undefined && currentVersion !== null) {
    const currentValidated = validateVersion(currentVersion);
    const resolvedTuple = parseCoreTuple(validatedVersion);
    const currentTuple = parseCoreTuple(currentValidated);
    if (compareCoreTuples(resolvedTuple, currentTuple) < 0) {
      throw new Error(
        `Refusing downgrade from current pin v${sanitizeLogText(currentValidated)} to latest release v${validatedVersion}.`,
      );
    }
  }

  return validatedVersion;
}

function readCurrentPinnedVersion(packageJsonPath = path.join(REPO_ROOT, 'package.json')) {
  const pkg = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
  if (!isPlainObject(pkg)) {
    throw new Error(`Invalid package.json at "${packageJsonPath}": expected JSON object.`);
  }
  if (pkg.tvekVersion === undefined || pkg.tvekVersion === null) {
    return undefined;
  }
  return validateVersion(pkg.tvekVersion);
}

function isNotFoundDownloadError(err) {
  if (!(err instanceof Error)) {
    return false;
  }
  return /\bHTTP 404\b/.test(err.message);
}

export function verifyAttestationsWithGh(
  archiveEntries,
  {
    spawnFn = spawnSync,
    warnFn = (msg) =>
      console.error(`[pin-tvek] WARNING: ${sanitizeLogText(msg).replace(/[\r\n]/g, ' ')}`),
  } = {},
) {
  const probe = spawnFn('gh', ['--version'], {
    encoding: 'utf8',
    shell: false,
    timeout: 10_000,
  });

  if (probe.error || probe.status !== 0) {
    const reason = probe.error ? probe.error.message : `exit ${probe.status}`;
    warnFn(`gh CLI is unavailable (${reason}); skipping provenance attestation verification.`);
    return { verified: false, skipped: true };
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-pin-attest-'));
  try {
    for (const { archiveName, bytes } of archiveEntries) {
      const safeName = path.basename(archiveName);
      const filePath = path.join(tmpDir, safeName);
      fs.writeFileSync(filePath, bytes);

      const res = spawnFn(
        'gh',
        ['attestation', 'verify', filePath, '--repo', UPSTREAM_REPO],
        {
          encoding: 'utf8',
          shell: false,
          timeout: 60_000,
        },
      );

      if (res.status === 0) {
        continue;
      }

      if (res.error && 'code' in res.error && res.error.code === 'ENOENT') {
        warnFn('gh CLI is unavailable; skipping provenance attestation verification.');
        return { verified: false, skipped: true };
      }

      const combinedOutput = [
        res.error ? res.error.message : '',
        typeof res.stderr === 'string' ? res.stderr : '',
        typeof res.stdout === 'string' ? res.stdout : '',
      ]
        .filter(Boolean)
        .join('\n');

      if (ATTESTATION_ABSENT_REGEX.test(combinedOutput)) {
        warnFn(
          `gh CLI is unavailable or unauthenticated for "${safeName}" (${combinedOutput.split(/\r?\n/)[0] ?? 'unavailable'}); skipping provenance attestation verification.`,
        );
        return { verified: false, skipped: true };
      }

      throw new Error(
        `gh attestation verify failed for "${safeName}": ${combinedOutput || `exit ${res.status}`}`,
      );
    }

    return { verified: true, skipped: false };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function fetchNoticesSha256(downloadFn, baseUrl, sumsMap, resolvedVer) {
  try {
    const rawNoticesBytes = await downloadFn(`${baseUrl}/${NOTICES_FILENAME}`);
    if (!Buffer.isBuffer(rawNoticesBytes) || rawNoticesBytes.length === 0) {
      throw new Error(`Downloaded ${NOTICES_FILENAME} for v${resolvedVer} is empty or invalid.`);
    }
    if (rawNoticesBytes.length > MAX_NOTICES_BYTES) {
      throw new Error(
        `Downloaded ${NOTICES_FILENAME} for v${resolvedVer} exceeds maximum allowed size (${rawNoticesBytes.length} bytes).`,
      );
    }
    const normalizedBytes = normalizeNoticesBuffer(rawNoticesBytes);
    const normalizedSha = crypto.createHash('sha256').update(normalizedBytes).digest('hex');
    const sumsNoticesSha = sumsMap.get(NOTICES_FILENAME);
    if (sumsNoticesSha !== undefined) {
      const rawSha = crypto.createHash('sha256').update(rawNoticesBytes).digest('hex');
      if (
        !digestsEqual(sumsNoticesSha, rawSha) &&
        !digestsEqual(sumsNoticesSha, normalizedSha)
      ) {
        throw new Error(
          `SHA-256 verification failed for "${NOTICES_FILENAME}": SHA256SUMS lists ${sumsNoticesSha}, got ${normalizedSha} (raw ${rawSha}).`,
        );
      }
    }
    return { sha256: normalizedSha, absent: false };
  } catch (err) {
    if (!sumsMap.has(NOTICES_FILENAME) && isNotFoundDownloadError(err)) {
      return { sha256: null, absent: true };
    }
    throw err;
  }
}

function resolveArchiveNoticesSha256(downloadedArchives, sumsMap, resolvedVer) {
  const present = downloadedArchives.filter((entry) => entry.noticesSha256 !== null);
  const missing = downloadedArchives.filter((entry) => entry.noticesSha256 === null);

  if (present.length === 0) {
    return null;
  }
  if (missing.length > 0) {
    throw new Error(
      `Inconsistent ${NOTICES_FILENAME} presence across release archives for v${resolvedVer}: present in [${present.map((e) => e.target).join(', ')}], missing from [${missing.map((e) => e.target).join(', ')}].`,
    );
  }

  const canonicalSha = present[0].noticesSha256;
  const mismatched = present.filter((entry) => !digestsEqual(entry.noticesSha256, canonicalSha));
  if (mismatched.length > 0) {
    const details = present.map((e) => `${e.target}=${e.noticesSha256}`).join(', ');
    throw new Error(
      `Inconsistent ${NOTICES_FILENAME} digests across release archives for v${resolvedVer}: ${details}.`,
    );
  }

  const sumsNoticesSha = sumsMap.get(NOTICES_FILENAME);
  if (sumsNoticesSha !== undefined && !digestsEqual(sumsNoticesSha, canonicalSha)) {
    throw new Error(
      `SHA256SUMS digest drift for "${NOTICES_FILENAME}" (v${resolvedVer}): SHA256SUMS lists ${sumsNoticesSha}, archive-bundled notices digest is ${canonicalSha}.`,
    );
  }

  return { sha256: canonicalSha, absent: false };
}

export async function generatePins({
  version,
  downloadFn = downloadHttpsBuffer,
  spawnFn = spawnSync,
  skipAttestation = false,
  warnFn = (msg) =>
    console.error(`[pin-tvek] WARNING: ${sanitizeLogText(msg).replace(/[\r\n]/g, ' ')}`),
} = {}) {
  const resolvedVer = validateVersion(version);
  const baseUrl = `https://github.com/${UPSTREAM_REPO}/releases/download/v${resolvedVer}`;

  const sumsBytes = await downloadFn(`${baseUrl}/SHA256SUMS`);
  const sumsMap = parseSha256Sums(sumsBytes.toString('utf8'));

  const targetList = Object.values(TARGETS);
  for (const targetInfo of targetList) {
    if (!sumsMap.has(targetInfo.archive)) {
      throw new Error(
        `Archive "${targetInfo.archive}" was not listed in SHA256SUMS for v${resolvedVer}.`,
      );
    }
  }

  const downloadedArchives = await Promise.all(
    targetList.map(async (targetInfo) => {
      const archiveBytes = await downloadFn(`${baseUrl}/${targetInfo.archive}`);
      const expectedSha256 = sumsMap.get(targetInfo.archive);
      verifySha256(archiveBytes, expectedSha256);
      const rawNoticesBytes = extractOptionalNotices(archiveBytes, targetInfo.format);
      const noticesSha256 =
        rawNoticesBytes !== null
          ? crypto.createHash('sha256').update(normalizeNoticesBuffer(rawNoticesBytes)).digest('hex')
          : null;
      return skipAttestation
        ? { target: targetInfo.target, sha256: expectedSha256, noticesSha256 }
        : {
            target: targetInfo.target,
            archiveName: targetInfo.archive,
            sha256: expectedSha256,
            noticesSha256,
            bytes: archiveBytes,
          };
    }),
  );

  const tvekSha256 = {};
  for (const entry of downloadedArchives) {
    tvekSha256[entry.target] = entry.sha256;
  }

  const noticesResult =
    resolveArchiveNoticesSha256(downloadedArchives, sumsMap, resolvedVer) ??
    (await fetchNoticesSha256(downloadFn, baseUrl, sumsMap, resolvedVer));

  if (noticesResult.absent) {
    warnFn(
      `Upstream ${NOTICES_FILENAME} was not published for v${resolvedVer}; setting "tvekNoticesSha256" to null.`,
    );
  }
  const tvekNoticesSha256 = noticesResult.sha256;

  if (!skipAttestation) {
    verifyAttestationsWithGh(downloadedArchives, { spawnFn, warnFn });
  }

  return {
    tvekVersion: resolvedVer,
    tvekSha256,
    tvekNoticesSha256,
  };
}

export function parseCliArgs(argv) {
  let version;
  let versionSpecified = false;
  let skipAttestation = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--version') {
      versionSpecified = true;
      version = argv[++i];
      if (!version) {
        throw new Error('Missing value for --version.');
      }
    } else if (arg.startsWith('--version=')) {
      versionSpecified = true;
      version = arg.slice('--version='.length);
      if (!version) {
        throw new Error('Missing value for --version.');
      }
    } else if (arg === '--skip-attestation') {
      skipAttestation = true;
    } else {
      throw new Error(`Unknown CLI argument: "${arg}".`);
    }
  }

  return {
    version: versionSpecified ? validateVersion(version) : undefined,
    skipAttestation,
  };
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isMainModule) {
  try {
    const cliOptions = parseCliArgs(process.argv.slice(2));
    let resolvedVersion = cliOptions.version;
    if (resolvedVersion === undefined) {
      const currentVersion = readCurrentPinnedVersion();
      resolvedVersion = await resolveLatestRelease({ currentVersion });
      console.error(
        `[pin-tvek] Resolved latest stable release: v${sanitizeLogText(resolvedVersion)}`,
      );
    }
    const snippet = await generatePins({
      version: resolvedVersion,
      skipAttestation: cliOptions.skipAttestation,
    });
    console.log(JSON.stringify(snippet, null, 2));
  } catch (err) {
    const message = sanitizeLogText(err instanceof Error ? err.message : String(err)).replace(
      /[\r\n]/g,
      ' ',
    );
    console.error(`[pin-tvek] ERROR: ${message}`);
    process.exitCode = 1;
  }
}
