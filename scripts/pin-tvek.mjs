import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  NOTICES_FILENAME,
  TARGETS,
  UPSTREAM_REPO,
  downloadHttpsBuffer,
  parseSha256Sums,
  sanitizeLogText,
  validateVersion,
  verifySha256,
} from './fetch-binary.mjs';

const ATTESTATION_ABSENT_REGEX =
  /\bENOENT\b|not logged in(?:to)?|gh auth login|HTTP 401\b/i;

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
    const noticesBytes = await downloadFn(`${baseUrl}/${NOTICES_FILENAME}`);
    if (!Buffer.isBuffer(noticesBytes) || noticesBytes.length === 0) {
      throw new Error(`Downloaded ${NOTICES_FILENAME} for v${resolvedVer} is empty or invalid.`);
    }
    const noticesSha = crypto.createHash('sha256').update(noticesBytes).digest('hex');
    const sumsNoticesSha = sumsMap.get(NOTICES_FILENAME);
    if (sumsNoticesSha !== undefined) {
      verifySha256(noticesBytes, sumsNoticesSha);
    }
    return { sha256: noticesSha, absent: false };
  } catch (err) {
    if (!sumsMap.has(NOTICES_FILENAME) && isNotFoundDownloadError(err)) {
      return { sha256: null, absent: true };
    }
    throw err;
  }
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

  const [downloadedArchives, noticesResult] = await Promise.all([
    Promise.all(
      targetList.map(async (targetInfo) => {
        const archiveBytes = await downloadFn(`${baseUrl}/${targetInfo.archive}`);
        const expectedSha256 = sumsMap.get(targetInfo.archive);
        verifySha256(archiveBytes, expectedSha256);
        return skipAttestation
          ? { target: targetInfo.target, sha256: expectedSha256 }
          : {
              target: targetInfo.target,
              archiveName: targetInfo.archive,
              sha256: expectedSha256,
              bytes: archiveBytes,
            };
      }),
    ),
    fetchNoticesSha256(downloadFn, baseUrl, sumsMap, resolvedVer),
  ]);

  const tvekSha256 = {};
  for (const entry of downloadedArchives) {
    tvekSha256[entry.target] = entry.sha256;
  }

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
  let skipAttestation = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--version') {
      version = argv[++i];
      if (!version) {
        throw new Error('Missing value for --version.');
      }
    } else if (arg.startsWith('--version=')) {
      version = arg.slice('--version='.length);
    } else if (arg === '--skip-attestation') {
      skipAttestation = true;
    } else {
      throw new Error(`Unknown CLI argument: "${arg}".`);
    }
  }

  if (!version) {
    throw new Error('Missing required argument: --version <semver>.');
  }

  return {
    version: validateVersion(version),
    skipAttestation,
  };
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isMainModule) {
  try {
    const cliOptions = parseCliArgs(process.argv.slice(2));
    const snippet = await generatePins(cliOptions);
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
