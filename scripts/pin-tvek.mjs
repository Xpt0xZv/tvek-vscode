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
  /no attestations?\s+(?:were\s+)?found|not found|HTTP 404|404 Not Found|not logged into|gh auth login|authentication|HTTP 401|HTTP 403/i;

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
    warnFn = (msg) => console.error(`[pin-tvek] WARNING: ${sanitizeLogText(msg)}`),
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
          `Attestations absent or gh unauthenticated for "${safeName}" (${combinedOutput.split(/\r?\n/)[0] ?? 'unavailable'}); skipping provenance attestation verification.`,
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

export async function generatePins({
  version,
  downloadFn = downloadHttpsBuffer,
  spawnFn = spawnSync,
  skipAttestation = false,
  warnFn = (msg) => console.error(`[pin-tvek] WARNING: ${sanitizeLogText(msg)}`),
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
      return {
        target: targetInfo.target,
        archiveName: targetInfo.archive,
        sha256: expectedSha256,
        bytes: archiveBytes,
      };
    }),
  );

  const tvekSha256 = {};
  for (const entry of downloadedArchives) {
    tvekSha256[entry.target] = entry.sha256;
  }

  let tvekNoticesSha256;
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
    tvekNoticesSha256 = noticesSha;
  } catch (err) {
    if (!sumsMap.has(NOTICES_FILENAME) && isNotFoundDownloadError(err)) {
      warnFn(
        `Upstream ${NOTICES_FILENAME} was not published for v${resolvedVer}; setting "tvekNoticesSha256" to null.`,
      );
      tvekNoticesSha256 = null;
    } else {
      throw err;
    }
  }

  if (!skipAttestation) {
    verifyAttestationsWithGh(
      downloadedArchives.map(({ archiveName, bytes }) => ({ archiveName, bytes })),
      { spawnFn, warnFn },
    );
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
    const message = sanitizeLogText(err instanceof Error ? err.message : String(err));
    console.error(`[pin-tvek] ERROR: ${message}`);
    process.exitCode = 1;
  }
}
