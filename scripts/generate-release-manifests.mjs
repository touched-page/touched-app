#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const DEFAULT_REPO = 'touched-page/touched-app';
export const DEFAULT_ICON_URL = 'https://touched.page/pwa-icon-512.png';
export const GENERATED_MANIFEST_NAMES = new Set([
  'latest.json',
  'SHA256SUMS.txt',
  'altstore-source.json',
]);

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

export function normalizeReleaseVersion(rawVersion) {
  const trimmed = String(rawVersion ?? '').trim();
  const withoutV = trimmed.replace(/^v/i, '');
  if (!SEMVER_RE.test(withoutV)) {
    throw new Error(`Invalid SemVer release version: "${rawVersion}"`);
  }
  const tag = trimmed.startsWith('v') || trimmed.startsWith('V') ? `v${withoutV}` : `v${withoutV}`;
  return { version: withoutV, tag };
}

export function buildReleaseAssetUrl(repo, tag, filename) {
  if (!REPO_RE.test(repo)) {
    throw new Error(`Invalid GitHub repository slug: "${repo}"`);
  }
  return `https://github.com/${repo}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(filename)}`;
}

export function computeFileSha256(filePath) {
  const hash = createHash('sha256');
  hash.update(readFileSync(filePath));
  return hash.digest('hex');
}

function readTrimmedSignature(dir, filename) {
  const sigPath = join(dir, `${filename}.sig`);
  if (!existsSync(sigPath)) return null;
  const sig = readFileSync(sigPath, 'utf8').trim();
  return sig.length > 0 ? sig : null;
}

function pickSignedAsset(dir, candidates) {
  for (const name of candidates) {
    const signature = readTrimmedSignature(dir, name);
    if (signature) {
      return { filename: name, signature };
    }
  }
  return null;
}

export function generateReleaseManifests({
  dir,
  version: rawVersion,
  repo = DEFAULT_REPO,
  notes,
  pubDate,
  iconUrl = DEFAULT_ICON_URL,
}) {
  if (!dir || !existsSync(dir)) {
    throw new Error(`Release asset directory does not exist: "${dir}"`);
  }
  if (!REPO_RE.test(repo)) {
    throw new Error(`Invalid GitHub repository slug: "${repo}"`);
  }

  const { version, tag } = normalizeReleaseVersion(rawVersion);
  const isoDate = pubDate ? new Date(pubDate).toISOString() : new Date().toISOString();
  if (Number.isNaN(Date.parse(isoDate))) {
    throw new Error(`Invalid pubDate: "${pubDate}"`);
  }
  const releaseNotes =
    typeof notes === 'string' && notes.trim().length > 0
      ? notes.trim()
      : `touched ${tag}`;

  const allFiles = readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => entry.name)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const distributableFiles = allFiles.filter(
    (name) => !GENERATED_MANIFEST_NAMES.has(name) && !name.endsWith('.sig'),
  );

  // 1. SHA256SUMS.txt
  const checksumMap = new Map();
  const shaLines = [];
  for (const name of distributableFiles) {
    const digest = computeFileSha256(join(dir, name));
    checksumMap.set(name, digest);
    shaLines.push(`${digest}  ${name}`);
  }
  const sha256sumsText = shaLines.length > 0 ? `${shaLines.join('\n')}\n` : '';

  // 2. Tauri v2 latest.json
  const platforms = {};

  const appImages = distributableFiles.filter((n) => n.endsWith('.AppImage'));
  const linuxX64Candidates = [
    ...appImages.filter((n) => /(?:amd64|x86_64|x64)/i.test(n)),
    ...appImages.filter((n) => !/(?:aarch64|arm64)/i.test(n)),
  ];
  const linuxX64 = pickSignedAsset(dir, [...new Set(linuxX64Candidates)]);
  if (linuxX64) {
    platforms['linux-x86_64'] = {
      signature: linuxX64.signature,
      url: buildReleaseAssetUrl(repo, tag, linuxX64.filename),
    };
  }

  const nsisCandidates = distributableFiles.filter(
    (n) => /-setup\.exe$/i.test(n) || /\.exe$/i.test(n),
  );
  const msiCandidates = distributableFiles.filter((n) => /\.msi$/i.test(n));
  const winNsis = pickSignedAsset(dir, [
    ...nsisCandidates.filter((n) => /-setup\.exe$/i.test(n)),
    ...nsisCandidates.filter((n) => !/-setup\.exe$/i.test(n)),
  ]);
  const winMsi = pickSignedAsset(dir, msiCandidates);

  if (winNsis) {
    platforms['windows-x86_64-nsis'] = {
      signature: winNsis.signature,
      url: buildReleaseAssetUrl(repo, tag, winNsis.filename),
    };
  }
  if (winMsi) {
    platforms['windows-x86_64-msi'] = {
      signature: winMsi.signature,
      url: buildReleaseAssetUrl(repo, tag, winMsi.filename),
    };
  }
  const winDefault = winNsis || winMsi;
  if (winDefault) {
    platforms['windows-x86_64'] = {
      signature: winDefault.signature,
      url: buildReleaseAssetUrl(repo, tag, winDefault.filename),
    };
  }

  const macArchives = distributableFiles.filter((n) => /\.app\.tar\.gz$/i.test(n));
  const macArmSpecific = pickSignedAsset(
    dir,
    macArchives.filter((n) => /(?:aarch64|arm64)/i.test(n)),
  );
  const macIntelSpecific = pickSignedAsset(
    dir,
    macArchives.filter((n) => /(?:x86_64|x64)/i.test(n)),
  );
  const macUniversal = pickSignedAsset(
    dir,
    macArchives.filter((n) => !/(?:aarch64|arm64|x86_64|x64)/i.test(n)),
  );

  const darwinArm = macArmSpecific || macUniversal;
  const darwinX64 = macIntelSpecific || macUniversal;
  if (darwinArm) {
    platforms['darwin-aarch64'] = {
      signature: darwinArm.signature,
      url: buildReleaseAssetUrl(repo, tag, darwinArm.filename),
    };
  }
  if (darwinX64) {
    platforms['darwin-x86_64'] = {
      signature: darwinX64.signature,
      url: buildReleaseAssetUrl(repo, tag, darwinX64.filename),
    };
  }

  const apkName =
    distributableFiles.find((n) => n === 'touched-android-arm64.apk') ||
    distributableFiles.find((n) => n.endsWith('.apk')) ||
    null;

  const latestManifest = {
    version,
    notes: releaseNotes,
    pub_date: isoDate,
    platforms,
  };
  if (apkName) {
    const apkSize = statSync(join(dir, apkName)).size;
    latestManifest.android = {
      url: buildReleaseAssetUrl(repo, tag, apkName),
      sha256: checksumMap.get(apkName),
      size: apkSize,
    };
  }

  // 3. AltStore / SideStore altstore-source.json
  const ipaName =
    distributableFiles.find((n) => n === 'touched-ios-unsigned.ipa') ||
    distributableFiles.find((n) => n.endsWith('.ipa')) ||
    null;

  const iosVersions = [];
  if (ipaName) {
    const ipaSize = statSync(join(dir, ipaName)).size;
    iosVersions.push({
      version,
      date: isoDate,
      localizedDescription: releaseNotes,
      downloadURL: buildReleaseAssetUrl(repo, tag, ipaName),
      size: ipaSize,
      minOSVersion: '15.0',
    });
  }

  const altstoreSource = {
    name: 'touched',
    identifier: 'page.touched.app.source',
    subtitle: 'touched.page — Media Library & Blog',
    description: 'Cross-platform app for touched.page.',
    iconURL: iconUrl,
    website: 'https://touched.page',
    tintColor: '#3B82F6',
    apps: [
      {
        name: 'touched',
        bundleIdentifier: 'page.touched.app',
        developerName: 'touched.page',
        subtitle: 'Media Library & Blog',
        localizedDescription:
          'Cross-platform app for touched.page — personal media library, reviews, and blog.',
        iconURL: iconUrl,
        tintColor: '#3B82F6',
        versions: iosVersions,
      },
    ],
  };

  const latestJsonPath = join(dir, 'latest.json');
  const sha256sumsPath = join(dir, 'SHA256SUMS.txt');
  const altstorePath = join(dir, 'altstore-source.json');

  writeFileSync(latestJsonPath, `${JSON.stringify(latestManifest, null, 2)}\n`, 'utf8');
  writeFileSync(sha256sumsPath, sha256sumsText, 'utf8');
  writeFileSync(altstorePath, `${JSON.stringify(altstoreSource, null, 2)}\n`, 'utf8');

  return {
    version,
    tag,
    latestJsonPath,
    sha256sumsPath,
    altstorePath,
    latestManifest,
    sha256sumsText,
    altstoreSource,
    checksumCount: checksumMap.size,
  };
}

function parseCliArgs(argv) {
  let dir = '';
  let version = '';
  let repo = DEFAULT_REPO;
  let notes = '';
  let pubDate = '';

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dir') dir = argv[++i] || '';
    else if (arg.startsWith('--dir=')) dir = arg.slice('--dir='.length);
    else if (arg === '--version') version = argv[++i] || '';
    else if (arg.startsWith('--version=')) version = arg.slice('--version='.length);
    else if (arg === '--repo') repo = argv[++i] || DEFAULT_REPO;
    else if (arg.startsWith('--repo=')) repo = arg.slice('--repo='.length);
    else if (arg === '--notes') notes = argv[++i] || '';
    else if (arg.startsWith('--notes=')) notes = arg.slice('--notes='.length);
    else if (arg === '--pub-date') pubDate = argv[++i] || '';
    else if (arg.startsWith('--pub-date=')) pubDate = arg.slice('--pub-date='.length);
    else throw new Error(`Unknown argument: ${arg}`);
  }
  if (!dir || !version) {
    throw new Error(
      'Usage: node scripts/generate-release-manifests.mjs --dir <assetsDir> --version <vX.Y.Z> [--repo owner/repo]',
    );
  }
  return { dir: resolve(dir), version, repo, notes, pubDate: pubDate || undefined };
}

const isDirectCli =
  process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (isDirectCli) {
  const opts = parseCliArgs(process.argv.slice(2));
  const result = generateReleaseManifests(opts);
  const platformKeys = Object.keys(result.latestManifest.platforms).join(', ') || 'none';
  console.log(
    `[generate-release-manifests] version=${result.version} platforms=[${platformKeys}] checksums=${result.checksumCount} iosVersions=${result.altstoreSource.apps[0].versions.length}`,
  );
}
