import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  buildReleaseAssetUrl,
  generateReleaseManifests,
  normalizeReleaseVersion,
} from './generate-release-manifests.mjs';

function sha256Of(text) {
  return createHash('sha256').update(text).digest('hex');
}

test('normalizeReleaseVersion strips leading v and rejects invalid versions', () => {
  assert.deepEqual(normalizeReleaseVersion('v0.2.0'), { version: '0.2.0', tag: 'v0.2.0' });
  assert.deepEqual(normalizeReleaseVersion('0.3.1-beta.2'), {
    version: '0.3.1-beta.2',
    tag: 'v0.3.1-beta.2',
  });
  for (const bad of ['', 'v0.1', 'latest', 'v0.1.0;rm -rf', '../0.1.0']) {
    assert.throws(() => normalizeReleaseVersion(bad), /Invalid SemVer/);
  }
  assert.equal(
    buildReleaseAssetUrl('touched-page/touched-app', 'v0.2.0', 'touched-android-arm64.apk'),
    'https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched-android-arm64.apk',
  );
});

test('generateReleaseManifests builds valid latest.json, SHA256SUMS.txt, and altstore-source.json idempotently', () => {
  const dir = mkdtempSync(join(tmpdir(), 'touched-release-manifests-'));
  try {
    const files = {
      'touched_0.2.0_amd64.AppImage': 'fake-appimage-bytes',
      'touched_0.2.0_amd64.AppImage.sig': 'dW50cnVzdGVkIGNvbW1lbnQ6IGxpbnV4LXNpZw==\n',
      'touched_0.2.0_amd64.deb': 'fake-deb-bytes',
      'touched_0.2.0_x64-setup.exe': 'fake-nsis-exe-bytes',
      'touched_0.2.0_x64-setup.exe.sig': 'dW50cnVzdGVkIGNvbW1lbnQ6IG5zaXMtc2ln\n',
      'touched_0.2.0_x64_en-US.msi': 'fake-msi-bytes',
      'touched_0.2.0_x64_en-US.msi.sig': 'dW50cnVzdGVkIGNvbW1lbnQ6IG1zaS1zaWc=\n',
      'touched_0.2.0_universal.dmg': 'fake-dmg-bytes',
      'touched.app.tar.gz': 'fake-macos-universal-tar-gz',
      'touched.app.tar.gz.sig': 'dW50cnVzdGVkIGNvbW1lbnQ6IG1hY29zLXNpZw==\n',
      'touched-android-arm64.apk': 'PK\x03\x04fake-signed-android-apk',
      'touched-ios-unsigned.ipa': 'PK\x03\x04fake-unsigned-ios-ipa-payload',
    };

    for (const [name, content] of Object.entries(files)) {
      writeFileSync(join(dir, name), content, 'utf8');
    }

    const pubDate = '2026-12-06T05:00:00Z';
    const result = generateReleaseManifests({
      dir,
      version: 'v0.2.0',
      notes: 'Wave 55 auto-update release',
      pubDate,
    });

    // 1. Verify latest.json
    const latest = JSON.parse(readFileSync(result.latestJsonPath, 'utf8'));
    assert.equal(latest.version, '0.2.0');
    assert.equal(latest.notes, 'Wave 55 auto-update release');
    assert.equal(latest.pub_date, '2026-12-06T05:00:00.000Z');
    assert.deepEqual(latest.platforms['linux-x86_64'], {
      signature: 'dW50cnVzdGVkIGNvbW1lbnQ6IGxpbnV4LXNpZw==',
      url: 'https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched_0.2.0_amd64.AppImage',
    });
    assert.deepEqual(latest.platforms['windows-x86_64'], {
      signature: 'dW50cnVzdGVkIGNvbW1lbnQ6IG5zaXMtc2ln',
      url: 'https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched_0.2.0_x64-setup.exe',
    });
    assert.deepEqual(latest.platforms['windows-x86_64-nsis'], latest.platforms['windows-x86_64']);
    assert.deepEqual(latest.platforms['windows-x86_64-msi'], {
      signature: 'dW50cnVzdGVkIGNvbW1lbnQ6IG1zaS1zaWc=',
      url: 'https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched_0.2.0_x64_en-US.msi',
    });
    assert.deepEqual(latest.platforms['darwin-aarch64'], {
      signature: 'dW50cnVzdGVkIGNvbW1lbnQ6IG1hY29zLXNpZw==',
      url: 'https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched.app.tar.gz',
    });
    assert.deepEqual(latest.platforms['darwin-x86_64'], latest.platforms['darwin-aarch64']);
    assert.deepEqual(latest.android, {
      url: 'https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched-android-arm64.apk',
      sha256: sha256Of(files['touched-android-arm64.apk']),
      size: Buffer.byteLength(files['touched-android-arm64.apk']),
    });

    // 2. Verify SHA256SUMS.txt covers all distributables and excludes .sig & generated manifests
    const sumsText = readFileSync(result.sha256sumsPath, 'utf8');
    const sumLines = sumsText.trim().split('\n');
    assert.equal(sumLines.length, 8);
    assert.ok(
      sumsText.includes(
        `${sha256Of(files['touched-android-arm64.apk'])}  touched-android-arm64.apk`,
      ),
    );
    assert.ok(
      sumsText.includes(
        `${sha256Of(files['touched-ios-unsigned.ipa'])}  touched-ios-unsigned.ipa`,
      ),
    );
    assert.ok(!sumsText.includes('.sig'));
    assert.ok(!sumsText.includes('latest.json'));
    assert.ok(!sumsText.includes('SHA256SUMS.txt'));
    assert.ok(!sumsText.includes('altstore-source.json'));

    // 3. Verify altstore-source.json
    const altstore = JSON.parse(readFileSync(result.altstorePath, 'utf8'));
    assert.equal(altstore.name, 'touched');
    assert.equal(altstore.identifier, 'page.touched.app.source');
    assert.equal(altstore.apps.length, 1);
    const app = altstore.apps[0];
    assert.equal(app.name, 'touched');
    assert.equal(app.bundleIdentifier, 'page.touched.app');
    assert.equal(app.developerName, 'touched.page');
    assert.equal(app.iconURL, 'https://touched.page/pwa-icon-512.png');
    assert.equal(app.versions.length, 1);
    assert.deepEqual(app.versions[0], {
      version: '0.2.0',
      date: '2026-12-06T05:00:00.000Z',
      localizedDescription: 'Wave 55 auto-update release',
      downloadURL:
        'https://github.com/touched-page/touched-app/releases/download/v0.2.0/touched-ios-unsigned.ipa',
      size: Buffer.byteLength(files['touched-ios-unsigned.ipa']),
      minOSVersion: '15.0',
    });

    // 4. Re-running on same dir produces identical checksums (ignores generated manifests)
    const rerun = generateReleaseManifests({
      dir,
      version: 'v0.2.0',
      notes: 'Wave 55 auto-update release',
      pubDate,
    });
    assert.equal(rerun.checksumCount, 8);
    assert.equal(readFileSync(rerun.sha256sumsPath, 'utf8'), sumsText);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
