import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  ANDROID_ADAPTIVE_BG_HEX,
  ANDROID_FOREGROUND_MIPMAPS,
  applyAndroidAdaptiveIcons,
  decodeRgbaPng,
} from './apply-android-adaptive-icon.mjs';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const APP_ROOT = resolve(SCRIPT_DIR, '..');
const FOREGROUND_PNG = join(APP_ROOT, 'src-tauri/icons/android-foreground.png');

function computeOpaqueBounds(img) {
  let minX = img.width;
  let minY = img.height;
  let maxX = -1;
  let maxY = -1;
  for (let y = 0; y < img.height; y += 1) {
    for (let x = 0; x < img.width; x += 1) {
      const a = img.data[(y * img.width + x) * 4 + 3];
      if (a >= 128) {
        if (x < minX) minX = x;
        if (y < minY) minY = y;
        if (x > maxX) maxX = x;
        if (y > maxY) maxY = y;
      }
    }
  }
  return { minX, minY, maxX, maxY };
}

test('android-foreground.png is 1024x1024 transparent RGBA centered safely inside Android 66/108 adaptive safe zone', () => {
  const img = decodeRgbaPng(readFileSync(FOREGROUND_PNG));
  assert.equal(img.width, 1024);
  assert.equal(img.height, 1024);
  // All 4 corners strictly transparent
  for (const [x, y] of [[0, 0], [1023, 0], [0, 1023], [1023, 1023]]) {
    assert.equal(img.data[(y * img.width + x) * 4 + 3], 0);
  }
  const { minX, minY, maxX, maxY } = computeOpaqueBounds(img);
  const fillW = (maxX - minX + 1) / img.width;
  const fillH = (maxY - minY + 1) / img.height;
  const centerX = (minX + maxX) / 2 / img.width;
  const centerY = (minY + maxY) / 2 / img.height;
  assert.ok(fillW >= 0.45 && fillW <= 0.56, `Expected fillW in [45%, 56%], got ${(fillW * 100).toFixed(1)}%`);
  assert.ok(fillH >= 0.40 && fillH <= 0.56, `Expected fillH in [40%, 56%], got ${(fillH * 100).toFixed(1)}%`);
  assert.ok(Math.abs(centerX - 0.5) <= 0.03, `Expected horizontal center near 50%, got ${(centerX * 100).toFixed(1)}%`);
  assert.ok(Math.abs(centerY - 0.5) <= 0.03, `Expected vertical center near 50%, got ${(centerY * 100).toFixed(1)}%`);
});

test('applyAndroidAdaptiveIcons writes crisp mipmap foreground PNGs and updates #F4E7D3 adaptive background', () => {
  const sandbox = mkdtempSync(join(tmpdir(), 'touched-android-icon-'));
  try {
    const resDir = join(sandbox, 'res');
    mkdirSync(join(resDir, 'values'), { recursive: true });
    writeFileSync(
      join(resDir, 'values/ic_launcher_background.xml'),
      '<?xml version="1.0" encoding="utf-8"?><resources><color name="ic_launcher_background">#FFFFFF</color></resources>\n',
      'utf8',
    );

    const result = applyAndroidAdaptiveIcons({ foregroundPngPath: FOREGROUND_PNG, resDir });
    assert.equal(result.written.length, ANDROID_FOREGROUND_MIPMAPS.length);
    assert.equal(result.bgUpdatedCount, 1);

    for (const { dir, size } of ANDROID_FOREGROUND_MIPMAPS) {
      const outPath = join(resDir, dir, 'ic_launcher_foreground.png');
      const decoded = decodeRgbaPng(readFileSync(outPath));
      assert.equal(decoded.width, size);
      assert.equal(decoded.height, size);
      assert.equal(decoded.data[3], 0, `${dir} top-left corner must remain transparent`);
      const { minX, maxX } = computeOpaqueBounds(decoded);
      const fillW = (maxX - minX + 1) / decoded.width;
      assert.ok(fillW >= 0.45 && fillW <= 0.56, `${dir} fillW out of safe zone: ${(fillW * 100).toFixed(1)}%`);
    }

    const updatedBg = readFileSync(join(resDir, 'values/ic_launcher_background.xml'), 'utf8');
    assert.ok(updatedBg.includes(ANDROID_ADAPTIVE_BG_HEX));
    assert.ok(!updatedBg.includes('#FFFFFF'));
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});
