#!/usr/bin/env node
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { deflateSync, inflateSync } from 'node:zlib';

export const ANDROID_ADAPTIVE_BG_HEX = '#F4E7D3';

export const ANDROID_FOREGROUND_MIPMAPS = [
  { dir: 'mipmap-mdpi', size: 108 },
  { dir: 'mipmap-hdpi', size: 162 },
  { dir: 'mipmap-xhdpi', size: 216 },
  { dir: 'mipmap-xxhdpi', size: 324 },
  { dir: 'mipmap-xxxhdpi', size: 432 },
];

const PNG_SIGNATURE = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function paethPredictor(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

export function decodeRgbaPng(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 33 || !buf.subarray(0, 8).equals(PNG_SIGNATURE)) {
    throw new Error('Invalid PNG signature');
  }
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  const idatParts = [];
  let offset = 8;

  while (offset + 8 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > buf.length) throw new Error(`Truncated PNG chunk: ${type}`);
    const data = buf.subarray(dataStart, dataEnd);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
      const interlace = data[12];
      if (bitDepth !== 8 || colorType !== 6 || interlace !== 0) {
        throw new Error(`Unsupported PNG format (bitDepth=${bitDepth}, colorType=${colorType}, interlace=${interlace})`);
      }
    } else if (type === 'IDAT') {
      idatParts.push(data);
    } else if (type === 'IEND') {
      break;
    }
    offset = dataEnd + 4;
  }

  if (!width || !height || idatParts.length === 0) {
    throw new Error('Incomplete PNG image');
  }

  const raw = inflateSync(Buffer.concat(idatParts));
  const bpp = 4;
  const stride = width * bpp;
  const rgba = new Uint8Array(width * height * bpp);
  if (raw.length < height * (stride + 1)) {
    throw new Error('Decompressed PNG scanlines truncated');
  }

  for (let y = 0; y < height; y += 1) {
    const filter = raw[y * (stride + 1)];
    const srcRow = y * (stride + 1) + 1;
    const dstRow = y * stride;
    for (let x = 0; x < stride; x += 1) {
      const xVal = raw[srcRow + x];
      const a = x >= bpp ? rgba[dstRow + x - bpp] : 0;
      const b = y > 0 ? rgba[dstRow - stride + x] : 0;
      const c = x >= bpp && y > 0 ? rgba[dstRow - stride + x - bpp] : 0;
      let val = xVal;
      if (filter === 1) val = (xVal + a) & 0xff;
      else if (filter === 2) val = (xVal + b) & 0xff;
      else if (filter === 3) val = (xVal + ((a + b) >> 1)) & 0xff;
      else if (filter === 4) val = (xVal + paethPredictor(a, b, c)) & 0xff;
      else if (filter !== 0) throw new Error(`Unsupported PNG filter: ${filter}`);
      rgba[dstRow + x] = val;
    }
  }
  return { width, height, data: rgba };
}

function makeChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

export function encodeRgbaPng(width, height, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // 8-bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const scanlines = Buffer.alloc(height * (stride + 1));
  for (let y = 0; y < height; y += 1) {
    const outRow = y * (stride + 1);
    scanlines[outRow] = 0; // None filter (clean and fast)
    scanlines.set(rgba.subarray(y * stride, (y + 1) * stride), outRow + 1);
  }
  const compressed = deflateSync(scanlines, { level: 9 });
  return Buffer.concat([
    PNG_SIGNATURE,
    makeChunk('IHDR', ihdr),
    makeChunk('IDAT', compressed),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
}

/**
 * Area-averaged premultiplied-alpha downscaler for crisp anti-aliased icons.
 */
export function downscaleRgba(src, dstWidth, dstHeight) {
  const dst = new Uint8Array(dstWidth * dstHeight * 4);
  const scaleX = src.width / dstWidth;
  const scaleY = src.height / dstHeight;

  for (let dy = 0; dy < dstHeight; dy += 1) {
    const sy0 = dy * scaleY;
    const sy1 = (dy + 1) * scaleY;
    const yStart = Math.floor(sy0);
    const yEnd = Math.min(src.height - 1, Math.ceil(sy1) - 1);

    for (let dx = 0; dx < dstWidth; dx += 1) {
      const sx0 = dx * scaleX;
      const sx1 = (dx + 1) * scaleX;
      const xStart = Math.floor(sx0);
      const xEnd = Math.min(src.width - 1, Math.ceil(sx1) - 1);

      let sumR = 0;
      let sumG = 0;
      let sumB = 0;
      let sumA = 0;
      let sumW = 0;

      for (let sy = yStart; sy <= yEnd; sy += 1) {
        const wy = Math.min(sy + 1, sy1) - Math.max(sy, sy0);
        if (wy <= 0) continue;
        const rowOff = sy * src.width * 4;
        for (let sx = xStart; sx <= xEnd; sx += 1) {
          const wx = Math.min(sx + 1, sx1) - Math.max(sx, sx0);
          if (wx <= 0) continue;
          const w = wx * wy;
          const idx = rowOff + sx * 4;
          const a = src.data[idx + 3] / 255;
          sumR += src.data[idx] * a * w;
          sumG += src.data[idx + 1] * a * w;
          sumB += src.data[idx + 2] * a * w;
          sumA += a * w;
          sumW += w;
        }
      }

      const outIdx = (dy * dstWidth + dx) * 4;
      const avgA = sumW > 0 ? sumA / sumW : 0;
      if (avgA > 1e-6 && sumA > 0) {
        dst[outIdx] = Math.max(0, Math.min(255, Math.round(sumR / sumA)));
        dst[outIdx + 1] = Math.max(0, Math.min(255, Math.round(sumG / sumA)));
        dst[outIdx + 2] = Math.max(0, Math.min(255, Math.round(sumB / sumA)));
        dst[outIdx + 3] = Math.max(0, Math.min(255, Math.round(avgA * 255)));
      }
    }
  }
  return { width: dstWidth, height: dstHeight, data: dst };
}

function findFilesByName(dir, filename, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) findFilesByName(full, filename, out);
    else if (entry.isFile() && entry.name === filename) out.push(full);
  }
  return out;
}

export function applyAndroidAdaptiveIcons({ foregroundPngPath, resDir }) {
  if (!existsSync(foregroundPngPath)) {
    throw new Error(`Missing Android foreground source PNG: ${foregroundPngPath}`);
  }
  if (!existsSync(resDir)) {
    throw new Error(`Android res directory not found: ${resDir}`);
  }
  const src = decodeRgbaPng(readFileSync(foregroundPngPath));
  const written = [];
  for (const { dir, size } of ANDROID_FOREGROUND_MIPMAPS) {
    const mipmapDir = join(resDir, dir);
    mkdirSync(mipmapDir, { recursive: true });
    const resized = downscaleRgba(src, size, size);
    const outPath = join(mipmapDir, 'ic_launcher_foreground.png');
    writeFileSync(outPath, encodeRgbaPng(resized.width, resized.height, resized.data));
    written.push({ path: outPath, size });
  }

  const bgFiles = findFilesByName(resDir, 'ic_launcher_background.xml');
  for (const bgXmlPath of bgFiles) {
    const prev = readFileSync(bgXmlPath, 'utf8');
    const next = prev.replace(/#FFFFFF\b/gi, ANDROID_ADAPTIVE_BG_HEX);
    if (next !== prev) writeFileSync(bgXmlPath, next, 'utf8');
  }

  return { written, bgUpdatedCount: bgFiles.length };
}

function main() {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const appRoot = resolve(scriptDir, '..');
  const foregroundPngPath = join(appRoot, 'src-tauri/icons/android-foreground.png');
  const resDir = join(appRoot, 'src-tauri/gen/android/app/src/main/res');
  const result = applyAndroidAdaptiveIcons({ foregroundPngPath, resDir });
  for (const item of result.written) {
    console.log(`[android-icon] Wrote ${item.size}x${item.size} -> ${item.path}`);
  }
  console.log(`[android-icon] Verified ${result.bgUpdatedCount} adaptive background XML file(s) -> ${ANDROID_ADAPTIVE_BG_HEX}`);
}

const isDirectRun =
  process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url;

if (isDirectRun) {
  main();
}
