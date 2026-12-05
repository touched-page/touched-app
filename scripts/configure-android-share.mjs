#!/usr/bin/env node
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const ANDROID_SHARE_MARKER = '// touched-android-share-target:v2';

const SEND_INTENT_FILTER_SNIPPET = [
  '            <intent-filter>',
  '                <action android:name="android.intent.action.SEND" />',
  '                <category android:name="android.intent.category.DEFAULT" />',
  '                <data android:mimeType="text/plain" />',
  '            </intent-filter>',
].join('\n');

export function patchAndroidManifest(xml) {
  if (typeof xml !== 'string' || !xml.trim()) {
    throw new Error('AndroidManifest.xml content is empty');
  }

  const activityOpenRe = /<activity\b[^>]*android:name="\.MainActivity"[^>]*>/s;
  const openMatch = activityOpenRe.exec(xml);
  if (!openMatch) {
    throw new Error('Could not locate .MainActivity <activity> element in AndroidManifest.xml');
  }

  let updated = xml;
  const openTag = openMatch[0];
  let patchedOpenTag = openTag;
  if (/\bandroid:launchMode="[^"]*"/.test(patchedOpenTag)) {
    patchedOpenTag = patchedOpenTag.replace(
      /\bandroid:launchMode="[^"]*"/,
      'android:launchMode="singleTask"',
    );
  } else {
    patchedOpenTag = patchedOpenTag.replace(
      />$/,
      '\n            android:launchMode="singleTask">',
    );
  }
  if (patchedOpenTag !== openTag) {
    updated =
      updated.slice(0, openMatch.index) +
      patchedOpenTag +
      updated.slice(openMatch.index + openTag.length);
  }

  const startIdx = updated.indexOf(patchedOpenTag);
  const closeIdx = updated.indexOf('</activity>', startIdx);
  if (closeIdx === -1) {
    throw new Error('Could not locate closing </activity> tag for .MainActivity');
  }

  const activityBlock = updated.slice(startIdx, closeIdx);
  if (!activityBlock.includes('android.intent.action.SEND')) {
    const firstFilterEnd = activityBlock.indexOf('</intent-filter>');
    const insertAt =
      firstFilterEnd !== -1
        ? startIdx + firstFilterEnd + '</intent-filter>'.length
        : closeIdx;
    const prefix = firstFilterEnd !== -1 ? '\n' : '';
    const suffix = firstFilterEnd !== -1 ? '' : '\n        ';
    updated =
      updated.slice(0, insertAt) +
      `${prefix}${SEND_INTENT_FILTER_SNIPPET}${suffix}` +
      updated.slice(insertAt);
  }

  return { xml: updated, changed: updated !== xml };
}

export function patchMainActivity(kotlinSource) {
  if (typeof kotlinSource !== 'string' || !kotlinSource.trim()) {
    throw new Error('MainActivity.kt content is empty');
  }

  const pkgMatch = /^\s*package\s+([A-Za-z0-9_.`]+)\s*$/m.exec(kotlinSource);
  if (!pkgMatch) {
    throw new Error('Could not locate package declaration in MainActivity.kt');
  }
  const packageName = pkgMatch[1];

  const generated = `${ANDROID_SHARE_MARKER}
package ${packageName}

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.webkit.WebView
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge

class MainActivity : TauriActivity() {
  companion object {
    private const val SHARE_ORIGIN = "https://touched.page"
    private const val MAX_TITLE_CHARS = 300
    private const val MAX_TEXT_CHARS = 2048
  }

  private var activeWebView: WebView? = null
  private var pendingShareUrl: String? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
    registerBackNavigationCallback()
    captureShareIntent(intent)
  }

  private fun registerBackNavigationCallback() {
    onBackPressedDispatcher.addCallback(
      this,
      object : OnBackPressedCallback(true) {
        override fun handleOnBackPressed() {
          val webView = activeWebView
          if (webView != null && webView.canGoBack()) {
            webView.goBack()
          } else {
            isEnabled = false
            onBackPressedDispatcher.onBackPressed()
            isEnabled = true
          }
        }
      },
    )
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    setIntent(intent)
    if (captureShareIntent(intent)) {
      activeWebView?.let { webView ->
        webView.post { deliverPendingShare(webView) }
      }
    }
  }

  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    activeWebView = webView
    if (pendingShareUrl != null) {
      // Double-post so share routing runs after WRY's initial loadUrlMainThread("index.html") post.
      webView.post {
        webView.post {
          deliverPendingShare(webView)
        }
      }
    }
  }

  override fun onDestroy() {
    activeWebView = null
    super.onDestroy()
  }

  private fun captureShareIntent(incomingIntent: Intent?): Boolean {
    if (incomingIntent?.action != Intent.ACTION_SEND) return false
    val mimeType = incomingIntent.type?.lowercase().orEmpty()
    if (mimeType.isNotEmpty() && !mimeType.startsWith("text/")) return false

    val rawSubject = incomingIntent.getStringExtra(Intent.EXTRA_SUBJECT)
    val rawText = incomingIntent.getStringExtra(Intent.EXTRA_TEXT)
      ?: incomingIntent.clipData
        ?.takeIf { it.itemCount > 0 }
        ?.getItemAt(0)
        ?.coerceToText(this)
        ?.toString()

    val shareUrl = buildShareRouteUrl(rawSubject, rawText) ?: return false
    pendingShareUrl = shareUrl
    return true
  }

  private fun deliverPendingShare(webView: WebView) {
    val targetUrl = pendingShareUrl ?: return
    pendingShareUrl = null
    webView.stopLoading()
    webView.loadUrl(targetUrl)
  }

  private fun sanitizeShareField(raw: String?, maxChars: Int): String? {
    if (raw.isNullOrBlank()) return null
    val cleaned = buildString(minOf(raw.length, maxChars)) {
      for (ch in raw) {
        if (ch == '\\u0000' || (ch.isISOControl() && ch != '\\n' && ch != '\\r' && ch != '\\t')) {
          continue
        }
        append(if (ch == '\\n' || ch == '\\r' || ch == '\\t') ' ' else ch)
        if (length >= maxChars) break
      }
    }.trim()
    return cleaned.ifEmpty { null }
  }

  private fun buildShareRouteUrl(rawSubject: String?, rawText: String?): String? {
    val title = sanitizeShareField(rawSubject, MAX_TITLE_CHARS)
    val text = sanitizeShareField(rawText, MAX_TEXT_CHARS)
    if (title == null && text == null) return null

    val builder = Uri.parse(SHARE_ORIGIN)
      .buildUpon()
      .path("/share")
    if (title != null) {
      builder.appendQueryParameter("title", title)
    }
    if (text != null) {
      builder.appendQueryParameter("text", text)
    }
    return builder.build().toString()
  }
}
`;

  if (kotlinSource === generated) {
    return { source: kotlinSource, changed: false };
  }
  return { source: generated, changed: true };
}

function findMainActivityFile(javaRoot) {
  if (!existsSync(javaRoot)) return null;
  const stack = [javaRoot];
  while (stack.length > 0) {
    const dir = stack.pop();
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(fullPath);
      } else if (entry.isFile() && entry.name === 'MainActivity.kt') {
        return fullPath;
      }
    }
  }
  return null;
}

export function configureAndroidShare({ projectRoot }) {
  const androidMainDir = join(projectRoot, 'src-tauri', 'gen', 'android', 'app', 'src', 'main');
  const manifestPath = join(androidMainDir, 'AndroidManifest.xml');
  if (!existsSync(manifestPath)) {
    throw new Error(`AndroidManifest.xml not found at ${manifestPath}`);
  }

  const mainActivityPath = findMainActivityFile(join(androidMainDir, 'java'));
  if (!mainActivityPath) {
    throw new Error(`MainActivity.kt not found under ${join(androidMainDir, 'java')}`);
  }

  const manifestOriginal = readFileSync(manifestPath, 'utf8');
  const manifestResult = patchAndroidManifest(manifestOriginal);
  if (manifestResult.changed) {
    writeFileSync(manifestPath, manifestResult.xml, 'utf8');
  }

  const activityOriginal = readFileSync(mainActivityPath, 'utf8');
  const activityResult = patchMainActivity(activityOriginal);
  if (activityResult.changed) {
    writeFileSync(mainActivityPath, activityResult.source, 'utf8');
  }

  return {
    manifestPath,
    manifestChanged: manifestResult.changed,
    mainActivityPath,
    mainActivityChanged: activityResult.changed,
  };
}

const isDirectCli =
  process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (isDirectCli) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const projectRoot = resolve(process.argv[2] || resolve(scriptDir, '..'));
  const result = configureAndroidShare({ projectRoot });
  console.log(
    `[configure-android-share] manifest=${result.manifestChanged ? 'patched' : 'unchanged'} (${result.manifestPath}), mainActivity=${result.mainActivityChanged ? 'patched' : 'unchanged'} (${result.mainActivityPath})`,
  );
}
