#!/usr/bin/env node
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const ANDROID_SHARE_MARKER = '// touched-android-share-target:v5';
export const ANDROID_PROGUARD_MARKER = '# touched-android-proguard:v1';

export const TOUCHED_FILE_PATHS_XML = [
  '<?xml version="1.0" encoding="utf-8"?>',
  '<paths xmlns:android="http://schemas.android.com/apk/res/android">',
  '    <external-path name="my_images" path="." />',
  '    <cache-path name="my_cache_images" path="." />',
  '    <cache-path name="updates" path="updates/" />',
  '</paths>',
  '',
].join('\n');

const REQUEST_INSTALL_PACKAGES_SNIPPET =
  '    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />';

const BROWSER_QUERIES_INTENTS_SNIPPET = [
  '        <intent>',
  '            <action android:name="android.intent.action.VIEW" />',
  '            <category android:name="android.intent.category.BROWSABLE" />',
  '            <data android:scheme="https" />',
  '        </intent>',
  '        <intent>',
  '            <action android:name="android.intent.action.VIEW" />',
  '            <category android:name="android.intent.category.BROWSABLE" />',
  '            <data android:scheme="http" />',
  '        </intent>',
].join('\n');

const BROWSER_QUERIES_SNIPPET = [
  '    <queries>',
  BROWSER_QUERIES_INTENTS_SNIPPET,
  '    </queries>',
].join('\n');

const FILE_PROVIDER_SNIPPET = [
  '        <provider',
  '            android:name="androidx.core.content.FileProvider"',
  '            android:authorities="${applicationId}.fileprovider"',
  '            android:exported="false"',
  '            android:grantUriPermissions="true">',
  '            <meta-data',
  '                android:name="android.support.FILE_PROVIDER_PATHS"',
  '                android:resource="@xml/touched_file_paths" />',
  '        </provider>',
].join('\n');

const SEND_INTENT_FILTER_SNIPPET = [
  '            <intent-filter>',
  '                <action android:name="android.intent.action.SEND" />',
  '                <category android:name="android.intent.category.DEFAULT" />',
  '                <data android:mimeType="text/plain" />',
  '            </intent-filter>',
].join('\n');

const DEEP_LINK_INTENT_FILTER_SNIPPET = [
  '            <intent-filter>',
  '                <action android:name="android.intent.action.VIEW" />',
  '                <category android:name="android.intent.category.DEFAULT" />',
  '                <category android:name="android.intent.category.BROWSABLE" />',
  '                <data android:scheme="touched" />',
  '            </intent-filter>',
].join('\n');

function insertActivityFilter(xml, openTag, snippet) {
  const startIdx = xml.indexOf(openTag);
  const closeIdx = xml.indexOf('</activity>', startIdx);
  if (closeIdx === -1) {
    throw new Error('Could not locate closing </activity> tag for .MainActivity');
  }
  const activityBlock = xml.slice(startIdx, closeIdx);
  const lastFilterEnd = activityBlock.lastIndexOf('</intent-filter>');
  const insertAt =
    lastFilterEnd !== -1
      ? startIdx + lastFilterEnd + '</intent-filter>'.length
      : closeIdx;
  const prefix = lastFilterEnd !== -1 ? '\n' : '';
  const suffix = lastFilterEnd !== -1 ? '' : '\n        ';
  return xml.slice(0, insertAt) + `${prefix}${snippet}${suffix}` + xml.slice(insertAt);
}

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

  const getActivityBlock = (src) => {
    const startIdx = src.indexOf(patchedOpenTag);
    const closeIdx = src.indexOf('</activity>', startIdx);
    if (closeIdx === -1) {
      throw new Error('Could not locate closing </activity> tag for .MainActivity');
    }
    return src.slice(startIdx, closeIdx);
  };

  if (!getActivityBlock(updated).includes('android.intent.action.SEND')) {
    updated = insertActivityFilter(updated, patchedOpenTag, SEND_INTENT_FILTER_SNIPPET);
  }

  const activityAfterSend = getActivityBlock(updated);
  if (
    !activityAfterSend.includes('android:scheme="touched"') ||
    !activityAfterSend.includes('android.intent.action.VIEW')
  ) {
    updated = insertActivityFilter(updated, patchedOpenTag, DEEP_LINK_INTENT_FILTER_SNIPPET);
  }

  if (!updated.includes('android.permission.REQUEST_INSTALL_PACKAGES')) {
    const internetPermRe = /<uses-permission\b[^>]*android:name="android\.permission\.INTERNET"[^>]*\/>/;
    const internetMatch = internetPermRe.exec(updated);
    if (internetMatch) {
      const insertAt = internetMatch.index + internetMatch[0].length;
      updated = `${updated.slice(0, insertAt)}\n${REQUEST_INSTALL_PACKAGES_SNIPPET}${updated.slice(insertAt)}`;
    } else {
      const appIdx = updated.indexOf('<application');
      if (appIdx === -1) {
        throw new Error('Could not locate <application> element in AndroidManifest.xml');
      }
      updated = `${updated.slice(0, appIdx)}${REQUEST_INSTALL_PACKAGES_SNIPPET}\n    ${updated.slice(appIdx)}`;
    }
  }

  const existingFileProviderRe =
    /[ \t]*<provider\b[^>]*android:name="androidx\.core\.content\.FileProvider"[^>]*>[\s\S]*?<\/provider>/;
  if (existingFileProviderRe.test(updated)) {
    updated = updated.replace(existingFileProviderRe, () => FILE_PROVIDER_SNIPPET);
  } else {
    const appCloseRe = /([ \t]*)<\/application>/;
    if (!appCloseRe.test(updated)) {
      throw new Error('Could not locate closing </application> tag in AndroidManifest.xml');
    }
    updated = updated.replace(appCloseRe, (_match, indent) => `${FILE_PROVIDER_SNIPPET}\n${indent}</application>`);
  }

  const queriesBlockRe = /<queries\b[^>]*>([\s\S]*?)<\/queries>/;
  const queriesMatch = queriesBlockRe.exec(updated);
  if (queriesMatch) {
    const inner = queriesMatch[1];
    if (!inner.includes('android:scheme="https"') || !inner.includes('android.intent.action.VIEW')) {
      updated = updated.replace(queriesBlockRe, (full) =>
        full.replace(/<\/queries>$/, `${BROWSER_QUERIES_INTENTS_SNIPPET}\n    </queries>`),
      );
    }
  } else {
    const appOpenIdx = updated.indexOf('<application');
    if (appOpenIdx === -1) {
      throw new Error('Could not locate <application> element in AndroidManifest.xml');
    }
    updated = `${updated.slice(0, appOpenIdx)}${BROWSER_QUERIES_SNIPPET}\n    ${updated.slice(appOpenIdx)}`;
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
import android.content.res.Configuration
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.webkit.WebView
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge
import androidx.core.content.FileProvider
import androidx.core.view.WindowCompat
import java.io.File

class MainActivity : TauriActivity() {
  companion object {
    private const val SHARE_ORIGIN = "https://touched.page"
    private const val MAX_TITLE_CHARS = 300
    private const val MAX_TEXT_CHARS = 2048
    private const val MAX_QUERY_CHARS = 200
    private val SAFE_WORK_ID_RE = Regex("^[A-Za-z0-9_-]{1,64}$")
    private val SAFE_HANDLE_RE = Regex("^[A-Za-z0-9_-]{1,40}$")
    private val SAFE_OAUTH_CODE_RE = Regex("^[A-Za-z0-9_-]{32,128}$")
  }

  private var activeWebView: WebView? = null
  private var pendingShareUrl: String? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
    val nightModeFlags = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
    applySystemBarTheme(nightModeFlags != Configuration.UI_MODE_NIGHT_YES)
    registerBackNavigationCallback()
    captureShareIntent(intent)
  }

  fun applySystemBarTheme(isLight: Boolean) {
    runOnUiThread {
      try {
        val controller = WindowCompat.getInsetsController(window, window.decorView)
        controller.isAppearanceLightStatusBars = isLight
        controller.isAppearanceLightNavigationBars = isLight
      } catch (_: Throwable) {
        // Ignore window insets controller errors during activity lifecycle transitions.
      }
    }
  }

  fun openExternalUrl(rawUrl: String): Boolean {
    val trimmed = rawUrl.trim()
    if (trimmed.isEmpty() || trimmed.length > MAX_TEXT_CHARS) return false
    if (trimmed.any { it.isISOControl() || it.isWhitespace() }) return false
    val parsed = try {
      Uri.parse(trimmed)
    } catch (_: Throwable) {
      return false
    }
    val scheme = parsed.scheme?.lowercase() ?: return false
    if (scheme != "https" && scheme != "http") return false
    if (!parsed.userInfo.isNullOrEmpty() || parsed.host.isNullOrBlank()) return false
    runOnUiThread {
      try {
        val browsableIntent = Intent(Intent.ACTION_VIEW, parsed).apply {
          addCategory(Intent.CATEGORY_BROWSABLE)
          addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        startActivity(browsableIntent)
      } catch (_: Throwable) {
        try {
          val fallbackIntent = Intent(Intent.ACTION_VIEW, parsed).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
          }
          startActivity(fallbackIntent)
        } catch (_: Throwable) {
          // Never allow ActivityNotFoundException / SecurityException to crash the app.
        }
      }
    }
    return true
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
      // Double-post so share/deep-link routing runs after WRY's initial loadUrlMainThread("index.html") post.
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

  fun installCachedUpdateApk(): String {
    val apkFile = File(File(cacheDir, "updates"), "touched-update.apk")
    if (!apkFile.isFile || apkFile.length() <= 0L) {
      return "apk_not_found"
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
      return try {
        val settingsIntent = Intent(
          Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
          Uri.parse("package:$packageName"),
        ).apply {
          addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        startActivity(settingsIntent)
        "permission_required"
      } catch (_: Exception) {
        "permission_settings_failed"
      }
    }
    return try {
      val authority = "$packageName.fileprovider"
      val contentUri = FileProvider.getUriForFile(this, authority, apkFile)
      val installIntent = Intent(Intent.ACTION_VIEW).apply {
        setDataAndType(contentUri, "application/vnd.android.package-archive")
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
      }
      startActivity(installIntent)
      "installer_opened"
    } catch (_: Exception) {
      "install_intent_failed"
    }
  }

  private fun captureShareIntent(incomingIntent: Intent?): Boolean {
    if (incomingIntent == null) return false

    if (incomingIntent.action == Intent.ACTION_VIEW) {
      val rawLink = incomingIntent.dataString ?: incomingIntent.data?.toString() ?: return false
      val deepLinkUrl = resolveDeepLinkUrl(rawLink) ?: return false
      pendingShareUrl = deepLinkUrl
      return true
    }

    if (incomingIntent.action != Intent.ACTION_SEND) return false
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

  private fun sanitizeShareUrlParam(raw: String?): String? {
    val cleaned = sanitizeShareField(raw, MAX_TEXT_CHARS) ?: return null
    val parsed = try {
      Uri.parse(cleaned)
    } catch (_: Exception) {
      return null
    }
    val scheme = parsed.scheme?.lowercase() ?: return null
    if (scheme != "https" && scheme != "http") return null
    if (!parsed.userInfo.isNullOrEmpty()) return null
    if (parsed.host.isNullOrBlank()) return null
    return cleaned
  }

  private fun resolveDeepLinkUrl(rawLink: String): String? {
    if (rawLink.isEmpty() || rawLink.length > MAX_TEXT_CHARS) return null
    if (rawLink.any { it.isISOControl() }) return null
    val trimmed = rawLink.trim()
    if (trimmed.isEmpty() || trimmed.length > MAX_TEXT_CHARS) return null
    if (trimmed.contains('\\\\') || trimmed.contains('#')) return null

    val schemePrefix = "touched://"
    if (!trimmed.startsWith(schemePrefix, ignoreCase = true)) return null
    val rest = trimmed.substring(schemePrefix.length)

    val qIdx = rest.indexOf('?')
    val routeRaw = if (qIdx >= 0) rest.substring(0, qIdx) else rest
    val queryRaw = if (qIdx >= 0) rest.substring(qIdx + 1) else null

    if (routeRaw.any { it.isWhitespace() }) return null
    val lowerRoute = routeRaw.lowercase()
    if (
      routeRaw.contains("..") ||
      lowerRoute.contains("%2e") ||
      lowerRoute.contains("%2f") ||
      lowerRoute.contains("%5c") ||
      lowerRoute.contains("%00")
    ) {
      return null
    }

    val route = routeRaw.removeSuffix("/")
    if (route.isEmpty() || route.equals("discover", ignoreCase = true)) {
      return if (queryRaw == null) "$SHARE_ORIGIN/" else null
    }

    if (route.startsWith("@")) {
      if (queryRaw != null) return null
      val handle = route.substring(1)
      return if (SAFE_HANDLE_RE.matches(handle)) "$SHARE_ORIGIN/@$handle" else null
    }

    if (route.contains('@') || route.contains(':')) return null

    val parts = route.split('/')
    if (parts.size > 2) return null
    val host = parts[0].lowercase()
    val seg1 = parts.getOrNull(1)

    return when (host) {
      "works", "work" -> {
        if (queryRaw != null || seg1 == null || !SAFE_WORK_ID_RE.matches(seg1)) null
        else "$SHARE_ORIGIN/works/$seg1"
      }
      "u" -> {
        if (queryRaw != null || seg1 == null || !SAFE_HANDLE_RE.matches(seg1)) null
        else "$SHARE_ORIGIN/@$seg1"
      }
      "search" -> {
        if (seg1 != null) {
          null
        } else {
          val builder = Uri.parse(SHARE_ORIGIN).buildUpon().path("/works/search")
          if (!queryRaw.isNullOrEmpty()) {
            val parsedQuery = Uri.parse("$SHARE_ORIGIN/?$queryRaw")
            val q = sanitizeShareField(parsedQuery.getQueryParameter("q"), MAX_QUERY_CHARS)
            if (q != null) {
              builder.appendQueryParameter("q", q)
            }
          }
          builder.build().toString()
        }
      }
      "share" -> {
        if (seg1 != null) {
          null
        } else {
          val builder = Uri.parse(SHARE_ORIGIN).buildUpon().path("/share")
          if (!queryRaw.isNullOrEmpty()) {
            val parsedQuery = Uri.parse("$SHARE_ORIGIN/?$queryRaw")
            val shareUrl = sanitizeShareUrlParam(parsedQuery.getQueryParameter("url"))
            val text = sanitizeShareField(parsedQuery.getQueryParameter("text"), MAX_TEXT_CHARS)
            val title = sanitizeShareField(parsedQuery.getQueryParameter("title"), MAX_TITLE_CHARS)
            if (shareUrl != null) builder.appendQueryParameter("url", shareUrl)
            if (text != null) builder.appendQueryParameter("text", text)
            if (title != null) builder.appendQueryParameter("title", title)
          }
          builder.build().toString()
        }
      }
      "write" -> if (seg1 == null && queryRaw == null) "$SHARE_ORIGIN/write" else null
      "notifications" -> if (seg1 == null && queryRaw == null) "$SHARE_ORIGIN/notifications" else null
      "settings" -> if (seg1 == null && queryRaw == null) "$SHARE_ORIGIN/settings" else null
      "auth" -> {
        if (seg1 == null || !seg1.equals("callback", ignoreCase = true) || queryRaw.isNullOrEmpty()) {
          null
        } else {
          val parsedQuery = Uri.parse("$SHARE_ORIGIN/?$queryRaw")
          val names = parsedQuery.queryParameterNames
          val code = parsedQuery.getQueryParameter("code")
          if (names.size == 1 && names.contains("code") && parsedQuery.getQueryParameters("code").size == 1 && code != null && SAFE_OAUTH_CODE_RE.matches(code)) {
            "$SHARE_ORIGIN/auth/app-exchange?code=$code"
          } else {
            null
          }
        }
      }
      else -> null
    }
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
    return { source: kotlinSource, changed: false, packageName };
  }
  return { source: generated, changed: true, packageName };
}

export function patchProguardRules(existingContent, packageName) {
  const pkg = String(packageName || '').trim().replace(/`/g, '');
  if (!pkg) {
    throw new Error('Package name is required for proguard-rules.pro');
  }
  const block = [
    ANDROID_PROGUARD_MARKER,
    `-keep class ${pkg}.MainActivity {`,
    '  public java.lang.String installCachedUpdateApk();',
    '  public void applySystemBarTheme(boolean);',
    '  public boolean openExternalUrl(java.lang.String);',
    '}',
  ].join('\n');

  const source = typeof existingContent === 'string' ? existingContent : '';
  const blockRe = /# touched-android-proguard:v\d+\n-keep class [^\n]+MainActivity \{[\s\S]*?\n\}/;
  let updated;
  if (blockRe.test(source)) {
    updated = source.replace(blockRe, () => block);
  } else {
    const trimmed = source.trimEnd();
    updated = trimmed ? `${trimmed}\n\n${block}\n` : `${block}\n`;
  }
  return { content: updated, changed: updated !== source };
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
  const androidAppDir = join(projectRoot, 'src-tauri', 'gen', 'android', 'app');
  const androidMainDir = join(androidAppDir, 'src', 'main');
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

  const filePathsDir = join(androidMainDir, 'res', 'xml');
  const filePathsPath = join(filePathsDir, 'touched_file_paths.xml');
  mkdirSync(filePathsDir, { recursive: true });
  const existingFilePaths = existsSync(filePathsPath) ? readFileSync(filePathsPath, 'utf8') : null;
  const filePathsChanged = existingFilePaths !== TOUCHED_FILE_PATHS_XML;
  if (filePathsChanged) {
    writeFileSync(filePathsPath, TOUCHED_FILE_PATHS_XML, 'utf8');
  }

  const proguardPath = join(androidAppDir, 'proguard-rules.pro');
  const existingProguard = existsSync(proguardPath) ? readFileSync(proguardPath, 'utf8') : '';
  const proguardResult = patchProguardRules(existingProguard, activityResult.packageName);
  if (proguardResult.changed) {
    writeFileSync(proguardPath, proguardResult.content, 'utf8');
  }

  return {
    manifestPath,
    manifestChanged: manifestResult.changed,
    mainActivityPath,
    mainActivityChanged: activityResult.changed,
    filePathsPath,
    filePathsChanged,
    proguardPath,
    proguardChanged: proguardResult.changed,
  };
}

const isDirectCli =
  process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (isDirectCli) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const projectRoot = resolve(process.argv[2] || resolve(scriptDir, '..'));
  const result = configureAndroidShare({ projectRoot });
  console.log(
    `[configure-android-share] manifest=${result.manifestChanged ? 'patched' : 'unchanged'} (${result.manifestPath}), mainActivity=${result.mainActivityChanged ? 'patched' : 'unchanged'} (${result.mainActivityPath}), filePaths=${result.filePathsChanged ? 'written' : 'unchanged'} (${result.filePathsPath}), proguard=${result.proguardChanged ? 'patched' : 'unchanged'} (${result.proguardPath})`,
  );
}
