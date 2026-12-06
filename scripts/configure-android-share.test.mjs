import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  ANDROID_PROGUARD_MARKER,
  ANDROID_SHARE_MARKER,
  TOUCHED_FILE_PATHS_XML,
  configureAndroidShare,
  patchAndroidManifest,
  patchMainActivity,
  patchProguardRules,
} from './configure-android-share.mjs';

const SAMPLE_TAURI_MANIFEST = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <application
        android:icon="@mipmap/ic_launcher"
        android:label="@string/app_name">
        <activity
            android:configChanges="orientation|keyboardHidden|keyboard|screenSize|locale|smallestScreenSize|screenLayout|uiMode"
            android:launchMode="standard"
            android:label="@string/main_activity_title"
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
`;

const SAMPLE_TAURI_ACTIVITY = `package page.touched.app

import android.os.Bundle
import androidx.activity.enableEdgeToEdge

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
  }
}
`;

test('patchAndroidManifest enforces singleTask and injects ACTION_SEND + touched:// ACTION_VIEW idempotently', () => {
  const first = patchAndroidManifest(SAMPLE_TAURI_MANIFEST);
  assert.equal(first.changed, true);
  assert.match(first.xml, /android:launchMode="singleTask"/);
  assert.doesNotMatch(first.xml, /android:launchMode="standard"/);
  assert.match(first.xml, /<action android:name="android\.intent\.action\.SEND" \/>/);
  assert.match(first.xml, /<category android:name="android\.intent\.category\.DEFAULT" \/>/);
  assert.match(first.xml, /<data android:mimeType="text\/plain" \/>/);
  assert.match(first.xml, /<action android:name="android\.intent\.action\.VIEW" \/>/);
  assert.match(first.xml, /<category android:name="android\.intent\.category\.BROWSABLE" \/>/);
  assert.match(first.xml, /<data android:scheme="touched" \/>/);
  assert.match(first.xml, /<uses-permission android:name="android\.permission\.REQUEST_INSTALL_PACKAGES" \/>/);
  assert.match(first.xml, /android:name="androidx\.core\.content\.FileProvider"/);
  assert.match(first.xml, /android:authorities="\$\{applicationId\}\.fileprovider"/);
  assert.match(first.xml, /android:exported="false"/);
  assert.match(first.xml, /android:grantUriPermissions="true"/);
  assert.match(first.xml, /android:resource="@xml\/touched_file_paths"/);
  assert.equal((first.xml.match(/androidx\.core\.content\.FileProvider/g) || []).length, 1);
  assert.match(first.xml, /<queries>[\s\S]*?<action android:name="android\.intent\.action\.VIEW" \/>[\s\S]*?<data android:scheme="https" \/>[\s\S]*?<\/queries>/);
  assert.match(first.xml, /<queries>[\s\S]*?<data android:scheme="http" \/>[\s\S]*?<\/queries>/);
  assert.equal((first.xml.match(/<queries>/g) || []).length, 1);

  const second = patchAndroidManifest(first.xml);
  assert.equal(second.changed, false);
  assert.equal(second.xml, first.xml);

  // Replaces Tauri's default FileProvider (@xml/file_paths) without creating a duplicate <provider>
  const withDefaultProvider = SAMPLE_TAURI_MANIFEST.replace(
    '    </application>',
    `        <provider
          android:name="androidx.core.content.FileProvider"
          android:authorities="\${applicationId}.fileprovider"
          android:exported="false"
          android:grantUriPermissions="true">
          <meta-data
            android:name="android.support.FILE_PROVIDER_PATHS"
            android:resource="@xml/file_paths" />
        </provider>
    </application>`,
  );
  const replaced = patchAndroidManifest(withDefaultProvider);
  assert.equal(replaced.changed, true);
  assert.equal((replaced.xml.match(/androidx\.core\.content\.FileProvider/g) || []).length, 1);
  assert.match(replaced.xml, /android:resource="@xml\/touched_file_paths"/);
  assert.doesNotMatch(replaced.xml, /android:resource="@xml\/file_paths"/);
  assert.equal(patchAndroidManifest(replaced.xml).changed, false);

  // Upgrades a legacy manifest that already has ACTION_SEND but lacks touched:// ACTION_VIEW
  const sendOnlyManifest = first.xml.replace(
    /\n\s*<intent-filter>\s*<action android:name="android\.intent\.action\.VIEW"[\s\S]*?<\/intent-filter>/,
    '',
  );
  const upgradedManifest = patchAndroidManifest(sendOnlyManifest);
  assert.equal(upgradedManifest.changed, true);
  assert.match(upgradedManifest.xml, /<data android:scheme="touched" \/>/);
  assert.equal((upgradedManifest.xml.match(/android\.intent\.action\.SEND/g) || []).length, 1);
  assert.equal((upgradedManifest.xml.match(/android:scheme="touched"/g) || []).length, 1);

  const noLaunchMode = SAMPLE_TAURI_MANIFEST.replace(/\s*android:launchMode="standard"/, '');
  const patchedNoLaunch = patchAndroidManifest(noLaunchMode);
  assert.equal(patchedNoLaunch.changed, true);
  assert.match(patchedNoLaunch.xml, /android:launchMode="singleTask"/);
  assert.match(patchedNoLaunch.xml, /android\.intent\.action\.SEND/);
  assert.match(patchedNoLaunch.xml, /android:scheme="touched"/);

  assert.throws(
    () => patchAndroidManifest('<manifest><application></application></manifest>'),
    /MainActivity/,
  );
});

test('patchMainActivity injects ACTION_SEND, Back navigation, and allowlisted touched:// ACTION_VIEW routing idempotently', () => {
  const first = patchMainActivity(SAMPLE_TAURI_ACTIVITY);
  assert.equal(first.changed, true);
  assert.ok(first.source.includes(ANDROID_SHARE_MARKER));
  assert.ok(first.source.includes('package page.touched.app'));
  assert.ok(first.source.includes('enableEdgeToEdge()'));
  assert.ok(first.source.includes('import androidx.activity.OnBackPressedCallback'));
  assert.ok(first.source.includes('onBackPressedDispatcher.addCallback('));
  assert.ok(first.source.includes('object : OnBackPressedCallback(true)'));
  assert.ok(first.source.includes('override fun handleOnBackPressed()'));
  assert.ok(first.source.includes('webView.canGoBack()'));
  assert.ok(first.source.includes('webView.goBack()'));
  assert.ok(first.source.includes('isEnabled = false'));
  assert.ok(first.source.includes('onBackPressedDispatcher.onBackPressed()'));
  assert.ok(first.source.includes('isEnabled = true'));
  assert.ok(first.source.includes('override fun onCreate(savedInstanceState: Bundle?)'));
  assert.ok(first.source.includes('override fun onNewIntent(intent: Intent)'));
  assert.ok(first.source.includes('override fun onWebViewCreate(webView: WebView)'));
  assert.ok(first.source.includes('Intent.ACTION_SEND'));
  assert.ok(first.source.includes('Intent.ACTION_VIEW'));
  assert.ok(first.source.includes('resolveDeepLinkUrl('));
  assert.ok(first.source.includes('SAFE_WORK_ID_RE = Regex("^[A-Za-z0-9_-]{1,64}$")'));
  assert.ok(first.source.includes('SAFE_HANDLE_RE = Regex("^[A-Za-z0-9_-]{1,40}$")'));
  assert.ok(first.source.includes('SAFE_OAUTH_CODE_RE = Regex("^[A-Za-z0-9_-]{32,128}$")'));
  assert.ok(first.source.includes('routeRaw.contains("..")'));
  assert.ok(first.source.includes("trimmed.contains('\\\\')"));
  assert.ok(first.source.includes('"works", "work" ->'));
  assert.ok(first.source.includes('"search" ->'));
  assert.ok(first.source.includes('"share" ->'));
  assert.ok(first.source.includes('"write" ->'));
  assert.ok(first.source.includes('"notifications" ->'));
  assert.ok(first.source.includes('"settings" ->'));
  assert.ok(first.source.includes('"auth" ->'));
  assert.ok(first.source.includes('!seg1.equals("callback", ignoreCase = true)'));
  assert.ok(first.source.includes('names.size == 1 && names.contains("code")'));
  assert.ok(first.source.includes('parsedQuery.getQueryParameters("code").size == 1'));
  assert.ok(first.source.includes('SAFE_OAUTH_CODE_RE.matches(code)'));
  assert.ok(first.source.includes('"$SHARE_ORIGIN/auth/app-exchange?code=$code"'));
  assert.ok(first.source.includes('Intent.EXTRA_TEXT'));
  assert.ok(first.source.includes('Intent.EXTRA_SUBJECT'));
  assert.ok(first.source.includes('private const val SHARE_ORIGIN = "https://touched.page"'));
  assert.ok(first.source.includes('appendQueryParameter("title", title)'));
  assert.ok(first.source.includes('appendQueryParameter("text", text)'));
  assert.ok(first.source.includes('MAX_TEXT_CHARS = 2048'));
  assert.ok(first.source.includes('import androidx.core.content.FileProvider'));
  assert.ok(first.source.includes('import android.provider.Settings'));
  assert.ok(first.source.includes('fun installCachedUpdateApk(): String'));
  assert.ok(first.source.includes('File(File(cacheDir, "updates"), "touched-update.apk")'));
  assert.ok(first.source.includes('packageManager.canRequestPackageInstalls()'));
  assert.ok(first.source.includes('Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES'));
  assert.ok(first.source.includes('Uri.parse("package:$packageName")'));
  assert.ok(first.source.includes('val authority = "$packageName.fileprovider"'));
  assert.ok(first.source.includes('FileProvider.getUriForFile(this, authority, apkFile)'));
  assert.ok(first.source.includes('"application/vnd.android.package-archive"'));
  assert.ok(first.source.includes('Intent.FLAG_GRANT_READ_URI_PERMISSION'));
  assert.ok(first.source.includes('import android.content.res.Configuration'));
  assert.ok(first.source.includes('import androidx.core.view.WindowCompat'));
  assert.ok(first.source.includes('Configuration.UI_MODE_NIGHT_MASK'));
  assert.ok(first.source.includes('Configuration.UI_MODE_NIGHT_YES'));
  assert.ok(first.source.includes('fun applySystemBarTheme(isLight: Boolean)'));
  assert.ok(first.source.includes('WindowCompat.getInsetsController(window, window.decorView)'));
  assert.ok(first.source.includes('controller.isAppearanceLightStatusBars = isLight'));
  assert.ok(first.source.includes('controller.isAppearanceLightNavigationBars = isLight'));
  assert.ok(first.source.includes('fun openExternalUrl(rawUrl: String): Boolean'));
  assert.ok(first.source.includes('Intent.CATEGORY_BROWSABLE'));
  assert.ok(first.source.includes('Intent.FLAG_ACTIVITY_NEW_TASK'));
  assert.ok(first.source.includes('catch (_: Throwable)'));

  const second = patchMainActivity(first.source);
  assert.equal(second.changed, false);
  assert.equal(second.source, first.source);

  // Upgrades legacy v1..v4 patched MainActivity cleanly to v5
  for (const legacyMarker of [
    '// touched-android-share-target:v1',
    '// touched-android-share-target:v2',
    '// touched-android-share-target:v3',
    '// touched-android-share-target:v4',
  ]) {
    const legacy = first.source.replace(ANDROID_SHARE_MARKER, legacyMarker);
    const upgraded = patchMainActivity(legacy);
    assert.equal(upgraded.changed, true);
    assert.ok(upgraded.source.includes(ANDROID_SHARE_MARKER));
    assert.ok(upgraded.source.includes('OnBackPressedCallback'));
    assert.ok(upgraded.source.includes('Intent.ACTION_VIEW'));
    assert.ok(upgraded.source.includes('installCachedUpdateApk'));
    assert.ok(upgraded.source.includes('applySystemBarTheme'));
    assert.ok(upgraded.source.includes('openExternalUrl'));
  }

  const pg1 = patchProguardRules('# existing rules\n', 'page.touched.app');
  assert.equal(pg1.changed, true);
  assert.ok(pg1.content.includes(ANDROID_PROGUARD_MARKER));
  assert.ok(pg1.content.includes('-keep class page.touched.app.MainActivity'));
  assert.ok(pg1.content.includes('public void applySystemBarTheme(boolean);'));
  assert.ok(pg1.content.includes('public boolean openExternalUrl(java.lang.String);'));
  assert.ok(pg1.content.includes('public java.lang.String installCachedUpdateApk();'));
  assert.equal(patchProguardRules(pg1.content, 'page.touched.app').changed, false);
});

test('configureAndroidShare patches generated Android tree and is idempotent', () => {
  const tmpRoot = mkdtempSync(join(tmpdir(), 'touched-android-share-'));
  try {
    const mainDir = join(tmpRoot, 'src-tauri', 'gen', 'android', 'app', 'src', 'main');
    const pkgDir = join(mainDir, 'java', 'page', 'touched', 'app');
    mkdirSync(pkgDir, { recursive: true });
    writeFileSync(join(mainDir, 'AndroidManifest.xml'), SAMPLE_TAURI_MANIFEST, 'utf8');
    writeFileSync(join(pkgDir, 'MainActivity.kt'), SAMPLE_TAURI_ACTIVITY, 'utf8');

    const r1 = configureAndroidShare({ projectRoot: tmpRoot });
    assert.equal(r1.manifestChanged, true);
    assert.equal(r1.mainActivityChanged, true);
    assert.equal(r1.filePathsChanged, true);
    assert.equal(r1.proguardChanged, true);
    const manifestAfter = readFileSync(r1.manifestPath, 'utf8');
    assert.ok(manifestAfter.includes('android.intent.action.SEND'));
    assert.ok(manifestAfter.includes('android.intent.action.VIEW'));
    assert.ok(manifestAfter.includes('android:scheme="touched"'));
    assert.ok(manifestAfter.includes('<queries>'));
    assert.ok(manifestAfter.includes('android:scheme="https"'));
    assert.ok(manifestAfter.includes('android.permission.REQUEST_INSTALL_PACKAGES'));
    assert.ok(manifestAfter.includes('android:resource="@xml/touched_file_paths"'));
    assert.ok(readFileSync(r1.mainActivityPath, 'utf8').includes(ANDROID_SHARE_MARKER));
    const proguardAfter = readFileSync(r1.proguardPath, 'utf8');
    assert.ok(proguardAfter.includes(ANDROID_PROGUARD_MARKER));
    assert.ok(proguardAfter.includes('public boolean openExternalUrl(java.lang.String);'));
    const filePathsXml = readFileSync(r1.filePathsPath, 'utf8');
    assert.equal(filePathsXml, TOUCHED_FILE_PATHS_XML);
    assert.ok(filePathsXml.includes('<cache-path name="updates" path="updates/" />'));

    const r2 = configureAndroidShare({ projectRoot: tmpRoot });
    assert.equal(r2.manifestChanged, false);
    assert.equal(r2.mainActivityChanged, false);
    assert.equal(r2.filePathsChanged, false);
    assert.equal(r2.proguardChanged, false);
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});
