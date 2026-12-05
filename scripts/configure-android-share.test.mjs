import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  ANDROID_SHARE_MARKER,
  configureAndroidShare,
  patchAndroidManifest,
  patchMainActivity,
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

test('patchAndroidManifest enforces singleTask and injects ACTION_SEND idempotently', () => {
  const first = patchAndroidManifest(SAMPLE_TAURI_MANIFEST);
  assert.equal(first.changed, true);
  assert.match(first.xml, /android:launchMode="singleTask"/);
  assert.doesNotMatch(first.xml, /android:launchMode="standard"/);
  assert.match(first.xml, /<action android:name="android\.intent\.action\.SEND" \/>/);
  assert.match(first.xml, /<category android:name="android\.intent\.category\.DEFAULT" \/>/);
  assert.match(first.xml, /<data android:mimeType="text\/plain" \/>/);

  const second = patchAndroidManifest(first.xml);
  assert.equal(second.changed, false);
  assert.equal(second.xml, first.xml);

  const noLaunchMode = SAMPLE_TAURI_MANIFEST.replace(/\s*android:launchMode="standard"/, '');
  const patchedNoLaunch = patchAndroidManifest(noLaunchMode);
  assert.equal(patchedNoLaunch.changed, true);
  assert.match(patchedNoLaunch.xml, /android:launchMode="singleTask"/);
  assert.match(patchedNoLaunch.xml, /android\.intent\.action\.SEND/);

  assert.throws(
    () => patchAndroidManifest('<manifest><application></application></manifest>'),
    /MainActivity/,
  );
});

test('patchMainActivity injects ACTION_SEND routing and Android back-gesture WebView history navigation idempotently', () => {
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
  assert.ok(first.source.includes('Intent.EXTRA_TEXT'));
  assert.ok(first.source.includes('Intent.EXTRA_SUBJECT'));
  assert.ok(first.source.includes('private const val SHARE_ORIGIN = "https://touched.page"'));
  assert.ok(first.source.includes('appendQueryParameter("title", title)'));
  assert.ok(first.source.includes('appendQueryParameter("text", text)'));
  assert.ok(first.source.includes('MAX_TEXT_CHARS = 2048'));

  const second = patchMainActivity(first.source);
  assert.equal(second.changed, false);
  assert.equal(second.source, first.source);

  // Upgrades a legacy v1 patched MainActivity cleanly to v2 with OnBackPressedCallback
  const legacyV1 = first.source.replace(ANDROID_SHARE_MARKER, '// touched-android-share-target:v1');
  const upgraded = patchMainActivity(legacyV1);
  assert.equal(upgraded.changed, true);
  assert.ok(upgraded.source.includes(ANDROID_SHARE_MARKER));
  assert.ok(upgraded.source.includes('OnBackPressedCallback'));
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
    assert.ok(readFileSync(r1.manifestPath, 'utf8').includes('android.intent.action.SEND'));
    assert.ok(readFileSync(r1.mainActivityPath, 'utf8').includes(ANDROID_SHARE_MARKER));

    const r2 = configureAndroidShare({ projectRoot: tmpRoot });
    assert.equal(r2.manifestChanged, false);
    assert.equal(r2.mainActivityChanged, false);
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});
