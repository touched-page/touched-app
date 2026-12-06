mod app_state;
#[cfg(desktop)]
mod shortcuts;
#[cfg(desktop)]
mod tray;

#[cfg(not(target_os = "ios"))]
use std::io::Write;
use tauri::Manager;
use tauri_plugin_dialog::{DialogExt, FilePath};
#[cfg(not(target_os = "ios"))]
use tauri_plugin_fs::{FsExt, OpenOptions};
use tauri_plugin_notification::{NotificationExt, PermissionState};
#[cfg(not(target_os = "android"))]
use tauri_plugin_opener::OpenerExt;
#[cfg(desktop)]
use tauri_plugin_updater::UpdaterExt;
#[cfg(target_os = "android")]
use touched_app_bridge::android_updater::download_and_verify_android_apk;
#[cfg(target_os = "android")]
use touched_app_bridge::navigation::NativeTheme;
#[cfg(target_os = "ios")]
use touched_app_bridge::poster_save::create_unique_scratch_poster_file;
#[cfg(not(target_os = "ios"))]
use touched_app_bridge::poster_save::write_poster_png_to_path;
#[cfg(desktop)]
use touched_app_bridge::deep_link::extract_first_deep_link_arg;
#[cfg(desktop)]
use touched_app_bridge::game_launch::{build_launcher_uri, resolve_verified_launch_uri};
#[cfg(desktop)]
use touched_app_bridge::game_scanners::{
    scan_local_game_libraries as scan_local_game_libraries_core, to_installed_game_keys,
};
#[cfg(desktop)]
use touched_app_bridge::app_oauth::{
    await_loopback_oauth_code, bind_loopback_oauth_listener, build_app_oauth_exchange_url,
    LOOPBACK_OAUTH_TIMEOUT_SECS,
};
#[cfg(desktop)]
use touched_app_bridge::steam_scanner::scan_local_steam_library as scan_local_steam_library_core;
#[cfg(any(desktop, target_os = "ios"))]
use touched_app_bridge::deep_link::resolve_deep_link_url;
use touched_app_bridge::{
    app_oauth::{build_app_oauth_start_url, resolve_trusted_oauth_origin},
    game_launch::InstalledGameKey,
    game_scanners::LocalGamesScanResult,
    generate_bridge_nonce,
    image_bridge::fetch_image_data_url as fetch_image_data_url_core,
    navigation::{
        classify_webview_navigation_for_origin, current_window_chrome, parse_native_theme,
        validate_external_browser_url, NavigationDecision, TOUCHED_ORIGIN,
    },
    node_config::{
        is_local_tauri_origin, probe_node_health as probe_node_health_core, validate_node_origin,
        NodeHealthResult,
    },
    notification::{
        validate_notification_payload_for_origin, validate_notification_url_for_origin,
    },
    offline_snapshot::{OfflineSnapshotMeta, OfflineSnapshotV1},
    poster_save::{decode_and_validate_poster_png, sanitize_poster_filename},
    ssrf::{is_trusted_touched_origin, trusted_touched_origin, TRUSTED_TOUCHED_ORIGINS},
    steam_scanner::SteamScanResult,
    text_bridge::{fetch_public_text as fetch_public_text_core, PublicTextOptions},
    update_check::{check_app_update as check_app_update_core, AppInfo, UpdateCheckResult},
    verify_bridge_nonce,
};

use app_state::{local_offline_reader_url, AppPrefsState};

struct BridgeNonceState(String);
struct PendingOAuthLoopback(std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>);

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicTextPayload {
    status: u16,
    final_url: String,
    content_type: String,
    body: String,
}

fn verify_trusted_bridge_origin<R: tauri::Runtime>(
    webview: &tauri::Webview<R>,
    nonce_state: &BridgeNonceState,
    bridge_nonce: &str,
) -> Result<&'static str, String> {
    if !verify_bridge_nonce(&nonce_state.0, bridge_nonce) {
        return Err("invalid_bridge_nonce".to_string());
    }
    let current_url = webview.url().map_err(|_| "untrusted_origin".to_string())?;
    trusted_touched_origin(current_url.as_str()).ok_or_else(|| "untrusted_origin".to_string())
}

fn verify_trusted_bridge_call<R: tauri::Runtime>(
    webview: &tauri::Webview<R>,
    nonce_state: &BridgeNonceState,
    bridge_nonce: &str,
) -> Result<(), String> {
    verify_trusted_bridge_origin(webview, nonce_state, bridge_nonce).map(|_| ())
}

fn verify_local_offline_call<R: tauri::Runtime>(
    webview: &tauri::Webview<R>,
    nonce_state: &BridgeNonceState,
    bridge_nonce: &str,
) -> Result<(), String> {
    if !verify_bridge_nonce(&nonce_state.0, bridge_nonce) {
        return Err("invalid_bridge_nonce".to_string());
    }
    let current_url = webview.url().map_err(|_| "untrusted_origin".to_string())?;
    if !is_local_tauri_origin(current_url.as_str()) {
        return Err("untrusted_origin".to_string());
    }
    Ok(())
}

fn verify_touched_or_local_call<R: tauri::Runtime>(
    webview: &tauri::Webview<R>,
    nonce_state: &BridgeNonceState,
    bridge_nonce: &str,
) -> Result<(), String> {
    if !verify_bridge_nonce(&nonce_state.0, bridge_nonce) {
        return Err("invalid_bridge_nonce".to_string());
    }
    let current_url = webview.url().map_err(|_| "untrusted_origin".to_string())?;
    let raw = current_url.as_str();
    if !is_trusted_touched_origin(raw) && !is_local_tauri_origin(raw) {
        return Err("untrusted_origin".to_string());
    }
    Ok(())
}

fn permission_state_label(state: PermissionState) -> &'static str {
    match state {
        PermissionState::Granted => "granted",
        PermissionState::Denied => "denied",
        PermissionState::Prompt | PermissionState::PromptWithRationale => "prompt",
    }
}

fn build_bridge_init_script(nonce: &str) -> String {
    let nonce_json = serde_json::to_string(nonce).expect("valid nonce string");
    let is_desktop_js = if cfg!(desktop) { "true" } else { "false" };
    let window_chrome_json =
        serde_json::to_string(current_window_chrome().as_str()).expect("valid window chrome");
    let trusted_origin_expr = TRUSTED_TOUCHED_ORIGINS
        .iter()
        .map(|origin| {
            format!(
                "o === {}",
                serde_json::to_string(origin).expect("valid trusted origin string")
            )
        })
        .collect::<Vec<_>>()
        .join(" || ");
    let local_desktop_window_cmds = if cfg!(desktop) {
        "      window_start_dragging: true,\n      window_minimize: true,\n      window_toggle_maximize: true,\n      window_is_maximized: true,\n      window_close: true,\n"
    } else {
        ""
    };
    let local_desktop_window_methods = if cfg!(desktop) {
        r#"        windowStartDragging: function () {
          return localInvoke('window_start_dragging', {});
        },
        windowMinimize: function () {
          return localInvoke('window_minimize', {});
        },
        windowToggleMaximize: function () {
          return localInvoke('window_toggle_maximize', {});
        },
        windowIsMaximized: function () {
          return localInvoke('window_is_maximized', {});
        },
        windowClose: function () {
          return localInvoke('window_close', {});
        },
"#
    } else {
        ""
    };
    let desktop_allowed_cmds = if cfg!(desktop) {
        "    get_minimize_to_tray: true,\n    set_minimize_to_tray: true,\n    get_quick_add_shortcut: true,\n    set_quick_add_shortcut: true,\n    scan_local_steam_library: true,\n    scan_local_game_libraries: true,\n    pick_steam_library_folder: true,\n    get_installed_game_keys: true,\n    launch_local_game: true,\n    install_desktop_update: true,\n    window_start_dragging: true,\n    window_minimize: true,\n    window_toggle_maximize: true,\n    window_is_maximized: true,\n    window_close: true,\n"
    } else {
        ""
    };
    let android_allowed_cmds = if cfg!(target_os = "android") {
        "    install_android_update: true,\n"
    } else {
        ""
    };
    let desktop_bridge_methods = if cfg!(desktop) {
        r#"      getMinimizeToTray: function () {
        return bridgeInvoke('get_minimize_to_tray', {});
      },
      setMinimizeToTray: function (enabled) {
        return bridgeInvoke('set_minimize_to_tray', { enabled: Boolean(enabled) });
      },
      getQuickAddShortcut: function () {
        return bridgeInvoke('get_quick_add_shortcut', {});
      },
      setQuickAddShortcut: function (enabled) {
        return bridgeInvoke('set_quick_add_shortcut', { enabled: Boolean(enabled) });
      },
      scanLocalSteamLibrary: function (customDir) {
        return bridgeInvoke('scan_local_steam_library', {
          customDir: customDir == null || String(customDir).trim() === '' ? null : String(customDir),
        });
      },
      scanLocalGameLibraries: function (customDir) {
        return bridgeInvoke('scan_local_game_libraries', {
          customDir: customDir == null || String(customDir).trim() === '' ? null : String(customDir),
        });
      },
      pickSteamLibraryFolder: function () {
        return bridgeInvoke('pick_steam_library_folder', {});
      },
      getInstalledGameKeys: function () {
        return bridgeInvoke('get_installed_game_keys', {});
      },
      launchLocalGame: function (store, launchId) {
        return bridgeInvoke('launch_local_game', {
          store: String(store || ''),
          launchId: String(launchId || ''),
        });
      },
      installDesktopUpdate: function () {
        return bridgeInvoke('install_desktop_update', {});
      },
      windowStartDragging: function () {
        return bridgeInvoke('window_start_dragging', {});
      },
      windowMinimize: function () {
        return bridgeInvoke('window_minimize', {});
      },
      windowToggleMaximize: function () {
        return bridgeInvoke('window_toggle_maximize', {});
      },
      windowIsMaximized: function () {
        return bridgeInvoke('window_is_maximized', {});
      },
      windowClose: function () {
        return bridgeInvoke('window_close', {});
      },
"#
    } else {
        ""
    };
    let android_bridge_methods = if cfg!(target_os = "android") {
        r#"      installAndroidUpdate: function (apkUrl, expectedSha256) {
        return bridgeInvoke('install_android_update', {
          apkUrl: String(apkUrl || ''),
          expectedSha256: String(expectedSha256 || ''),
        });
      },
"#
    } else {
        ""
    };
    let mobile_blank_link_hook = if cfg!(desktop) {
        ""
    } else {
        r#"
(function () {
  if (window.top !== window.self || window.parent !== window.self) return;
  window.addEventListener('click', function (ev) {
    if (ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    var path = typeof ev.composedPath === 'function' ? ev.composedPath() : [];
    var link = null;
    for (var i = 0; i < path.length; i++) {
      var node = path[i];
      if (node && node.nodeType === 1 && String(node.nodeName || '').toUpperCase() === 'A') {
        link = node;
        break;
      }
    }
    if (!link && ev.target && typeof ev.target.closest === 'function') {
      link = ev.target.closest('a[href]');
    }
    if (!link || !link.href || link.target !== '_blank') return;
    try {
      var parsed = new URL(link.href, window.location.href);
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return;
      ev.preventDefault();
      window.location.assign(parsed.href);
    } catch (err) {
      console.warn('[touched] External link route skipped:', err);
    }
  });
})();
"#
    };

    format!(
        r#"{mobile_blank_link_hook}
(function () {{
  if (window.top !== window.self || window.parent !== window.self) return;
  if (window.__TOUCHED_TAURI_BRIDGE__ || window.__TAURI__) return;
  var internals = window.__TAURI_INTERNALS__;
  if (!internals || typeof internals.invoke !== 'function') return;
  var rawInvoke = internals.invoke.bind(internals);
  var bridgeNonce = {nonce_json};
  var origin = window.location.origin;

  var isLocalOrigin =
    origin === 'tauri://localhost' ||
    origin === 'http://tauri.localhost' ||
    origin === 'https://tauri.localhost';

  if (isLocalOrigin) {{
    var localCommands = Object.freeze({{
      get_active_node: true,
      set_active_node: true,
      probe_node_health: true,
      get_offline_snapshot: true,
      open_active_node: true,
      get_native_theme: true,
{local_desktop_window_cmds}    }});

    function localInvoke(cmd, payload) {{
      if (window.top !== window.self || window.parent !== window.self) {{
        return Promise.reject(new Error('untrusted_frame'));
      }}
      var cur = window.location.origin;
      if (cur !== 'tauri://localhost' && cur !== 'http://tauri.localhost' && cur !== 'https://tauri.localhost') {{
        return Promise.reject(new Error('untrusted_origin'));
      }}
      if (!Object.prototype.hasOwnProperty.call(localCommands, cmd)) {{
        return Promise.reject(new Error('command_not_allowed'));
      }}
      var args = Object.create(null);
      if (payload && typeof payload === 'object') {{
        for (var k in payload) {{
          if (Object.prototype.hasOwnProperty.call(payload, k) && k !== 'bridgeNonce') {{
            args[k] = payload[k];
          }}
        }}
      }}
      args.bridgeNonce = bridgeNonce;
      return rawInvoke(cmd, args);
    }}

    Object.defineProperty(window, '__TAURI__', {{
      value: Object.freeze({{
        core: Object.freeze({{
          invoke: localInvoke,
        }}),
      }}),
      enumerable: false,
      configurable: false,
      writable: false,
    }});

    Object.defineProperty(window, '__TOUCHED_TAURI_BRIDGE__', {{
      value: Object.freeze({{
        platform: 'tauri',
        isDesktop: {is_desktop_js},
        windowChrome: {window_chrome_json},
{local_desktop_window_methods}      }}),
      enumerable: false,
      configurable: false,
      writable: false,
    }});
    return;
  }}

  function isTrustedOrigin(o) {{
    return {trusted_origin_expr};
  }}

  if (!isTrustedOrigin(origin)) return;

  var allowedCommands = Object.freeze({{
    fetch_image_data_url: true,
    fetch_public_text: true,
    save_poster_png: true,
    get_notification_permission: true,
    request_notification_permission: true,
    send_native_notification: true,
    set_native_theme: true,
    get_active_node: true,
    set_active_node: true,
    probe_node_health: true,
    save_offline_snapshot: true,
    get_offline_snapshot_meta: true,
    open_offline_reader: true,
    get_app_info: true,
    check_app_update: true,
    start_app_oauth: true,
{desktop_allowed_cmds}{android_allowed_cmds}  }});

  function bridgeInvoke(cmd, payload) {{
    if (window.top !== window.self || window.parent !== window.self) {{
      return Promise.reject(new Error('untrusted_frame'));
    }}
    if (!isTrustedOrigin(window.location.origin)) {{
      return Promise.reject(new Error('untrusted_origin'));
    }}
    if (!Object.prototype.hasOwnProperty.call(allowedCommands, cmd)) {{
      return Promise.reject(new Error('command_not_allowed'));
    }}
    var args = Object.create(null);
    if (payload && typeof payload === 'object') {{
      for (var k in payload) {{
        if (Object.prototype.hasOwnProperty.call(payload, k) && k !== 'bridgeNonce') {{
          args[k] = payload[k];
        }}
      }}
    }}
    args.bridgeNonce = bridgeNonce;
    return rawInvoke(cmd, args);
  }}

  Object.defineProperty(window, '__TAURI__', {{
    value: Object.freeze({{
      core: Object.freeze({{
        invoke: bridgeInvoke,
      }}),
    }}),
    enumerable: false,
    configurable: false,
    writable: false,
  }});

  Object.defineProperty(window, '__TOUCHED_TAURI_BRIDGE__', {{
    value: Object.freeze({{
      platform: 'tauri',
      isDesktop: {is_desktop_js},
      windowChrome: {window_chrome_json},
      fetchImageDataUrl: function (url) {{
        return bridgeInvoke('fetch_image_data_url', {{ url: String(url || '') }});
      }},
      fetchPublicText: function (url, options) {{
        var opts = options && typeof options === 'object' ? options : {{}};
        var timeoutMs =
          typeof opts.timeoutMs === 'number' && Number.isFinite(opts.timeoutMs) && opts.timeoutMs >= 0
            ? Math.min(Math.trunc(opts.timeoutMs), 600000)
            : null;
        return bridgeInvoke('fetch_public_text', {{
          url: String(url || ''),
          accept: opts.accept == null ? null : String(opts.accept),
          timeoutMs: timeoutMs,
          userAgentProfile: opts.userAgentProfile == null ? null : String(opts.userAgentProfile),
        }});
      }},
      savePosterPng: function (dataBase64, filename) {{
        return bridgeInvoke('save_poster_png', {{
          dataBase64: String(dataBase64 || ''),
          filename: String(filename || 'touched-page-poster.png'),
        }});
      }},
      getNotificationPermission: function () {{
        return bridgeInvoke('get_notification_permission', {{}});
      }},
      requestNotificationPermission: function () {{
        return bridgeInvoke('request_notification_permission', {{}});
      }},
      sendNativeNotification: function (options) {{
        var opts = options && typeof options === 'object' ? options : {{}};
        return bridgeInvoke('send_native_notification', {{
          title: String(opts.title || ''),
          body: String(opts.body || ''),
          url: opts.url == null ? null : String(opts.url),
          id: opts.id == null ? null : String(opts.id),
        }});
      }},
      setNativeTheme: function (theme) {{
        return bridgeInvoke('set_native_theme', {{ theme: String(theme || '') }});
      }},
      getActiveNode: function () {{
        return bridgeInvoke('get_active_node', {{}});
      }},
      setActiveNode: function (origin, navigate) {{
        return bridgeInvoke('set_active_node', {{
          origin: String(origin || ''),
          navigate: Boolean(navigate),
        }});
      }},
      probeNodeHealth: function (origin) {{
        return bridgeInvoke('probe_node_health', {{ origin: String(origin || '') }});
      }},
      saveOfflineSnapshot: function (snapshotJson) {{
        var serialized = typeof snapshotJson === 'string'
          ? snapshotJson
          : JSON.stringify(snapshotJson || {{}});
        return bridgeInvoke('save_offline_snapshot', {{ snapshotJson: serialized }});
      }},
      getOfflineSnapshotMeta: function () {{
        return bridgeInvoke('get_offline_snapshot_meta', {{}});
      }},
      openOfflineReader: function () {{
        return bridgeInvoke('open_offline_reader', {{}});
      }},
      getAppInfo: function () {{
        return bridgeInvoke('get_app_info', {{}});
      }},
      checkAppUpdate: function () {{
        return bridgeInvoke('check_app_update', {{}});
      }},
      startAppOAuth: function (provider, returnTo, inviteCode) {{
        return bridgeInvoke('start_app_oauth', {{
          provider: String(provider || ''),
          returnTo: returnTo == null || String(returnTo).trim() === '' ? null : String(returnTo),
          inviteCode: inviteCode == null || String(inviteCode).trim() === '' ? null : String(inviteCode),
        }});
      }},
{desktop_bridge_methods}{android_bridge_methods}    }}),
    enumerable: false,
    configurable: false,
    writable: false,
  }});
}})();
"#
    )
}

#[tauri::command]
async fn fetch_image_data_url<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    url: String,
) -> Result<String, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;

    fetch_image_data_url_core(&url)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn fetch_public_text<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    url: String,
    accept: Option<String>,
    timeout_ms: Option<u64>,
    user_agent_profile: Option<String>,
) -> Result<PublicTextPayload, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;

    let res = fetch_public_text_core(
        &url,
        PublicTextOptions {
            accept,
            timeout_ms,
            user_agent_profile,
        },
    )
    .await
    .map_err(|err| err.to_string())?;

    Ok(PublicTextPayload {
        status: res.status,
        final_url: res.final_url,
        content_type: res.content_type,
        body: res.body,
    })
}

#[tauri::command]
async fn save_poster_png<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    data_base64: String,
    filename: String,
) -> Result<String, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;

    let png_bytes = decode_and_validate_poster_png(&data_base64).map_err(|err| err.to_string())?;
    let safe_name = sanitize_poster_filename(&filename);

    #[cfg(target_os = "ios")]
    let _ios_scratch = {
        let doc_dir = app
            .path()
            .document_dir()
            .map_err(|err| format!("document_dir_unavailable: {err}"))?;
        create_unique_scratch_poster_file(&doc_dir, &safe_name, &png_bytes)
            .map_err(|err| err.to_string())?
    };

    #[cfg(target_os = "ios")]
    let dialog_file_name = _ios_scratch.file_name.as_str();
    #[cfg(not(target_os = "ios"))]
    let dialog_file_name = safe_name.as_str();

    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("Save Poster")
        .set_file_name(dialog_file_name)
        .add_filter("PNG Image", &["png"])
        .save_file(move |picked| {
            let _ = tx.send(picked);
        });

    let picked = rx.await.map_err(|_| "save_dialog_failed".to_string())?;

    #[cfg(target_os = "ios")]
    {
        return match picked {
            Some(FilePath::Path(path)) => Ok(path.to_string_lossy().into_owned()),
            Some(FilePath::Url(url)) => Ok(url.to_string()),
            None => Err("cancelled".to_string()),
        };
    }

    #[cfg(not(target_os = "ios"))]
    {
        let Some(target) = picked else {
            return Err("cancelled".to_string());
        };
        match target {
            FilePath::Path(path) => write_poster_png_to_path(&path, &png_bytes)
                .map(|p| p.to_string_lossy().into_owned())
                .map_err(|err| err.to_string()),
            FilePath::Url(url) => {
                if url.scheme() == "file" {
                    let path = url
                        .to_file_path()
                        .map_err(|_| "invalid_file_url".to_string())?;
                    write_poster_png_to_path(&path, &png_bytes)
                        .map(|p| p.to_string_lossy().into_owned())
                        .map_err(|err| err.to_string())
                } else {
                    let mut opts = OpenOptions::new();
                    opts.read(false).write(true).truncate(true);
                    let mut file = app
                        .fs()
                        .open(FilePath::Url(url.clone()), opts)
                        .map_err(|err| format!("open_target_failed: {err}"))?;
                    file.write_all(&png_bytes)
                        .map_err(|err| format!("write_target_failed: {err}"))?;
                    file.flush()
                        .map_err(|err| format!("flush_target_failed: {err}"))?;
                    Ok(url.to_string())
                }
            }
        }
    }
}

#[tauri::command]
async fn get_notification_permission<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<String, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    let state = app
        .notification()
        .permission_state()
        .map_err(|err| format!("notification_permission_check_failed: {err}"))?;
    Ok(permission_state_label(state).to_string())
}

#[tauri::command]
async fn request_notification_permission<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<String, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    let state = app
        .notification()
        .request_permission()
        .map_err(|err| format!("notification_permission_request_failed: {err}"))?;
    Ok(permission_state_label(state).to_string())
}

#[tauri::command]
async fn send_native_notification<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    title: String,
    body: String,
    url: Option<String>,
    id: Option<String>,
) -> Result<(), String> {
    let caller_origin = verify_trusted_bridge_origin(&webview, &nonce_state, &bridge_nonce)?;

    let validated = validate_notification_payload_for_origin(
        &title,
        &body,
        url.as_deref(),
        id.as_deref(),
        caller_origin,
    )
    .map_err(|err| err.to_string())?;

    let state = app
        .notification()
        .permission_state()
        .map_err(|err| format!("notification_permission_check_failed: {err}"))?;
    if state != PermissionState::Granted {
        return Err("notification_permission_denied".to_string());
    }

    let mut builder = app
        .notification()
        .builder()
        .title(validated.title)
        .body(validated.body)
        .auto_cancel();

    if let Some(notif_id) = validated.id {
        builder = builder.id(notif_id);
    }
    if let Some(target_url) = validated.url {
        builder = builder.extra("url", target_url);
    }

    builder
        .show()
        .map_err(|err| format!("notification_show_failed: {err}"))
}

#[cfg(target_os = "android")]
fn apply_android_system_bar_theme<R: tauri::Runtime>(
    webview: &tauri::Webview<R>,
    theme: NativeTheme,
) {
    let is_light = matches!(theme, NativeTheme::Light);
    if let Err(err) = webview.with_webview(move |platform_webview| {
        platform_webview
            .jni_handle()
            .exec(move |env, activity, _webview| {
                if activity.is_null() {
                    return;
                }
                if let Err(err) = env.call_method(
                    activity,
                    "applySystemBarTheme",
                    "(Z)V",
                    &[jni::objects::JValue::from(is_light)],
                ) {
                    let _ = env.exception_clear();
                    eprintln!("[touched] Android applySystemBarTheme JNI call failed: {err}");
                }
            });
    }) {
        eprintln!("[touched] Android system bar theme dispatch failed: {err}");
    }
}

#[cfg(target_os = "android")]
fn apply_android_system_bar_theme_window<R: tauri::Runtime>(
    window: &tauri::WebviewWindow<R>,
    theme: NativeTheme,
) {
    let is_light = matches!(theme, NativeTheme::Light);
    if let Err(err) = window.with_webview(move |platform_webview| {
        platform_webview
            .jni_handle()
            .exec(move |env, activity, _webview| {
                if activity.is_null() {
                    return;
                }
                if let Err(err) = env.call_method(
                    activity,
                    "applySystemBarTheme",
                    "(Z)V",
                    &[jni::objects::JValue::from(is_light)],
                ) {
                    let _ = env.exception_clear();
                    eprintln!("[touched] Android applySystemBarTheme JNI call failed: {err}");
                }
            });
    }) {
        eprintln!("[touched] Android system bar theme dispatch failed: {err}");
    }
}

#[cfg(target_os = "android")]
fn open_android_external_url_via_jni<R: tauri::Runtime>(app: &tauri::AppHandle<R>, url: String) {
    let Ok(safe_url) = validate_external_browser_url(&url) else {
        return;
    };
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let Some(main_window) = app_handle.get_webview_window("main") else {
            eprintln!("[touched] Android external URL skipped: main window unavailable");
            return;
        };
        if let Err(err) = main_window.with_webview(move |platform_webview| {
            platform_webview
                .jni_handle()
                .exec(move |env, activity, _webview| {
                    if activity.is_null() {
                        return;
                    }
                    let Ok(j_url) = env.new_string(&safe_url) else {
                        let _ = env.exception_clear();
                        return;
                    };
                    if let Err(err) = env.call_method(
                        activity,
                        "openExternalUrl",
                        "(Ljava/lang/String;)Z",
                        &[jni::objects::JValue::Object(&j_url)],
                    ) {
                        let _ = env.exception_clear();
                        eprintln!("[touched] Android openExternalUrl JNI call failed: {err}");
                    }
                });
        }) {
            eprintln!("[touched] Android external URL dispatch failed: {err}");
        }
    });
}

#[cfg(target_os = "android")]
fn open_android_external_url_and_await<R: tauri::Runtime>(
    webview: &tauri::Webview<R>,
    url: String,
) -> Result<tokio::sync::oneshot::Receiver<Result<bool, String>>, String> {
    let safe_url = validate_external_browser_url(&url).map_err(|err| err.to_string())?;
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<bool, String>>();
    let tx_cell = std::sync::Mutex::new(Some(tx));
    webview
        .with_webview(move |platform_webview| {
            platform_webview
                .jni_handle()
                .exec(move |env, activity, _webview| {
                    let outcome = (|| -> Result<bool, String> {
                        if activity.is_null() {
                            return Err("android_activity_unavailable".to_string());
                        }
                        let j_url = env
                            .new_string(&safe_url)
                            .map_err(|err| format!("android_jni_string_failed: {err}"))?;
                        let call_res = env.call_method(
                            activity,
                            "openExternalUrl",
                            "(Ljava/lang/String;)Z",
                            &[jni::objects::JValue::Object(&j_url)],
                        );
                        let val = match call_res {
                            Ok(v) => v,
                            Err(err) => {
                                let _ = env.exception_clear();
                                return Err(format!("android_jni_call_failed: {err}"));
                            }
                        };
                        val.z()
                            .map_err(|err| format!("android_jni_return_type_failed: {err}"))
                    })();
                    if let Some(sender) =
                        tx_cell.lock().unwrap_or_else(|e| e.into_inner()).take()
                    {
                        let _ = sender.send(outcome);
                    }
                });
        })
        .map_err(|err| format!("android_webview_dispatch_failed: {err}"))?;
    Ok(rx)
}

fn open_external_url_async<R: tauri::Runtime>(app: &tauri::AppHandle<R>, url: String) {
    #[cfg(target_os = "android")]
    {
        open_android_external_url_via_jni(app, url);
    }
    #[cfg(not(target_os = "android"))]
    {
        let Ok(safe_url) = validate_external_browser_url(&url) else {
            return;
        };
        let handle = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            if let Err(err) = handle.opener().open_url(&safe_url, None::<&str>) {
                eprintln!("[touched] Failed to open external URL in system browser: {err}");
            }
        });
    }
}

#[tauri::command]
fn set_native_theme<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    theme: String,
) -> Result<(), String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    let parsed = parse_native_theme(&theme).map_err(|err| err.to_string())?;
    app.state::<AppPrefsState>().set_theme(parsed);
    #[cfg(desktop)]
    {
        let window = webview.window();
        tray::apply_window_theme(&window, &webview, parsed);
    }
    #[cfg(target_os = "android")]
    {
        apply_android_system_bar_theme(&webview, parsed);
    }
    Ok(())
}

#[tauri::command]
fn get_native_theme<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<Option<String>, String> {
    verify_local_offline_call(&webview, &nonce_state, &bridge_nonce)?;
    Ok(app
        .state::<AppPrefsState>()
        .current_theme()
        .map(|t| t.as_str().to_string()))
}

#[tauri::command]
fn get_minimize_to_tray<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<bool, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        Ok(app.state::<AppPrefsState>().minimize_to_tray())
    }
    #[cfg(not(desktop))]
    {
        let _ = app;
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
fn set_minimize_to_tray<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    enabled: bool,
) -> Result<bool, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        app.state::<AppPrefsState>().set_minimize_to_tray(enabled)
    }
    #[cfg(not(desktop))]
    {
        let _ = (&app, enabled);
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
fn get_quick_add_shortcut<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<bool, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        Ok(app.state::<AppPrefsState>().quick_add_shortcut_enabled())
    }
    #[cfg(not(desktop))]
    {
        let _ = app;
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
async fn set_quick_add_shortcut<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    enabled: bool,
) -> Result<bool, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        let handle = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            shortcuts::apply_quick_add_shortcut(&handle, enabled)
        })
        .await
        .map_err(|_| "global_shortcut_task_failed".to_string())??;
        app.state::<AppPrefsState>()
            .set_quick_add_shortcut_enabled(enabled)
    }
    #[cfg(not(desktop))]
    {
        let _ = (&app, enabled);
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
async fn scan_local_steam_library<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    custom_dir: Option<String>,
) -> Result<SteamScanResult, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        tauri::async_runtime::spawn_blocking(move || {
            scan_local_steam_library_core(custom_dir.as_deref()).map_err(|err| err.to_string())
        })
        .await
        .map_err(|_| "steam_scan_task_failed".to_string())?
    }
    #[cfg(not(desktop))]
    {
        let _ = custom_dir;
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
async fn scan_local_game_libraries<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    custom_dir: Option<String>,
) -> Result<LocalGamesScanResult, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        let is_default_scan = custom_dir
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        let result = tauri::async_runtime::spawn_blocking(move || {
            scan_local_game_libraries_core(custom_dir.as_deref()).map_err(|err| err.to_string())
        })
        .await
        .map_err(|_| "game_scan_task_failed".to_string())??;
        if is_default_scan {
            let keys = to_installed_game_keys(&result.games);
            app.state::<AppPrefsState>().set_cached_installed_games(keys);
        }
        Ok(result)
    }
    #[cfg(not(desktop))]
    {
        let _ = (app, custom_dir);
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
async fn get_installed_game_keys<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<Vec<InstalledGameKey>, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        if let Some(cached) = app.state::<AppPrefsState>().cached_installed_games() {
            return Ok(cached);
        }
        let scanned = tauri::async_runtime::spawn_blocking(|| {
            scan_local_game_libraries_core(None).map_err(|err| err.to_string())
        })
        .await
        .map_err(|_| "game_scan_task_failed".to_string())??;
        let keys = to_installed_game_keys(&scanned.games);
        app.state::<AppPrefsState>()
            .set_cached_installed_games(keys.clone());
        Ok(keys)
    }
    #[cfg(not(desktop))]
    {
        let _ = app;
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
async fn launch_local_game<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    store: String,
    launch_id: String,
) -> Result<(), String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        // Fail fast on invalid store or launch_id syntax before touching filesystem
        let _ = build_launcher_uri(&store, &launch_id).map_err(|err| err.to_string())?;

        let (installed, from_cache) =
            if let Some(cached) = app.state::<AppPrefsState>().cached_installed_games() {
                (cached, true)
            } else {
                let scanned = tauri::async_runtime::spawn_blocking(|| {
                    scan_local_game_libraries_core(None).map_err(|err| err.to_string())
                })
                .await
                .map_err(|_| "game_scan_task_failed".to_string())??;
                let keys = to_installed_game_keys(&scanned.games);
                app.state::<AppPrefsState>()
                    .set_cached_installed_games(keys.clone());
                (keys, false)
            };

        let uri = match resolve_verified_launch_uri(&store, &launch_id, &installed) {
            Ok(uri) => uri,
            Err(_) if from_cache => {
                // Re-scan once on cache miss in case the game was just installed
                let scanned = tauri::async_runtime::spawn_blocking(|| {
                    scan_local_game_libraries_core(None).map_err(|err| err.to_string())
                })
                .await
                .map_err(|_| "game_scan_task_failed".to_string())??;
                let fresh = to_installed_game_keys(&scanned.games);
                app.state::<AppPrefsState>()
                    .set_cached_installed_games(fresh.clone());
                resolve_verified_launch_uri(&store, &launch_id, &fresh)
                    .map_err(|err| err.to_string())?
            }
            Err(err) => return Err(err.to_string()),
        };

        app.opener()
            .open_url(uri, None::<&str>)
            .map_err(|err| format!("launch_failed: {err}"))
    }
    #[cfg(not(desktop))]
    {
        let _ = (app, store, launch_id);
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
async fn pick_steam_library_folder<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<Option<String>, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        app.dialog()
            .file()
            .set_title("Select Game Library Folder")
            .pick_folder(move |picked| {
                let _ = tx.send(picked);
            });
        let picked = rx.await.map_err(|_| "folder_dialog_failed".to_string())?;
        match picked {
            Some(FilePath::Path(path)) => Ok(Some(path.to_string_lossy().into_owned())),
            Some(FilePath::Url(url)) => url
                .to_file_path()
                .map(|p| Some(p.to_string_lossy().into_owned()))
                .map_err(|_| "invalid_folder_url".to_string()),
            None => Ok(None),
        }
    }
    #[cfg(not(desktop))]
    {
        let _ = app;
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
fn get_app_info<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<AppInfo, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    Ok(AppInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
    })
}

#[tauri::command]
async fn check_app_update<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<UpdateCheckResult, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    check_app_update_core(env!("CARGO_PKG_VERSION")).await
}

#[tauri::command]
async fn install_desktop_update<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<String, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        let updater = app
            .updater()
            .map_err(|err| format!("updater_unavailable: {err}"))?;
        let update = updater
            .check()
            .await
            .map_err(|err| format!("updater_check_failed: {err}"))?;
        let Some(update) = update else {
            return Err("no_update_available".to_string());
        };
        update
            .download_and_install(|_, _| {}, || {})
            .await
            .map_err(|err| format!("updater_install_failed: {err}"))?;
        app.state::<AppPrefsState>().mark_quitting();
        app.restart()
    }
    #[cfg(not(desktop))]
    {
        let _ = app;
        Err("desktop_only".to_string())
    }
}

#[cfg(target_os = "android")]
fn trigger_android_apk_install_via_jni<R: tauri::Runtime>(
    webview: &tauri::Webview<R>,
) -> Result<tokio::sync::oneshot::Receiver<Result<String, String>>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<String, String>>();
    let tx_cell = std::sync::Mutex::new(Some(tx));
    webview
        .with_webview(move |platform_webview| {
            platform_webview.jni_handle().exec(move |env, activity, _webview| {
                let outcome = (|| -> Result<String, String> {
                    if activity.is_null() {
                        return Err("android_activity_unavailable".to_string());
                    }
                    let call_res = env.call_method(
                        activity,
                        "installCachedUpdateApk",
                        "()Ljava/lang/String;",
                        &[],
                    );
                    let val = match call_res {
                        Ok(v) => v,
                        Err(err) => {
                            let _ = env.exception_clear();
                            return Err(format!("android_jni_call_failed: {err}"));
                        }
                    };
                    let obj = val
                        .l()
                        .map_err(|err| format!("android_jni_return_type_failed: {err}"))?;
                    if obj.is_null() {
                        return Err("android_install_null_result".to_string());
                    }
                    let jstr = jni::objects::JString::from(obj);
                    let rust_str: String = env
                        .get_string(&jstr)
                        .map_err(|err| format!("android_jni_string_failed: {err}"))?
                        .into();
                    Ok(rust_str)
                })();
                if let Some(sender) = tx_cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    let _ = sender.send(outcome);
                }
            });
        })
        .map_err(|err| format!("android_webview_dispatch_failed: {err}"))?;
    Ok(rx)
}

#[tauri::command]
async fn install_android_update<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    apk_url: String,
    expected_sha256: String,
) -> Result<String, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(target_os = "android")]
    {
        let cache_dir = app
            .path()
            .app_cache_dir()
            .map_err(|err| format!("cache_dir_unavailable: {err}"))?;
        let dest_path = cache_dir.join("updates").join("touched-update.apk");
        download_and_verify_android_apk(&apk_url, &expected_sha256, &dest_path)
            .await
            .map_err(|err| err.to_string())?;

        let rx = trigger_android_apk_install_via_jni(&webview)?;
        let status = rx
            .await
            .map_err(|_| "android_install_dispatch_dropped".to_string())??;
        match status.as_str() {
            "installer_opened" | "permission_required" => Ok(status),
            _ => Err(status),
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, apk_url, expected_sha256);
        Err("android_only".to_string())
    }
}

#[tauri::command]
async fn start_app_oauth<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    loopback_state: tauri::State<'_, PendingOAuthLoopback>,
    bridge_nonce: String,
    provider: String,
    return_to: Option<String>,
    invite_code: Option<String>,
) -> Result<(), String> {
    let caller_origin = verify_trusted_bridge_origin(&webview, &nonce_state, &bridge_nonce)?;
    let active_origin = resolve_trusted_oauth_origin(caller_origin)
        .map_err(|err| err.to_string())?
        .to_string();

    #[cfg(desktop)]
    {
        // Validate inputs before canceling any active listener or binding a port.
        let _ = build_app_oauth_start_url(
            &active_origin,
            &provider,
            return_to.as_deref(),
            invite_code.as_deref(),
            None,
        )
        .map_err(|err| err.to_string())?;

        if let Some(prev_tx) = loopback_state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = prev_tx.send(());
        }

        let (listener, port) = bind_loopback_oauth_listener()
            .await
            .map_err(|err| err.to_string())?;

        let start_url = build_app_oauth_start_url(
            &active_origin,
            &provider,
            return_to.as_deref(),
            invite_code.as_deref(),
            Some(port),
        )
        .map_err(|err| err.to_string())?;

        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        {
            let mut guard = loopback_state.0.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(cancel_tx);
        }

        let app_handle = app.clone();
        let origin_for_task = active_origin.clone();
        tauri::async_runtime::spawn(async move {
            match await_loopback_oauth_code(listener, cancel_rx, LOOPBACK_OAUTH_TIMEOUT_SECS)
                .await
            {
                Ok(code) => match build_app_oauth_exchange_url(&origin_for_task, &code) {
                    Ok(exchange_url) => {
                        if let Ok(parsed) = tauri::Url::parse(&exchange_url) {
                            if let Some(win) = tray::restore_main_window(&app_handle) {
                                let _ = win.navigate(parsed);
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("[touched] Invalid app OAuth exchange URL: {err}");
                    }
                },
                Err(err) => {
                    eprintln!("[touched] App OAuth loopback ended without code: {err}");
                }
            }
        });

        app.opener().open_url(start_url, None::<&str>).map_err(|err| {
            if let Some(tx) = loopback_state
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = tx.send(());
            }
            format!("oauth_open_browser_failed: {err}")
        })
    }

    #[cfg(target_os = "android")]
    {
        let _ = &loopback_state.0;
        let start_url = build_app_oauth_start_url(
            &active_origin,
            &provider,
            return_to.as_deref(),
            invite_code.as_deref(),
            None,
        )
        .map_err(|err| err.to_string())?;

        let rx = open_android_external_url_and_await(&webview, start_url)
            .map_err(|err| format!("oauth_open_browser_failed: {err}"))?;
        let opened = rx
            .await
            .map_err(|_| "oauth_open_browser_failed: dispatch_dropped".to_string())?
            .map_err(|err| format!("oauth_open_browser_failed: {err}"))?;
        if opened {
            Ok(())
        } else {
            Err("oauth_open_browser_failed: rejected_url".to_string())
        }
    }

    #[cfg(all(not(desktop), not(target_os = "android")))]
    {
        let _ = &loopback_state.0;
        let start_url = build_app_oauth_start_url(
            &active_origin,
            &provider,
            return_to.as_deref(),
            invite_code.as_deref(),
            None,
        )
        .map_err(|err| err.to_string())?;

        let app_handle = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            app_handle
                .opener()
                .open_url(start_url, None::<&str>)
                .map_err(|err| format!("oauth_open_browser_failed: {err}"))
        })
        .await
        .map_err(|err| format!("oauth_open_browser_failed: {err}"))?
    }
}

#[cfg(any(desktop, target_os = "ios"))]
fn navigate_to_deep_link<R: tauri::Runtime>(app: &tauri::AppHandle<R>, raw_link: &str) {
    let active_origin = app.state::<AppPrefsState>().active_node_origin();
    let target_url = match resolve_deep_link_url(raw_link, &active_origin) {
        Ok(url) => url,
        Err(err) => {
            eprintln!("[touched] Ignored invalid deep link: {err}");
            return;
        }
    };
    let Ok(parsed) = tauri::Url::parse(&target_url) else {
        return;
    };
    #[cfg(desktop)]
    let target_window = tray::restore_main_window(app);
    #[cfg(not(desktop))]
    let target_window = app.get_webview_window("main");

    if let Some(win) = target_window {
        let _ = win.navigate(parsed);
    }
}

#[tauri::command]
fn get_active_node<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<String, String> {
    verify_touched_or_local_call(&webview, &nonce_state, &bridge_nonce)?;
    Ok(app.state::<AppPrefsState>().active_node_origin())
}

#[tauri::command]
fn set_active_node<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    origin: String,
    navigate: Option<bool>,
) -> Result<String, String> {
    verify_touched_or_local_call(&webview, &nonce_state, &bridge_nonce)?;
    let canonical = app.state::<AppPrefsState>().set_active_node_origin(&origin)?;
    if navigate.unwrap_or(false) {
        let parsed = tauri::Url::parse(&canonical)
            .map_err(|_| "invalid_node_origin: malformed url".to_string())?;
        webview
            .navigate(parsed)
            .map_err(|err| format!("navigate_failed: {err}"))?;
    }
    Ok(canonical)
}

#[tauri::command]
async fn probe_node_health<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    origin: String,
) -> Result<NodeHealthResult, String> {
    verify_touched_or_local_call(&webview, &nonce_state, &bridge_nonce)?;
    probe_node_health_core(&origin).await
}

#[tauri::command]
fn save_offline_snapshot<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
    snapshot_json: String,
) -> Result<OfflineSnapshotMeta, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    app.state::<AppPrefsState>()
        .save_offline_snapshot(&snapshot_json)
}

#[tauri::command]
fn get_offline_snapshot_meta<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<OfflineSnapshotMeta, String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    Ok(app.state::<AppPrefsState>().read_offline_snapshot_meta())
}

#[tauri::command]
fn open_offline_reader<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<(), String> {
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;
    webview
        .navigate(local_offline_reader_url())
        .map_err(|err| format!("navigate_failed: {err}"))
}

#[tauri::command]
fn get_offline_snapshot<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<Option<OfflineSnapshotV1>, String> {
    verify_local_offline_call(&webview, &nonce_state, &bridge_nonce)?;
    app.state::<AppPrefsState>().read_offline_snapshot()
}

#[tauri::command]
fn open_active_node<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<String, String> {
    verify_local_offline_call(&webview, &nonce_state, &bridge_nonce)?;
    let origin = app.state::<AppPrefsState>().active_node_origin();
    let canonical = validate_node_origin(&origin)?;
    let parsed = tauri::Url::parse(&canonical)
        .map_err(|_| "invalid_node_origin: malformed url".to_string())?;
    webview
        .navigate(parsed)
        .map_err(|err| format!("navigate_failed: {err}"))?;
    Ok(canonical)
}

#[tauri::command]
fn window_start_dragging<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<(), String> {
    verify_touched_or_local_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        webview
            .window()
            .start_dragging()
            .map_err(|err| format!("window_drag_failed: {err}"))
    }
    #[cfg(not(desktop))]
    {
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
fn window_minimize<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<(), String> {
    verify_touched_or_local_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        webview
            .window()
            .minimize()
            .map_err(|err| format!("window_minimize_failed: {err}"))
    }
    #[cfg(not(desktop))]
    {
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
fn window_toggle_maximize<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<bool, String> {
    verify_touched_or_local_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        let window = webview.window();
        let was_maximized = window
            .is_maximized()
            .map_err(|err| format!("window_state_failed: {err}"))?;
        if was_maximized {
            window
                .unmaximize()
                .map_err(|err| format!("window_unmaximize_failed: {err}"))?;
            Ok(false)
        } else {
            window
                .maximize()
                .map_err(|err| format!("window_maximize_failed: {err}"))?;
            Ok(true)
        }
    }
    #[cfg(not(desktop))]
    {
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
fn window_is_maximized<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<bool, String> {
    verify_touched_or_local_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        webview
            .window()
            .is_maximized()
            .map_err(|err| format!("window_state_failed: {err}"))
    }
    #[cfg(not(desktop))]
    {
        Err("desktop_only".to_string())
    }
}

#[tauri::command]
fn window_close<R: tauri::Runtime>(
    webview: tauri::Webview<R>,
    nonce_state: tauri::State<'_, BridgeNonceState>,
    bridge_nonce: String,
) -> Result<(), String> {
    verify_touched_or_local_call(&webview, &nonce_state, &bridge_nonce)?;
    #[cfg(desktop)]
    {
        webview
            .window()
            .close()
            .map_err(|err| format!("window_close_failed: {err}"))
    }
    #[cfg(not(desktop))]
    {
        Err("desktop_only".to_string())
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let bridge_nonce = generate_bridge_nonce().expect("failed to generate bridge nonce");
    let init_script = build_bridge_init_script(&bridge_nonce);

    let mut builder = tauri::Builder::default();
    #[cfg(desktop)]
    {
        builder = builder
            .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
                if let Some(raw_link) = extract_first_deep_link_arg(argv.iter().skip(1)) {
                    navigate_to_deep_link(app, raw_link);
                } else {
                    let _ = tray::restore_main_window(app);
                }
            }))
            .plugin(tauri_plugin_updater::Builder::new().build());
    }

    let app = builder
        .manage(BridgeNonceState(bridge_nonce))
        .manage(PendingOAuthLoopback(std::sync::Mutex::new(None)))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(
            tauri_plugin_opener::Builder::new()
                .open_js_links_on_click(false)
                .build(),
        )
        .setup(move |app| {
            let prefs_state = AppPrefsState::load(app.handle());
            app.manage(prefs_state);

            let mut window_config = app
                .config()
                .app
                .windows
                .first()
                .cloned()
                .ok_or("missing main window config")?;

            #[cfg(desktop)]
            {
                let cli_args: Vec<String> = std::env::args().skip(1).collect();
                if let Some(raw_link) = extract_first_deep_link_arg(&cli_args) {
                    let active_origin = app.state::<AppPrefsState>().active_node_origin();
                    match resolve_deep_link_url(raw_link, &active_origin) {
                        Ok(target_url) => {
                            if let Ok(parsed) = tauri::Url::parse(&target_url) {
                                window_config.url = tauri::WebviewUrl::External(parsed);
                            }
                        }
                        Err(err) => {
                            eprintln!("[touched] Ignored invalid startup deep link: {err}");
                        }
                    }
                }
            }

            let nav_handle = app.handle().clone();
            let mut window_builder =
                tauri::WebviewWindowBuilder::from_config(app.handle(), &window_config)?
                    .on_navigation(move |url| {
                        let active_origin = nav_handle.state::<AppPrefsState>().active_node_origin();
                        match classify_webview_navigation_for_origin(url, &active_origin) {
                            NavigationDecision::InApp => true,
                            NavigationDecision::ExternalBrowser => {
                                open_external_url_async(&nav_handle, url.to_string());
                                false
                            }
                            NavigationDecision::Block => false,
                        }
                    })
                    .initialization_script(init_script);

            #[cfg(desktop)]
            {
                let new_win_handle = app.handle().clone();
                window_builder = window_builder.on_new_window(move |url, _features| {
                    let active_origin =
                        new_win_handle.state::<AppPrefsState>().active_node_origin();
                    match classify_webview_navigation_for_origin(&url, &active_origin) {
                        NavigationDecision::InApp => {
                            if let Some(main_window) = new_win_handle.get_webview_window("main") {
                                let _ = main_window.navigate(url);
                            }
                        }
                        NavigationDecision::ExternalBrowser => {
                            open_external_url_async(&new_win_handle, url.to_string());
                        }
                        NavigationDecision::Block => {}
                    }
                    tauri::webview::NewWindowResponse::Deny
                });

                let initial_theme = app.state::<AppPrefsState>().current_theme();
                let initial_bg = initial_theme
                    .map(|t| t.background_rgba())
                    .unwrap_or(touched_app_bridge::navigation::DARK_WINDOW_BG_RGBA);
                window_builder = window_builder.background_color(tauri::window::Color(
                    initial_bg[0],
                    initial_bg[1],
                    initial_bg[2],
                    initial_bg[3],
                ));
                if let Some(theme) = initial_theme {
                    window_builder = window_builder.theme(Some(tray::to_tauri_theme(theme)));
                }

                #[cfg(target_os = "macos")]
                {
                    window_builder = window_builder
                        .title_bar_style(tauri::TitleBarStyle::Overlay)
                        .hidden_title(true);
                }

                #[cfg(any(target_os = "windows", target_os = "linux"))]
                {
                    window_builder = window_builder.decorations(false);
                }

                #[cfg(target_os = "windows")]
                {
                    window_builder = window_builder.shadow(true);
                }
            }

            let main_window = window_builder.build()?;

            #[cfg(desktop)]
            {
                if let Err(err) = tray::setup_desktop_tray(app) {
                    eprintln!("[touched] System tray initialization skipped: {err}");
                }
                tray::attach_close_to_tray_handler(app.handle(), &main_window);
                shortcuts::init_desktop_shortcuts(app.handle());
            }
            #[cfg(target_os = "android")]
            {
                if let Some(theme) = app.state::<AppPrefsState>().current_theme() {
                    apply_android_system_bar_theme_window(&main_window, theme);
                }
            }
            #[cfg(not(desktop))]
            let _ = main_window;

            let handle = app.handle().clone();
            if let Err(err) = app.notification().on_action(move |performed| {
                if performed.action_id() != "tap" {
                    return;
                }
                let raw_url = performed
                    .notification()
                    .and_then(|n| n.extra().get("url"))
                    .and_then(|v| v.as_str());
                let Some(raw_url) = raw_url else {
                    return;
                };
                let active_origin = handle.state::<AppPrefsState>().active_node_origin();
                let notif_base = trusted_touched_origin(&active_origin).unwrap_or(TOUCHED_ORIGIN);
                let Ok(safe_url) = validate_notification_url_for_origin(raw_url, notif_base) else {
                    return;
                };
                let Ok(parsed) = tauri::Url::parse(&safe_url) else {
                    return;
                };
                #[cfg(desktop)]
                let target_window = tray::restore_main_window(&handle);
                #[cfg(not(desktop))]
                let target_window = handle.get_webview_window("main");

                if let Some(win) = target_window {
                    let _ = win.navigate(parsed);
                }
            }) {
                eprintln!("[touched] Notification action listener registration skipped: {err}");
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            fetch_image_data_url,
            fetch_public_text,
            save_poster_png,
            get_notification_permission,
            request_notification_permission,
            send_native_notification,
            set_native_theme,
            get_native_theme,
            get_minimize_to_tray,
            set_minimize_to_tray,
            get_quick_add_shortcut,
            set_quick_add_shortcut,
            scan_local_steam_library,
            scan_local_game_libraries,
            pick_steam_library_folder,
            get_installed_game_keys,
            launch_local_game,
            get_app_info,
            check_app_update,
            install_desktop_update,
            install_android_update,
            get_active_node,
            set_active_node,
            probe_node_health,
            save_offline_snapshot,
            get_offline_snapshot_meta,
            open_offline_reader,
            get_offline_snapshot,
            open_active_node,
            start_app_oauth,
            window_start_dragging,
            window_minimize,
            window_toggle_maximize,
            window_is_maximized,
            window_close
        ])
        .build(tauri::generate_context!())
        .expect("error while building touched application");

    app.run(|_app_handle, _event| {
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen {
            has_visible_windows: false,
            ..
        } = &_event
        {
            let _ = tray::restore_main_window(_app_handle);
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        if let tauri::RunEvent::Opened { urls } = &_event {
            for url in urls {
                if url.scheme().eq_ignore_ascii_case("touched") {
                    navigate_to_deep_link(_app_handle, url.as_str());
                    break;
                }
            }
        }
    });
}
