#[cfg(not(target_os = "ios"))]
use std::io::Write;
use tauri::Manager;
use tauri_plugin_dialog::{DialogExt, FilePath};
#[cfg(not(target_os = "ios"))]
use tauri_plugin_fs::{FsExt, OpenOptions};
use tauri_plugin_notification::{NotificationExt, PermissionState};
#[cfg(target_os = "ios")]
use touched_app_bridge::poster_save::create_unique_scratch_poster_file;
#[cfg(not(target_os = "ios"))]
use touched_app_bridge::poster_save::write_poster_png_to_path;
use touched_app_bridge::{
    generate_bridge_nonce,
    image_bridge::fetch_image_data_url as fetch_image_data_url_core,
    notification::{validate_notification_payload, validate_notification_url},
    poster_save::{decode_and_validate_poster_png, sanitize_poster_filename},
    ssrf::{is_allowed_webview_navigation, is_trusted_touched_origin},
    text_bridge::{fetch_public_text as fetch_public_text_core, PublicTextOptions},
    verify_bridge_nonce,
};

struct BridgeNonceState(String);

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicTextPayload {
    status: u16,
    final_url: String,
    content_type: String,
    body: String,
}

fn verify_trusted_bridge_call<R: tauri::Runtime>(
    webview: &tauri::Webview<R>,
    nonce_state: &BridgeNonceState,
    bridge_nonce: &str,
) -> Result<(), String> {
    if !verify_bridge_nonce(&nonce_state.0, bridge_nonce) {
        return Err("invalid_bridge_nonce".to_string());
    }
    let current_url = webview.url().map_err(|_| "untrusted_origin".to_string())?;
    if !is_trusted_touched_origin(current_url.as_str()) {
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
    format!(
        r#"
(function () {{
  if (window.top !== window.self || window.parent !== window.self) return;
  if (window.location.origin !== 'https://touched.page') return;
  if (window.__TOUCHED_TAURI_BRIDGE__ || window.__TAURI__) return;
  var internals = window.__TAURI_INTERNALS__;
  if (!internals || typeof internals.invoke !== 'function') return;
  var rawInvoke = internals.invoke.bind(internals);
  var bridgeNonce = {nonce_json};
  var allowedCommands = Object.freeze({{
    fetch_image_data_url: true,
    fetch_public_text: true,
    save_poster_png: true,
    get_notification_permission: true,
    request_notification_permission: true,
    send_native_notification: true,
  }});

  function bridgeInvoke(cmd, payload) {{
    if (window.top !== window.self || window.parent !== window.self) {{
      return Promise.reject(new Error('untrusted_frame'));
    }}
    if (window.location.origin !== 'https://touched.page') {{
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
    }}),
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

    // tauri-plugin-dialog on iOS exports `documentDirectory/<fileName>` via UIDocumentPickerViewController
    // in `.exportToService` mode. Allocate a unique collision-free scratch file via `create_new(true)`
    // so concurrent saves never race and pre-existing user files are never overwritten or deleted.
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
    verify_trusted_bridge_call(&webview, &nonce_state, &bridge_nonce)?;

    let validated = validate_notification_payload(&title, &body, url.as_deref(), id.as_deref())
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let bridge_nonce = generate_bridge_nonce().expect("failed to generate bridge nonce");
    let init_script = build_bridge_init_script(&bridge_nonce);

    tauri::Builder::default()
        .manage(BridgeNonceState(bridge_nonce))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_notification::init())
        .setup(move |app| {
            let window_config = app
                .config()
                .app
                .windows
                .first()
                .cloned()
                .ok_or("missing main window config")?;
            tauri::WebviewWindowBuilder::from_config(app.handle(), &window_config)?
                .on_navigation(|url| is_allowed_webview_navigation(url))
                .initialization_script(init_script)
                .build()?;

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
                let Ok(safe_url) = validate_notification_url(raw_url) else {
                    return;
                };
                let Ok(parsed) = tauri::Url::parse(&safe_url) else {
                    return;
                };
                if let Some(main_window) = handle.get_webview_window("main") {
                    #[cfg(desktop)]
                    {
                        let _ = main_window.unminimize();
                        let _ = main_window.set_focus();
                    }
                    let _ = main_window.navigate(parsed);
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
            send_native_notification
        ])
        .run(tauri::generate_context!())
        .expect("error while running touched application");
}
