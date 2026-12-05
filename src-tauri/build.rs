fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new().app_manifest(
            tauri_build::AppManifest::new().commands(&[
                "fetch_image_data_url",
                "fetch_public_text",
                "save_poster_png",
                "get_notification_permission",
                "request_notification_permission",
                "send_native_notification",
            ]),
        ),
    )
    .expect("failed to build touched Tauri application");
}
