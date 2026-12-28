//! Frogwallet desktop shell.
//!
//! The wallet itself is the web app (index.html, html/, js/, css/, images/),
//! staged into `web/` by `scripts/stage.mjs`. The page still calls the NW.js API
//! (`require('nw.gui')`, `nw.Shell`, `nw.Clipboard`, `nw.Menu`, `nw.App`);
//! `shim/fw-host.js` provides that surface on top of Tauri and is injected into
//! the main frame before any page script runs.

use tauri::{Manager, Url, WebviewUrl, WebviewWindowBuilder};

mod art_viewer;
mod kdf;
mod address;
mod approve;
mod autopay;
mod counterparty;
mod tx;
mod sign;
mod vault;
mod wallet;
#[cfg(feature = "test-hooks")]
mod test_hooks;

const HOST_SHIM: &str = include_str!("../shim/fw-host.js");

/// Origins an iframe inside the wallet may load. Every other navigation, top
/// level or framed, is cancelled; links leave through the opener plugin.
const FRAME_ORIGINS: &[&str] = &["https://www.youtube.com", "https://youtube.com", "https://w.soundcloud.com"];

fn navigation_allowed(url: &Url) -> bool {
    match url.scheme() {
        // The bundled app (macOS serves it as tauri://localhost).
        "tauri" => url.host_str() == Some("localhost"),
        // The artwork viewer frame (see art_viewer.rs).
        art_viewer::SCHEME => url.host_str() == Some("localhost"),
        "about" => matches!(url.path(), "blank" | "srcdoc"),
        "https" => FRAME_ORIGINS.contains(&url.origin().ascii_serialization().as_str()),
        _ => false,
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        .manage(wallet::Wallet::default())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_fs::init())
        .register_uri_scheme_protocol(art_viewer::SCHEME, |_ctx, request| art_viewer::handle(&request));
    #[cfg(not(feature = "test-hooks"))]
    let builder = builder
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            kdf::derive_wallet_key,
            kdf::derive_wallet_key_argon2id,
            wallet::vault_open,
            wallet::vault_create,
            wallet::vault_check_password,
            wallet::vault_set_password,
            wallet::vault_import_key,
            wallet::vault_remove_key,
            wallet::vault_lock,
            wallet::vault_set_autopay,
            wallet::vault_status,
            wallet::vault_reveal_seed,
            wallet::vault_reveal_key,
            wallet::vault_public_key,
            wallet::vault_autopay_limits,
            wallet::vault_sign_transaction,
            wallet::vault_sign_message
        ]);
    #[cfg(feature = "test-hooks")]
    let builder = builder
        .plugin(test_hooks::dialog_stand_in())
        .invoke_handler(tauri::generate_handler![
            kdf::derive_wallet_key,
            kdf::derive_wallet_key_argon2id,
            wallet::vault_open,
            wallet::vault_create,
            wallet::vault_check_password,
            wallet::vault_set_password,
            wallet::vault_import_key,
            wallet::vault_remove_key,
            wallet::vault_lock,
            wallet::vault_set_autopay,
            wallet::vault_status,
            wallet::vault_reveal_seed,
            wallet::vault_reveal_key,
            wallet::vault_public_key,
            wallet::vault_autopay_limits,
            wallet::vault_sign_transaction,
            wallet::vault_sign_message,
            test_hooks::test_report,
            test_hooks::test_snapshot
        ]);
    builder
        .setup(|app| {
            // The Auto-BTCpay limits live in the app's data folder, where the page cannot write.
            app.state::<wallet::Wallet>().keep_limits_in(app.path().app_data_dir()?.join("autopay.json"));
            // nw.App.manifest.version is read synchronously by the page, so the
            // version is handed to the shim before it runs.
            let boot = format!(
                "window.__FW_HOST_BOOT__ = Object.freeze({{ version: {} }});\n",
                serde_json::to_string(&app.package_info().version.to_string())?
            );
            let window = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("Frogwallet")
                .inner_size(1200.0, 768.0)
                .min_inner_size(1024.0, 768.0)
                .resizable(true)
                .initialization_script(boot + HOST_SHIM)
                .on_navigation(|url| navigation_allowed(url));
            #[cfg(feature = "test-hooks")]
            let window = test_hooks::attach(window);
            window.build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Frogwallet");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(u: &str) -> bool {
        navigation_allowed(&Url::parse(u).unwrap())
    }

    #[test]
    fn navigation_stays_in_the_app() {
        assert!(allowed("tauri://localhost/index.html"));
        assert!(allowed("about:blank"));
        assert!(allowed("https://www.youtube.com/embed/x"));
        assert!(allowed("https://youtube.com/embed/x"));
        assert!(allowed("https://w.soundcloud.com/player/?url=x"));
        assert!(allowed("fwart://localhost/view?src=https://example.com/a.png"));
        assert!(!allowed("fwart://evil/view"));
        assert!(!allowed("https://example.com/a.png"));
        assert!(!allowed("tauri://evil/index.html"));
        assert!(!allowed("https://example.com/"));
        assert!(!allowed("http://www.youtube.com/embed/x"));
        assert!(!allowed("https://www.youtube.com.evil.com/"));
        assert!(!allowed("https://youtube.com.evil.com/"));
        assert!(!allowed("file:///etc/passwd"));
        assert!(!allowed("javascript:alert(1)"));
        assert!(!allowed("about:config"));
    }
}
