use std::io::{Read, Write};
use std::net::TcpListener;

use base64::Engine;
use tauri::test::{mock_builder, mock_context, noop_assets};
use tauri_plugin_updater::{Error, UpdaterExt};

const PAYLOAD: &[u8] = include_bytes!("fixtures/payload.bin");
const PUBKEY: &str = include_str!("fixtures/test.pub");
const UNVERSIONED: &str = include_str!("fixtures/payload.unversioned.minisig");
const SIGNED_1_0_0: &str = include_str!("fixtures/payload.v1.minisig");

fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

fn shipped_updater_config() -> serde_json::Value {
    let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    conf["plugins"]["updater"].clone()
}

fn serve(manifest: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                manifest.len(),
                manifest
            );
        }
    });
    format!("http://{addr}/latest.json")
}

// Runs the shipped updater config, with only pubkey and endpoint swapped for the fixtures.
async fn verify_announced(signature: &str, announced: &str) -> Result<(), Error> {
    let manifest = serde_json::json!({
        "version": announced,
        "platforms": { "darwin-aarch64": { "url": "http://127.0.0.1:1/x.tar.gz", "signature": b64(signature) },
                       "darwin-x86_64": { "url": "http://127.0.0.1:1/x.tar.gz", "signature": b64(signature) } },
    });
    let endpoint = serve(manifest.to_string());

    let mut cfg = shipped_updater_config();
    cfg["pubkey"] = b64(PUBKEY).into();
    cfg["endpoints"] = serde_json::json!([endpoint]);
    cfg["dangerousInsecureTransportProtocol"] = true.into();

    let mut ctx = mock_context(noop_assets());
    ctx.config_mut().version = Some("0.9.0".into());
    ctx.config_mut().plugins.0.insert("updater".into(), cfg);
    let app = mock_builder()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .build(ctx)
        .unwrap();

    let update = app
        .updater_builder()
        .target("darwin-aarch64")
        .build()
        .unwrap()
        .check()
        .await
        .unwrap()
        .expect("announced version is newer");
    update.verify(PAYLOAD)
}

#[tokio::test]
async fn unsigned_version_is_refused() {
    let err = verify_announced(UNVERSIONED, "9.9.9").await.unwrap_err();
    assert!(matches!(err, Error::MissingSignedVersion), "got {err}");
}

#[tokio::test]
async fn older_tarball_announced_as_newer_is_refused() {
    let err = verify_announced(SIGNED_1_0_0, "9.9.9").await.unwrap_err();
    assert!(matches!(err, Error::SignedVersionMismatch { .. }), "got {err}");
}

#[tokio::test]
async fn matching_signed_version_is_accepted() {
    verify_announced(SIGNED_1_0_0, "1.0.0")
        .await
        .map(|_| ())
        .unwrap_or_else(|e| panic!("got {e}"));
}

#[test]
fn downgrades_stay_disabled() {
    assert_ne!(shipped_updater_config()["allowDowngrades"], true);
}
