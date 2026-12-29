use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use super::agy_env::ScrubAgyEnv;

/// Waits until the node behind `http_sock` holds an open responder intent for `peer_id`.
/// Until then it refuses that peer's `pair start` during the TLS handshake.
pub async fn wait_for_responder_intent(http_sock: &Path, peer_id: &str) {
    let run_dir = http_sock.parent().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let mut cmd = super::spawn::tokio_command(env!("CARGO_BIN_EXE_xmsg"));
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", run_dir)
            .env("HOME", run_dir)
            .env("XMSG_HTTP_SOCK", http_sock)
            .args(["pair", "list", "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = cmd.output().await.expect("run xmsg pair list");
        let list: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        let open = list["intents"].as_array().is_some_and(|intents| {
            intents
                .iter()
                .any(|i| i["role"] == "responder" && i["peer_id"] == peer_id)
        });
        if open {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "responder intent for {peer_id} did not open within 60s: {list} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}
