//! FS-1: the executor peer rights through `xmsg check-peers`. Unknown `allow` items warn and
//! still load; each executor right needs `observe`; a hub rule stays closed.
#[path = "support/spawn.rs"]
mod spawn;
use serde_json::{json, Value};

const RIGHTS: [&str; 5] = [
    "executor_observe",
    "execute",
    "approve",
    "live_view",
    "pane",
];

fn check(peers: &Value) -> (bool, String) {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("peers.json");
    std::fs::write(&file, peers.to_string()).unwrap();
    let output = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
        .env("RUST_LOG", "off")
        .arg("check-peers")
        .arg(&file)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

fn peer(allow: &[&str]) -> Value {
    json!({"collector": {"address":"127.0.0.1:1","pin":format!("sha256:{}", "a".repeat(64)),"allow":allow}})
}

/// A token unique to this run, so no corpus text can satisfy the warning arm by accident.
fn token() -> String {
    format!("unknown-right-{:016x}", rand::random::<u64>())
}

#[test]
fn unknown_allow_items_warn_by_name_and_still_load() {
    let token = token();
    let (ok, text) = check(&peer(&["observe", "executor_observ", &token]));
    assert!(ok, "{text}");
    for item in ["executor_observ", token.as_str()] {
        assert_eq!(
            text.matches(&format!("unknown 'allow' item '{item}'"))
                .count(),
            1,
            "{item}: {text}"
        );
    }
}

#[test]
fn every_executor_right_with_observe_loads_without_a_warning() {
    let mut allow = vec![
        "send", "reply", "list", "forward", "relayed", "relay", "observe",
    ];
    allow.extend(RIGHTS);
    let (ok, text) = check(&peer(&allow));
    assert!(ok, "{text}");
    assert!(!text.contains("warning"), "{text}");
}

#[test]
fn each_executor_right_without_observe_is_a_load_error_naming_it() {
    for right in RIGHTS {
        let (ok, text) = check(&peer(&["send", right]));
        assert!(!ok, "{right}: {text}");
        assert!(
            text.contains(&format!("'{right}' requires observe in 'allow'")),
            "{right}: {text}"
        );
    }
}

#[test]
fn an_executor_right_in_a_hub_rule_is_an_unknown_operation() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let pem = params.self_signed(&key).unwrap().pem();
    let ca_dir = tempfile::tempdir().unwrap();
    let ca = ca_dir.path().join("ca.pem");
    std::fs::write(&ca, pem).unwrap();
    let pattern = "spiffe://example.invalid/host/*/user/*";
    let hub = |allow: Vec<&str>| {
        json!({"peers": peer(&["send"]), "hub": {"patterns":[{"pattern":pattern,"ca":ca}],
            "rules":[{"pattern":pattern,"allow":allow}]}})
    };
    for right in RIGHTS {
        let (ok, text) = check(&hub(vec!["send", right]));
        assert!(!ok, "{right}: {text}");
        assert!(
            text.contains(&format!("unknown operation '{right}'")),
            "{right}: {text}"
        );
    }
    // Control: the same hub with a known operation loads.
    let (ok, text) = check(&hub(vec!["send"]));
    assert!(ok, "{text}");
}
