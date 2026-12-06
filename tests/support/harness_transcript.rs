use serde_json::json;
use std::path::Path;
use xmsg::fed::FedState;

pub const SESSION: &str = "33333333-3333-4333-8333-333333333333";
pub const TEXT: &str = "synthetic U6 visible text";

pub fn install(state: &FedState, directory: &Path) {
    // Canonicalize so macOS /var -> /private/var symlinks do not fail transcript_fs::open_owned_directory.
    let directory = directory.canonicalize().unwrap();
    let project = directory.join("project");
    let cwd = directory.join("cwd");
    let proc = state.agy_config.proc_root.join("42");
    let entries = &state.sessions_dirs[0];
    for directory in [&project, &cwd, &proc, entries] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let stat = format!("42 (fixture) S {} 123", ["0"; 18].join(" "));
    std::fs::write(proc.join("stat"), stat).unwrap();
    std::fs::write(proc.join("cwd"), cwd.to_str().unwrap()).unwrap();
    std::fs::write(
        entries.join("42.json"),
        json!({
            "sessionId": SESSION, "pid": 42, "cwd": cwd,
            "status": "working", "kind": "cli", "startedAt": 1, "updatedAt": 1,
            "procStart": "123", "messagingSocketPath": "/tmp/xmsg-u6-fixture.sock"
        })
        .to_string(),
    )
    .unwrap();
    let event = json!({
        "type": "user", "sessionId": SESSION,
        "message": {"role": "user", "content": TEXT},
        "env": "u6-excluded-field-canary"
    });
    std::fs::write(
        project.join(format!("{SESSION}.jsonl")),
        format!("{event}\n").repeat(70),
    )
    .unwrap();
    xmsg::harness_transcript::install(
        &state.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: [(cwd, project)].into(),
            claude_project_roots: Default::default(),
            agy_conversations: None,
        },
    );
    state.db.lock().unwrap().execute(
        "INSERT INTO instance_claims(id,pid,proc_start,suffix,released,created_at) VALUES (?1,42,'123',1,0,1)", [SESSION],
    ).unwrap();
}
